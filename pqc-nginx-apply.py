#!/usr/bin/env python3
"""Preview or apply a TLS 1.2/1.3 policy to the Nginx file that sets ssl_protocols."""
import argparse
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time

DIRECTIVE = re.compile(rb"(?m)^([ \t]*ssl_protocols[ \t]+)([^;#\r\n]+)(;[ \t]*(?:#[^\r\n]*)?)(?=\r?$)")
PROTOCOLS = {b"SSLv2", b"SSLv3", b"TLSv1", b"TLSv1.1", b"TLSv1.2", b"TLSv1.3"}


def updated_config(original):
    matches = list(DIRECTIVE.finditer(original))
    if len(matches) != 1:
        raise ValueError(f"Expected one single-line ssl_protocols directive in the file, found {len(matches)}")
    match = matches[0]
    current = match[2].split()
    if not current or set(current) - PROTOCOLS or len(current) != len(set(current)):
        raise ValueError("Unexpected or repeated ssl_protocols values")
    target = b"TLSv1.3" if current == [b"TLSv1.3"] else b"TLSv1.2 TLSv1.3"
    return original[:match.start(2)] + target + original[match.end(2):], b" ".join(current), target


def nginx_run(nginx, *args):
    result = subprocess.run([nginx, *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=15, check=False)
    if result.returncode:
        raise RuntimeError(f"nginx {' '.join(args)} failed. Check Nginx's configuration and error log.")
    return result.stdout


class CertificateError(RuntimeError):
    """The listener answered, but its certificate did not verify for the name."""


def loaded_files(nginx):
    parts = re.split(rb"(?m)^# configuration file (.+):$", nginx_run(nginx, "-T"))
    return [(Path(os.fsdecode(name)).resolve(), body) for name, body in zip(parts[1::2], parts[2::2])]


def read_loaded(nginx):
    if not nginx:
        raise ValueError("Nginx is not on PATH. Run on the Nginx host, or pass --snippet and --server-name.")
    try:
        return loaded_files(nginx)
    except RuntimeError:
        raise ValueError("Could not read the loaded configuration with nginx -T. "
                         "Run with sudo, or pass --snippet and --server-name.")


def find_config(files):
    found = list(dict.fromkeys(path for path, body in files if DIRECTIVE.search(body)))
    if not found:
        raise ValueError("No ssl_protocols directive is set. Add 'ssl_protocols TLSv1.2 TLSv1.3;' "
                         "to the http block, then run again.")
    if len(found) > 1:
        raise ValueError("Several files set ssl_protocols. Choose the one for your listener with --snippet: "
                         + ", ".join(map(str, found)))
    return found[0]


def active_snippet(nginx, path):
    if not any(name == path for name, _ in loaded_files(nginx)):
        raise ValueError("The file is absent from the configuration loaded by nginx -T")


TOKEN = re.compile(r"""\s+|\#[^\n]*|([;{}])|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|((?:[^\s;{}"'\\]|\\.)+)""", re.S)


def parse(text):
    """Parse Nginx configuration text into [name, arguments, children or None] entries."""
    root, stack, words = [], [], []
    for match in TOKEN.finditer(text):
        mark = match[1]
        if mark is None:
            word = next((group for group in match.groups()[1:] if group is not None), None)
            if word is not None:
                words.append(word)
        elif mark == "}":
            words = []
            if stack:
                stack.pop()
        elif words:
            entry = [words[0], words[1:], [] if mark == "{" else None]
            (stack[-1][2] if stack else root).append(entry)
            if mark == "{":
                stack.append(entry)
            words = []
    return root


def server_blocks(entries):
    for name, _, children in entries:
        if children is not None:
            if name == "server":
                yield children
            yield from server_blocks(children)


def listen_address(value):
    """Return the local (address, port) to connect to for a listen value."""
    if value.startswith("unix:"):
        return None
    if value.isdigit():
        return "127.0.0.1", int(value)
    host, _, port = value.rpartition(":") if re.search(r":\d+$", value) else (value, "", "443")
    host = host.strip("[]")
    if host in {"*", "0.0.0.0", ""}:
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    return (host, int(port)) if 1 <= int(port) <= 65535 else None


def listeners(files, path):
    """Find the TLS listeners governed by the ssl_protocols directive in path."""
    def directives(block, name):
        return [arguments for entry, arguments, _ in block if entry == name]

    def decode(body):
        return body.decode("utf-8", errors="replace")

    chosen = next(body for name, body in files if name == path)
    own = [block for block in server_blocks(parse(decode(chosen))) if directives(block, "ssl_protocols")]
    found = []
    for name, body in files:
        for block in own if own else server_blocks(parse(decode(body))):
            if not own and directives(block, "ssl_protocols"):
                continue  # this server sets its own policy in another place
            legacy_ssl = ["on"] in directives(block, "ssl")
            targets = [listen_address(arguments[0]) for arguments in directives(block, "listen")
                       if arguments and (legacy_ssl or "ssl" in arguments[1:])]
            targets = sorted((target for target in targets if target), key=lambda target: ":" in target[0])
            names = [word for arguments in directives(block, "server_name") for word in arguments
                     if word and word != "_" and not re.search(r"[*~$]", word)]
            if targets and names and (targets[0], names) not in found:
                found.append((targets[0], names))
        if own:
            break
    if not found:
        raise ValueError("No TLS server block with a plain server_name was found. Pass --server-name.")
    return found


def handshake(context, address, port, name, version=None):
    context.minimum_version = version or ssl.TLSVersion.TLSv1_2
    context.maximum_version = version or ssl.TLSVersion.MAXIMUM_SUPPORTED
    with socket.create_connection((address, port), timeout=2) as connection:
        try:
            with context.wrap_socket(connection, server_hostname=name) as tls:
                if version and tls.version() != version.name.replace("_", "."):
                    raise RuntimeError(f"Unexpected protocol: {tls.version()}")
        except ssl.SSLCertVerificationError as exc:
            raise CertificateError(f"certificate check failed for {name} ({exc.verify_message})")
        except ssl.SSLError as exc:
            label = version.name.replace("TLSv", "TLS ").replace("_", ".") if version else "TLS 1.2 or later"
            raise RuntimeError(f"{name} on port {port} did not negotiate {label} ({exc.reason or exc}). Another "
                               "ssl_protocols directive or the server's TLS library may limit this listener.")


def atomic_write(path, content, metadata_source):
    with tempfile.TemporaryDirectory(prefix=".pqc-stage-", dir=path.parent) as directory:
        staged = Path(directory, "config")
        staged.write_bytes(content)
        info = metadata_source.stat()
        os.chown(staged, info.st_uid, info.st_gid)
        shutil.copystat(metadata_source, staged)
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(staged, path)


def apply_change(nginx, path, before, after, verify_endpoint):
    backup_dir = Path(tempfile.mkdtemp(prefix="pqc-nginx-", dir="/var/tmp"))
    backup = backup_dir / path.name
    shutil.copy2(path, backup)
    info = path.stat()
    os.chown(backup, info.st_uid, info.st_gid)
    print(f"Backup: {backup}", flush=True)
    if backup.read_bytes() != before or path.read_bytes() != before:
        raise RuntimeError("Snippet changed during preflight. Run again after the other update finishes.")

    reloaded = False
    try:
        atomic_write(path, after, backup)
        nginx_run(nginx, "-t")
        reloaded = True
        nginx_run(nginx, "-s", "reload")
        for attempt in range(20):
            try:
                verify_endpoint()
                return
            except (OSError, RuntimeError):
                if attempt == 19:
                    raise
                time.sleep(0.5)
    except BaseException:
        current = path.read_bytes()
        if current == after:
            atomic_write(path, before, backup)
            if reloaded:
                nginx_run(nginx, "-t")
                nginx_run(nginx, "-s", "reload")
            print("Original configuration restored.", flush=True)
        elif current != before:
            raise RuntimeError(f"Snippet changed concurrently. Inspect it and the backup at {backup}.")
        raise


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snippet", "--config", type=Path, dest="snippet",
                        help="Nginx file that sets ssl_protocols (default: found with nginx -T)")
    parser.add_argument("--server-name", help="certificate name to verify (default: every TLS server block found)")
    parser.add_argument("--port", type=int, default=443, help="listener port, used with --server-name")
    parser.add_argument("--address", default="127.0.0.1", help="loopback IP of the listener, used with --server-name")
    parser.add_argument("--ca-file", help="PEM trust bundle for an internal certificate")
    parser.add_argument("--apply", action="store_true", help="write, reload, verify, and roll back on failure")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        nginx = shutil.which("nginx")
        files = None if args.snippet and args.server_name else read_loaded(nginx)
        path = args.snippet.resolve(strict=True) if args.snippet else find_config(files)
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Use a regular configuration file without hard links")
        if not ipaddress.ip_address(args.address).is_loopback or not 1 <= args.port <= 65535:
            raise ValueError("Use a loopback address and a port from 1 to 65535")
        with path.open("rb") as stream:
            before = stream.read(65537)
        if len(before) > 65536:
            raise ValueError("The file exceeds 64 KiB")
        after, current, target = updated_config(before)
        print(f"{path}: {current.decode()} → {target.decode()}", flush=True)
        if args.server_name:
            servers = [((args.address, args.port), [args.server_name])]
        elif not any(name == path for name, _ in files):
            raise ValueError("The file is absent from the configuration loaded by nginx -T")
        else:
            servers = listeners(files, path)
        for (address, port), names in servers:
            print(f"Listener: {names[0]} at {address} port {port}", flush=True)
        if not args.apply:
            return
        if os.geteuid() != 0:
            raise ValueError("Apply requires root access for Nginx validation and reload")
        if not nginx or not ssl.HAS_TLSv1_3:
            raise ValueError("Apply requires Nginx on PATH and Python with TLS 1.3 support")
        if path.parent.stat().st_uid != 0 or path.parent.stat().st_mode & 0o022 or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
            raise ValueError("The file and its directory must be root-owned and writable only by root")
        lock_path = Path("/run/lock/pqc-nginx-apply.lock")
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if path.read_bytes() != before:
                raise ValueError("The file changed during preview. Run again.")
            active_snippet(nginx, path)
            context = ssl.create_default_context(cafile=args.ca_file)
            versions = [ssl.TLSVersion.TLSv1_3]
            if b"TLSv1.2" in target.split():
                versions.append(ssl.TLSVersion.TLSv1_2)
            hint = "Check --server-name, and pass --ca-file for a private CA."

            def check(version_list, skip):
                """Verify one certificate name per server block.

                skip names the failures that set a block aside instead of stopping
                the run: CertificateError alone, or every connection failure.
                """
                passed, skipped = [], []
                for (address, port), names in servers:
                    problem = None
                    for name in names:
                        try:
                            for version in version_list:
                                handshake(context, address, port, name, version)
                            passed.append(((address, port), [name]))
                            problem = None
                            break
                        except skip as exc:
                            problem = exc
                            if not isinstance(exc, CertificateError):
                                break
                    if problem:
                        skipped.append(str(problem))
                if not passed:
                    raise CertificateError(f"No listener could be verified: {skipped[0]}. {hint}")
                return passed, skipped

            # A listener limited to TLS 1.1 or older rejects a modern client, so its
            # certificate is checked after the reload, with rollback on failure.
            legacy_only = not {b"TLSv1.2", b"TLSv1.3"} & set(current.split())
            skipped = []
            if legacy_only:
                print("The listeners accept only retired TLS versions. Certificates are checked after the reload.", flush=True)
            else:
                servers, skipped = check([None], (OSError, RuntimeError))
            verified = []

            def verify_endpoint():
                verified[:] = check(versions, CertificateError if legacy_only else ())

            if before == after:
                verify_endpoint()
            else:
                apply_change(nginx, path, before, after, verify_endpoint)
            servers, late = verified
            for problem in skipped + late:
                print(f"Skipped: {problem}", flush=True)
            labels = " and ".join(version.name.replace("TLSv", "TLS ").replace("_", ".") for version in versions)
            print(f"Verified {labels} on {len(servers)} listener(s).")
            print("Next: hybrid post-quantum key exchange needs OpenSSL 3.5 or newer behind Nginx. "
                  "Run pqc-ready.py against this endpoint for the recommendation.")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        parser.exit(1, f"TLS upgrade stopped: {exc or 'interrupted'}\n")


if __name__ == "__main__":
    main()
