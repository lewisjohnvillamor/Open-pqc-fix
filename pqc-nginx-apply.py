#!/usr/bin/env python3
"""Preview or apply a TLS 1.2/1.3 policy to an existing Nginx protocol snippet."""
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
        raise ValueError("Expected one standalone ssl_protocols directive")
    match = matches[0]
    remainder = original[:match.start()] + original[match.end():]
    if any(line.strip() and not line.lstrip().startswith(b"#") for line in remainder.splitlines()):
        raise ValueError("The snippet may contain only ssl_protocols, comments, and blank lines")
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


def active_snippet(nginx, path):
    config = nginx_run(nginx, "-T")
    files = re.findall(rb"(?m)^# configuration file (.+):$", config)
    if not any(Path(os.fsdecode(name)).resolve() == path for name in files):
        raise ValueError("The snippet is absent from the configuration loaded by nginx -T")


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


def verify(context, address, port, name, versions):
    for version in versions:
        context.minimum_version = version
        context.maximum_version = version
        with socket.create_connection((address, port), timeout=2) as connection:
            with context.wrap_socket(connection, server_hostname=name) as tls:
                if tls.version() != version.name.replace("_", "."):
                    raise RuntimeError(f"Unexpected protocol: {tls.version()}")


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
        for attempt in range(6):
            try:
                verify_endpoint()
                return
            except (OSError, RuntimeError):
                if attempt == 5:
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
    parser.add_argument("--snippet", type=Path, required=True, help="existing standalone ssl_protocols include")
    parser.add_argument("--server-name", required=True, help="certificate name for the local TLS listener")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--address", default="127.0.0.1", help="loopback IP of the Nginx listener")
    parser.add_argument("--ca-file", help="PEM trust bundle for an internal certificate")
    parser.add_argument("--apply", action="store_true", help="write, reload, verify, and roll back on failure")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        path = args.snippet.resolve(strict=True)
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Use a regular snippet file without hard links")
        if not ipaddress.ip_address(args.address).is_loopback or not 1 <= args.port <= 65535:
            raise ValueError("Use a loopback address and a port from 1 to 65535")
        with path.open("rb") as stream:
            before = stream.read(65537)
        if len(before) > 65536:
            raise ValueError("The snippet exceeds 64 KiB")
        after, current, target = updated_config(before)
        print(f"{path}: {current.decode()} → {target.decode()}", flush=True)
        if not args.apply:
            return
        if os.geteuid() != 0:
            raise ValueError("Apply requires root access for Nginx validation and reload")
        nginx = shutil.which("nginx")
        if not nginx or not ssl.HAS_TLSv1_3:
            raise ValueError("Apply requires Nginx on PATH and Python with TLS 1.3 support")
        if path.parent.stat().st_uid != 0 or path.parent.stat().st_mode & 0o022 or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
            raise ValueError("The snippet and its directory must be root-owned and writable only by root")
        lock_path = Path("/run/lock/pqc-nginx-apply.lock")
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if path.read_bytes() != before:
                raise ValueError("The snippet changed during preview. Run again.")
            active_snippet(nginx, path)
            context = ssl.create_default_context(cafile=args.ca_file)
            with socket.create_connection((args.address, args.port), timeout=2) as connection:
                with context.wrap_socket(connection, server_hostname=args.server_name):
                    pass
            versions = [ssl.TLSVersion.TLSv1_3]
            if b"TLSv1.2" in target.split():
                versions.append(ssl.TLSVersion.TLSv1_2)

            def verify_endpoint():
                verify(context, args.address, args.port, args.server_name, versions)

            if before == after:
                verify_endpoint()
            else:
                apply_change(nginx, path, before, after, verify_endpoint)
            print("Verified configured TLS versions on the local listener.")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        parser.exit(1, f"TLS upgrade stopped: {exc or 'interrupted'}\n")


if __name__ == "__main__":
    main()
