#!/usr/bin/env python3
"""Inventory cryptography and check post-quantum migration readiness.

Requires Python 3.8+. OpenSSL is optional for the hybrid TLS test.
Run with --help for examples. Reports are written to a new local directory.
"""
import argparse
from datetime import datetime, timezone
import html
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

GROUP = "X25519MLKEM768"
MAX_BYTES = 1024 * 1024
SOURCE_TYPES = set(".py .js .ts .mjs .cjs .jsx .tsx .java .kt .go .rs .rb .php .cs .c .cpp .h .hpp .swift .json .toml .yaml .yml .xml .conf .ini .cfg .tf .gradle .kts .csproj .sh".split())
MANIFESTS = set("go.mod go.sum gemfile gemfile.lock cargo.lock package-lock.json pnpm-lock.yaml yarn.lock composer.lock poetry.lock uv.lock pipfile pipfile.lock dockerfile makefile".split())
SKIP_DIRS = set(".git .hg .svn node_modules vendor target dist build .venv venv .next __pycache__ .ssh .aws".split())
RULES = [
    ("Classical public-key cryptography", re.compile(r"\b(?:RSA(?:[_-]?(?:2048|3072|4096|OAEP|PSS))?|ECDSA|ECDH|X25519|Ed25519|secp256r1|P-256|RS256|ES256|ssh-rsa|generateKeyPair(?:Sync)?)\b", re.I),
     "Trace this use to its owner and purpose. Prioritize key exchange and key wrapping that protect long-lived data."),
    ("Older TLS configuration reference", re.compile(r"\b(?:TLSv1(?:[._][012])?|TLS[_-]?1[._][012]|VersionTLS1[012]|TLSv1_[012]|SslProtocols\.Tls(?:11|12)?|TLS1_[012]_VERSION)\b", re.I),
     "Confirm the effective minimum TLS version and plan a TLS 1.3 rollout where client compatibility allows."),
    ("Cryptographic library reference", re.compile(r"(?<![\w-])(?:openssl|libssl|libsodium|cryptography|pycryptodome|bouncycastle|bcprov[\w-]*|rustls|webpki|crypto/tls|golang\.org/x/crypto|node:crypto|System\.Security\.Cryptography|javax\.crypto|jose|ring)(?![\w-])", re.I),
     "Record the resolved version, provider, and deployment location. Check vendor support for hybrid key exchange."),
    ("Post-quantum cryptography reference", re.compile(r"\b(?:ML[-_]?KEM(?:[-_]?\d+)?|ML[-_]?DSA(?:[-_]?\d+)?|SLH[-_]?DSA|X25519MLKEM768|liboqs|oqs-provider|kyber|dilithium)\b", re.I),
     "Confirm which deployed components use this algorithm and verify interoperability."),
    ("Encryption or key management reference", re.compile(r"\b(?:AES(?:[-_]?256)?|aes-256-gcm|ChaCha20Poly1305|EncryptAtRest|storage_encrypted|kms_key_id|kms_key_arn|server_side_encryption|diskEncryptionSetId)\b", re.I),
     "Confirm which assets and backups are covered and how their encryption keys are wrapped and rotated."),
]


def parse_endpoint(value):
    try:
        if any(ch.isspace() or ord(ch) < 32 for ch in value):
            raise ValueError()
        url = urlsplit(value if "://" in value else "tls://" + value)
        if url.scheme not in {"tls", "https"} or url.path not in {"", "/"}:
            raise ValueError()
        if url.username is not None or url.password is not None or url.query or url.fragment:
            raise ValueError()
        host = url.hostname
        port = url.port if url.port is not None else 443
        if not host or not 1 <= port <= 65535:
            raise ValueError()
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            host = host.rstrip(".").encode("idna").decode("ascii")
            if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) for label in host.split(".")):
                raise ValueError()
        return host, port
    except (ValueError, UnicodeError):
        raise argparse.ArgumentTypeError("use a DNS name or IP and port, such as example.com:443 or [::1]:443")


def command(args, timeout):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout)


def host_inventory(openssl, timeout):
    version = "Unavailable"
    if openssl:
        try:
            result = command([openssl, "version"], timeout)
            if result.returncode == 0 and result.stdout.strip():
                version = result.stdout.strip().splitlines()[0][:250]
        except (OSError, subprocess.TimeoutExpired):
            pass
    nginx_library = "Nginx not found on PATH"
    nginx = shutil.which("nginx")
    if nginx:
        nginx_library = "Unavailable"
        try:
            lines = [line.strip() for line in command([nginx, "-V"], timeout).stdout.splitlines()]
            nginx_library = next((line[len("built with "):][:250] for line in lines if line.startswith("built with ")), nginx_library)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {
        "System": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "Python": platform.python_version(),
        "Python TLS library": ssl.OPENSSL_VERSION,
        "OpenSSL CLI": version,
        "Nginx TLS library": nginx_library,
        "Python TLS 1.3 capability": ssl.HAS_TLSv1_3,
    }


def tls_handshake(host, port, timeout, cafile, *, tls13=False):
    try:
        context = ssl.create_default_context(cafile=cafile)
        if tls13:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {"status": "verified", "protocol": tls.version(), "cipher": tls.cipher()[0],
                        "certificate_expires": cert.get("notAfter")}
    except ssl.SSLCertVerificationError:
        return {"status": "certificate verification failed"}
    except (TimeoutError, socket.gaierror) as exc:
        return {"status": "inconclusive", "detail": type(exc).__name__}
    except ssl.SSLError as exc:
        return {"status": "inconclusive", "detail": exc.reason or type(exc).__name__}
    except OSError as exc:
        return {"status": "inconclusive", "detail": type(exc).__name__}


def hybrid_handshake(openssl, host, port, timeout, cafile):
    if not openssl:
        return "Skipped (OpenSSL CLI unavailable)"
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    args = [openssl, "s_client", "-connect", address, "-brief", "-tls1_3",
            "-groups", GROUP, "-verify", "10", "-verify_return_error"]
    try:
        ipaddress.ip_address(host)
        args += ["-verify_ip", host, "-noservername"]
    except ValueError:
        args += ["-verify_hostname", host, "-servername", host]
    if cafile:
        args += ["-CAfile", cafile, "-no-CApath", "-no-CAstore"]
    try:
        result = command(args, timeout)
    except (OSError, subprocess.TimeoutExpired):
        return "Inconclusive (OpenSSL could not complete the probe)"
    protocol = re.search(r"(?m)^Protocol version:\s*TLSv1\.3\s*$", result.stdout)
    verified = re.search(r"(?m)^Verification:\s*OK\s*$", result.stdout)
    negotiated = re.search(r"(?im)^(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*" + GROUP + r"\b", result.stdout)
    if result.returncode == 0 and protocol and verified and negotiated:
        return "Verified " + GROUP
    if re.search(r"(?i)Call to SSL_CONF_cmd.*failed|group .*cannot be set|unknown option", result.stdout):
        return "Skipped (required OpenSSL group or option unavailable)"
    return "Inconclusive (verified hybrid negotiation was not observed)"


def endpoint_inventory(target, timeout, cafile, openssl):
    host, port = target
    default = tls_handshake(host, port, timeout, cafile)
    tls13 = default if default.get("protocol") == "TLSv1.3" else (
        tls_handshake(host, port, timeout, cafile, tls13=True) if ssl.HAS_TLSv1_3
        else {"status": "untested (Python TLS library lacks TLS 1.3)"})
    hybrid = hybrid_handshake(openssl, host, port, timeout, cafile)
    return {"host": host, "port": port, "default_tls": default, "tls_1_3": tls13, "hybrid": hybrid}


def source_inventory(root, file_limit):
    report = {"root": str(root), "scanned": 0, "skipped_large": 0, "skipped_binary": 0,
              "read_errors": 0, "limit_reached": False, "signals": []}

    def walk_error(_error):
        report["read_errors"] += 1

    for directory, dirs, files in os.walk(root, onerror=walk_error, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name.lower() not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(directory, name)
            lower = name.lower()
            if not (lower in MANIFESTS or path.suffix.lower() in SOURCE_TYPES
                    or lower.startswith("requirements") and lower.endswith(".txt")):
                continue
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_size > MAX_BYTES:
                    report["skipped_large"] += 1
                    continue
                if report["scanned"] >= file_limit:
                    report["limit_reached"] = True
                    return report
                with path.open("rb") as stream:
                    data = stream.read(MAX_BYTES + 1)
            except OSError:
                report["read_errors"] += 1
                continue
            if len(data) > MAX_BYTES:
                report["skipped_large"] += 1
                continue
            if b"\0" in data:
                report["skipped_binary"] += 1
                continue
            report["scanned"] += 1
            source = data.decode("utf-8", errors="replace")
            for category, pattern, _ in RULES:
                match = pattern.search(source)
                if match:
                    report["signals"].append({"category": category, "file": path.relative_to(root).as_posix(),
                                              "line": source.count("\n", 0, match.start()) + 1})
    return report


def load_assets(path):
    if not path:
        return []
    assets = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(assets, list):
        raise ValueError("asset inventory must be a JSON array")
    fields = {"name", "owner", "confidentiality_years", "in_transit", "at_rest"}
    for asset in assets:
        if not isinstance(asset, dict) or not fields.issuperset(asset) or not isinstance(asset.get("name"), str) or not asset["name"].strip():
            raise ValueError("each asset needs a name and may include owner, confidentiality_years, in_transit, and at_rest")
        for field in ("owner", "in_transit", "at_rest"):
            if field in asset and not isinstance(asset[field], str):
                raise ValueError(f"{field} must be text")
        years = asset.get("confidentiality_years")
        if years is not None and (type(years) is not int or years < 0):
            raise ValueError("confidentiality_years must be a nonnegative integer or null")
    return sorted(assets, key=lambda asset: (asset.get("confidentiality_years") is None,
                                              -(asset.get("confidentiality_years") or 0)))


def actions(report):
    items = []
    assets = report["assets"]
    if not assets or any(not asset.get(field) for asset in assets for field in ("in_transit", "at_rest")) or any(asset.get("confidentiality_years") is None for asset in assets):
        items.append("Document confidentiality lifetime, transit encryption, and at-rest encryption for sensitive data and backups.")
    if any(item["tls_1_3"]["status"] != "verified" for item in report["endpoints"]):
        items.append("Resolve endpoint verification or connectivity gaps and confirm TLS 1.3 at the TLS terminator.")
    if any(not item["hybrid"].startswith("Verified ") for item in report["endpoints"]):
        items.append(f"Follow the hybrid key exchange recommendation below to enable and verify {GROUP}. Trace any proxy-to-origin TLS hops separately.")
    categories = {signal["category"] for repo in report["repositories"] for signal in repo["signals"]}
    items.extend(action for category, _, action in RULES if category in categories)
    return items


def hybrid_recommendation(report):
    """Describe how to reach hybrid post-quantum key exchange from the observed state."""
    endpoints = report["endpoints"]
    done = [f"{item['host']}:{item['port']}" for item in endpoints if item["hybrid"].startswith("Verified ")]
    pending = [f"{item['host']}:{item['port']}" for item in endpoints if not item["hybrid"].startswith("Verified ")]
    if endpoints and not pending:
        return {"status": f"Verified {GROUP} on every supplied endpoint.", "endpoints_verified": done, "endpoints_pending": [],
                "steps": ["Keep the TLS library and group configuration under change control so that upgrades preserve hybrid key exchange.",
                          "Plan certificate signature migration separately. Hybrid key exchange protects session keys only."]}
    library = report["host"]["Nginx TLS library"]
    number = re.search(r"OpenSSL (\d+)\.(\d+)", library)
    if number and (int(number[1]), int(number[2])) >= (3, 5):
        first = f"This host's Nginx uses {library}, which supports {GROUP}. No library upgrade is needed here."
    elif number:
        first = (f"This host's Nginx uses {library}. Move Nginx to a build linked against OpenSSL 3.5 or newer, "
                 "for example by upgrading to an operating system release that ships it. Test the upgrade on a staging host first.")
    else:
        first = (f"Confirm that the TLS terminator uses a library with {GROUP} support, such as OpenSSL 3.5 or newer. "
                 "Run this scan on the terminator host to record the Nginx TLS library.")
    return {
        "status": ("Hybrid key exchange was not verified on: " + ", ".join(pending) + "." if pending
                   else "No endpoint was supplied, so hybrid key exchange is untested."),
        "endpoints_verified": done,
        "endpoints_pending": pending,
        "steps": [
            "Hybrid key exchange protects recorded traffic from later decryption by a quantum computer. Start with endpoints that carry data with a long confidentiality lifetime.",
            "Enable TLS 1.3 first. Hybrid groups are negotiated only in TLS 1.3. On Nginx, pqc-nginx-apply.py --apply sets that policy.",
            first,
            f"On Nginx, offer the hybrid group first and keep classical groups for older clients: ssl_ecdh_curve {GROUP}:X25519:prime256v1;",
            "For a managed load balancer or CDN in front of the server, hybrid support is set by the provider. Check its TLS policy options.",
            f"Run this scan again from a client with OpenSSL 3.5 or newer and confirm the result reads Verified {GROUP}.",
        ],
    }


def render_html(report):
    def esc(value):
        return html.escape(str(value))

    def summary(result):
        return esc(" · ".join(str(result[key]) for key in ("status", "protocol", "cipher", "certificate_expires", "detail")
                             if result.get(key)))

    out = ["""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-quantum readiness</title><style>
body{font:16px/1.55 system-ui,sans-serif;max-width:76rem;margin:3rem auto;padding:0 1rem;color:#18243a;background:#f5f7fb}
h1,h2,h3{line-height:1.2} section{background:white;border:1px solid #dbe2ef;border-radius:12px;padding:1.2rem;margin:1rem 0}
table{width:100%;border-collapse:collapse;text-align:left} th,td{padding:.55rem;border-bottom:1px solid #dbe2ef;vertical-align:top}
.scroll{overflow:auto} code,td{overflow-wrap:anywhere}
</style><main><h1>Post-quantum readiness</h1>""", f"<p>Generated {esc(report['generated_at'])}</p>"]
    out.append("<section><h2>Migration actions</h2><ol>")
    out.extend(f"<li>{esc(action)}</li>" for action in report["actions"])
    out.append("</ol></section>")
    out.append(f"<section><h2>Hybrid post-quantum key exchange</h2><p>{esc(report['hybrid_recommendation']['status'])}</p><ol>")
    out.extend(f"<li>{esc(step)}</li>" for step in report["hybrid_recommendation"]["steps"])
    out.append("</ol></section>")
    out.append("<section><h2>Sensitive data inventory</h2>")
    if report["assets"]:
        out.append("<div class=scroll><table><tr><th>Data</th><th>Owner</th><th>Confidentiality (years)</th><th>In transit</th><th>At rest</th></tr>")
        for asset in report["assets"]:
            out.append("<tr>" + "".join(f"<td>{esc(asset.get(key) if asset.get(key) is not None else 'Unrecorded')}</td>"
                       for key in ("name", "owner", "confidentiality_years", "in_transit", "at_rest")) + "</tr>")
        out.append("</table></div>")
    else:
        out.append("<p>Supply a data inventory with <code>--assets</code>.</p>")
    out.append("</section><section><h2>Host crypto runtimes</h2><dl>")
    out.extend(f"<dt>{esc(key)}</dt><dd>{esc(value)}</dd>" for key, value in report["host"].items())
    out.append("</dl></section><section><h2>TLS endpoints</h2>")
    if not report["endpoints"]:
        out.append("<p>No endpoints supplied.</p>")
    for item in report["endpoints"]:
        out.append(f"<h3>{esc(item['host'])} · port {item['port']}</h3><dl>"
                   f"<dt>Default handshake</dt><dd>{summary(item['default_tls'])}</dd>"
                   f"<dt>TLS 1.3</dt><dd>{summary(item['tls_1_3'])}</dd>"
                   f"<dt>Hybrid key exchange</dt><dd>{esc(item['hybrid'])}</dd></dl>")
    out.append("</section><section><h2>Repository signals</h2>")
    if not report["repositories"]:
        out.append("<p>No repositories supplied.</p>")
    for repo in report["repositories"]:
        out.append(f"<h3>{esc(repo['root'])}</h3><p>{repo['scanned']} files scanned. "
                   f"{repo['skipped_large']} oversized, {repo['skipped_binary']} binary, "
                   f"{repo['read_errors']} read errors. Scan limit reached: {repo['limit_reached']}.</p>")
        out.append("<div class=scroll><table><tr><th>Signal</th><th>First match per file</th></tr>")
        for signal in repo["signals"]:
            out.append(f"<tr><td>{esc(signal['category'])}</td><td><code>{esc(signal['file'])}:{signal['line']}</code></td></tr>")
        out.append("</table></div>")
    out.append("</section><section><h2>Scope</h2><ul>")
    out.extend(f"<li>{esc(note)}</li>" for note in report["scope"])
    out.append("</ul></section></main></html>")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Example: python3 pqc-ready.py --repo . --endpoint example.com:443")
    parser.add_argument("--repo", action="append", type=Path, default=[], help="local source tree (repeatable)")
    parser.add_argument("--endpoint", action="append", type=parse_endpoint, default=[], help="explicit direct TLS host:port (repeatable)")
    parser.add_argument("--assets", type=Path, help='JSON array such as [{"name":"Backups","confidentiality_years":10,"owner":"Ops","in_transit":"Unknown","at_rest":"KMS"}]')
    parser.add_argument("--ca-file", type=Path, help="PEM trust bundle for internal endpoints")
    parser.add_argument("--output", type=Path, help="new output directory (default: fresh temporary directory)")
    parser.add_argument("--timeout", type=int, default=5, help="seconds per connection or OpenSSL command (default: 5)")
    parser.add_argument("--max-files", type=int, default=10000, help="text files per repository (default: 10000)")
    args = parser.parse_args()
    if args.timeout < 1 or args.max_files < 1:
        parser.error("--timeout and --max-files must be positive")
    try:
        roots = list(dict.fromkeys(root.resolve(strict=True) for root in args.repo))
        if any(not root.is_dir() for root in roots):
            parser.error("--repo must be a directory")
        assets = load_assets(args.assets)
        cafile = str(args.ca_file.resolve(strict=True)) if args.ca_file else None
        if cafile:
            ssl.create_default_context(cafile=cafile)
        if args.output and args.output.exists():
            parser.error("--output must be a new directory")
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    openssl = shutil.which("openssl")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": host_inventory(openssl, args.timeout),
        "assets": assets,
        "endpoints": [endpoint_inventory(target, args.timeout, cafile, openssl)
                      for target in dict.fromkeys(args.endpoint)],
        "repositories": [source_inventory(root, args.max_files) for root in roots],
        "scope": [
            "Host inventory covers the Python runtime and OpenSSL executable on PATH. Service binaries and container images may use other libraries.",
            "TLS tests use direct TLS over TCP on explicitly supplied hosts. Each result applies to the observed connection. Hybrid key exchange and certificate signatures are separate migration tasks.",
            "Source matches are heuristics. They can include comments or inactive code. Only supported text files up to 1 MiB are scanned, with common generated and vendored trees excluded.",
            "Transit and at-rest data protection entries come from the supplied asset inventory.",
        ],
    }
    report["actions"] = actions(report)
    report["hybrid_recommendation"] = hybrid_recommendation(report)
    try:
        if args.output:
            output = args.output.resolve()
            output.mkdir(mode=0o700)
        else:
            output = Path(tempfile.mkdtemp(prefix="pqc-ready-"))
        for name, content in (("report.json", json.dumps(report, indent=2) + "\n"),
                              ("report.html", render_html(report))):
            with (output / name).open("x", encoding="utf-8") as stream:
                stream.write(content)
    except OSError as exc:
        parser.exit(1, f"Could not write the report: {exc}\n")
    print(f"HTML report: {output / 'report.html'}")
    print(f"JSON report: {output / 'report.json'}")


if __name__ == "__main__":
    main()
