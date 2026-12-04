# PQC Ready

PQC Ready inventories cryptography on a server, in local source trees, and at explicitly supplied TLS endpoints. Run one command to produce an HTML report for review and JSON for CI or internal tooling. Use the results to identify migration work and prioritize data that must remain confidential for years.

## Requirements

- Python 3.8 or newer with its standard library. No Python packages or root access required.
- An OpenSSL executable on `PATH` for the optional hybrid TLS check. The executable must support `X25519MLKEM768` to complete that probe.
- Read access to the source trees you scan and network access to the endpoints you supply.

## Quick start

Place [pqc-ready.py](pqc-ready.py) alongside this README. Run the following from that directory, replacing the repository path and hostname with your own:

```bash
python3 pqc-ready.py --repo /srv/my-app --endpoint app.example.com:443 --output pqc-report
```

Open `pqc-report/report.html` in a browser. Use `pqc-report/report.json` for automated review or private archiving. The output directory must be new. Omit `--output` to create a fresh temporary directory and print the report paths.

| Use case | Command |
| --- | --- |
| Inventory the current host’s crypto runtimes | `python3 pqc-ready.py` |
| Scan a local checkout without contacting endpoints | `python3 pqc-ready.py --repo /srv/my-app` |
| Check a public TLS endpoint | `python3 pqc-ready.py --endpoint app.example.com:443` |
| Check an internal endpoint using a private CA | `python3 pqc-ready.py --endpoint app.internal.example.com:443 --ca-file internal-ca.pem` |
| Scan two repos and two endpoints | `python3 pqc-ready.py --repo ./frontend --repo ./api --endpoint app.example.com --endpoint api.example.com` |

Run the host inventory inside each container or environment whose runtime you want to check, provided it has Python. If a CDN or load balancer terminates TLS, check the edge and any directly reachable origin TLS endpoint separately.

## Apply a TLS upgrade on Nginx

On Linux, the companion script can update an existing Nginx include that contains only a single `ssl_protocols` directive, comments, and blank lines. Use the include that governs your listener, commonly in the `http` or default server context. Run on the Nginx host where the default `nginx -T` and `nginx -s reload` commands target the intended instance. Use the hostname on that listener’s certificate, even though the verification connection goes directly to loopback.

Preview the change:

```bash
python3 pqc-nginx-apply.py --snippet /etc/nginx/snippets/tls-protocols.conf --server-name app.example.com
```

Apply, reload, and verify with one command:

```bash
sudo python3 pqc-nginx-apply.py --snippet /etc/nginx/snippets/tls-protocols.conf --server-name app.example.com --apply
```

The updater enables TLS 1.2 and TLS 1.3, removes older protocol versions, and preserves a TLS 1.3-only policy if one is already configured. Confirm that clients sharing the listener can use TLS 1.2 or later before applying. Supply `--port` for a nonstandard listener, `--address ::1` for IPv6 loopback, or `--ca-file internal-ca.pem` for a private CA.

The updater checks that Nginx loads the snippet and verifies the listener’s certificate before writing. It saves a private backup under `/var/tmp`, checks the edited configuration with `nginx -t`, reloads, and verifies the expected TLS versions. If validation, reload, or verification fails, it attempts to restore the backup and reload the original configuration as needed. Use the printed backup path if an interruption or service failure requires manual recovery. Run changes outside concurrent configuration deployments.

This updater applies a TLS protocol policy. Hybrid post-quantum key exchange depends on the TLS terminator and its crypto library. Use the audit command to verify hybrid negotiation after changes to those components. Managed CDNs, load balancers, and other server stacks require their own update paths.

## Track long-lived sensitive data

Create an `assets.json` file with the data categories you need to protect. Use a label for each category and record the protection in place for each copy, including backups where relevant.

```json
[
  {
    "name": "Customer database backups",
    "owner": "Platform Engineering",
    "confidentiality_years": 10,
    "in_transit": "TLS 1.3 to backup storage",
    "at_rest": "Object storage encryption with a managed KMS key"
  }
]
```

```bash
python3 pqc-ready.py --assets assets.json --repo /srv/my-app --endpoint app.example.com
```

Only `name` is required. Use a nonnegative integer for `confidentiality_years`, or omit it or set it to `null` when the lifetime is unknown. The report lists assets with longer confidentiality lifetimes first. These inventory entries are supplied by your team and should be confirmed with the people who own the data and keys.

## Interpret the report

| Result | What it tells you |
| --- | --- |
| TLS 1.3 **verified** | The scanner completed a TLS 1.3 connection and verified the certificate and endpoint identity. Older protocols may still be enabled. |
| **Verified X25519MLKEM768** | OpenSSL observed that hybrid key exchange on a verified TLS 1.3 connection. Certificate signatures and downstream connections require separate review. |
| Hybrid **inconclusive** | The scanner did not observe verified hybrid negotiation. Check connectivity, certificate trust, client capabilities, and the configuration of the TLS terminator. |
| Hybrid **skipped** | The OpenSSL executable or a required group or option was unavailable. Repeat from a client that supports the probe. |
| **Certificate verification failed** | Check the hostname, certificate validity and chain, and the trust store. Supply a PEM CA bundle with `--ca-file` when the endpoint uses a private CA. |
| **Repository signal** | A pattern matched a file. Check the referenced line and trace the dependency or configuration to the deployed application. |

Source scanning covers common source files, configuration formats, and dependency manifests. It reports the first match per category in each file and skips files over 1 MiB, symlinked source files, and common generated or vendored directories. Comments and inactive code can match. The host inventory reports the Python TLS library and the OpenSSL executable it finds, while services on the same machine may use different runtimes.

Direct TLS over TCP is supported. Use an endpoint’s TLS listener, such as HTTPS on port 443. Protocols that upgrade to TLS with STARTTLS and QUIC are outside the scan scope.

## Run responsibly

The endpoint probe performs ordinary TLS handshakes and can be used to gather information about a reachable service. Scan endpoints you own or are authorized to assess. The scanner contacts only the endpoints you provide and writes its reports locally. Keep the HTML, JSON, and asset inventory private because they may include internal hostnames, repository paths, and descriptions of sensitive data. If you expose this scanner as a service, restrict endpoint inputs to verified assets and use access controls for the reports.

For CI, run from an environment with access to the intended endpoints and publish reports as private build artifacts. A successful exit means the reports were written. Evaluate readiness using the JSON results and your own deployment policy.

## Command reference

| Option | Behavior |
| --- | --- |
| `--repo PATH` | Scan a local source tree. Repeat to scan multiple trees. |
| `--endpoint HOST[:PORT]` | Test a direct TLS endpoint. Defaults to port 443. Repeat for more endpoints. Use brackets for IPv6, such as `[::1]:443`. |
| `--assets PATH` | Include a JSON array of data inventory entries. |
| `--ca-file PATH` | Supply a PEM trust bundle for endpoint verification. |
| `--output PATH` | Write both reports to a new directory. |
| `--timeout SECONDS` | Timeout for connection operations and OpenSSL commands. Defaults to 5 seconds. |
| `--max-files COUNT` | Limit scanned text files per repository. Defaults to 10,000. |
| `--help` | Show available options. |
