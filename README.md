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

On Linux, one command updates the `ssl_protocols` directive in your Nginx configuration, reloads Nginx, and verifies the result. Run it as root on the Nginx host, such as a cloud virtual server:

```bash
curl -fsSL https://raw.githubusercontent.com/lewisjohnvillamor/Open-pqc-fix/main/install.sh | sudo sh
```

The installer saves both scripts to `/usr/local/lib/pqc-ready` and runs the updater. It requires `python3`, `nginx`, and `curl`. To see the planned change without writing, add `--preview`:

```bash
curl -fsSL https://raw.githubusercontent.com/lewisjohnvillamor/Open-pqc-fix/main/install.sh | sudo sh -s -- --preview
```

If the scripts are already on the server, run the updater directly:

```bash
sudo python3 pqc-nginx-apply.py --apply
```

Omit `--apply` to preview. Options after `sh -s --` in the installer command are passed to the updater.

The updater reads the configuration that the default `nginx -T` command loads. It finds the file that sets `ssl_protocols`, such as `/etc/nginx/nginx.conf` on a stock install, and edits that one directive. The rest of the file stays unchanged. It also finds each TLS server block and verifies it over a local connection, using the first `server_name` that matches the block’s certificate. A server block whose certificate does not verify is reported as skipped. At least one must verify for the change to stay in place.

Use these options when the defaults do not fit:

| Situation | Option |
| --- | --- |
| Several loaded files set `ssl_protocols` | `--snippet PATH` selects the file for your listener. The updater lists the candidates. |
| Server names use only wildcards or patterns | `--server-name app.example.com` names the certificate to verify. Add `--port` or `--address ::1` for a nonstandard listener. |
| Certificates come from a private CA | `--ca-file internal-ca.pem` |

The file must contain exactly one `ssl_protocols` directive, written on its own line. If no loaded file sets the directive, add `ssl_protocols TLSv1.2 TLSv1.3;` to the `http` block and run the command again. A server block that sets its own `ssl_protocols` keeps its policy until you select its file with `--snippet`.

The updater enables TLS 1.2 and TLS 1.3, removes older protocol versions, and preserves a TLS 1.3-only policy if one is already configured. Confirm that clients sharing the listener can use TLS 1.2 or later before applying.

The updater checks that Nginx loads the file and verifies the listener’s certificate before writing. It saves a private backup under `/var/tmp`, checks the edited configuration with `nginx -t`, reloads, and verifies the expected TLS versions. If validation, reload, or verification fails, it attempts to restore the backup and reload the original configuration as needed. A listener limited to TLS 1.1 or older cannot complete the certificate check before the change, so the updater runs that check after the reload and restores the original file if it fails. Use the printed backup path if an interruption or service failure requires manual recovery. Run changes outside concurrent configuration deployments.

This updater applies a TLS protocol policy. Hybrid post-quantum key exchange depends on the TLS terminator and its crypto library, so the updater leaves it unchanged. The report from `pqc-ready.py` includes a hybrid key exchange recommendation with the steps for your host. Managed CDNs, load balancers, and other server stacks require their own update paths.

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
| **Hybrid post-quantum key exchange** section | Steps to enable and verify `X25519MLKEM768`, based on the endpoint results and the TLS library that Nginx on the scanned host uses. The JSON report holds the same content under `hybrid_recommendation`. |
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
