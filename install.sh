#!/bin/sh
# Download the Nginx TLS updater and run it on this server.
#
#   Apply:    curl -fsSL https://raw.githubusercontent.com/lewisjohnvillamor/Open-pqc-fix/main/install.sh | sudo sh
#   Preview:  curl -fsSL https://raw.githubusercontent.com/lewisjohnvillamor/Open-pqc-fix/main/install.sh | sudo sh -s -- --preview
#
# Options after "--" are passed to pqc-nginx-apply.py, such as --server-name or --ca-file.
set -eu

main() {
    base="${PQC_FIX_URL:-https://raw.githubusercontent.com/lewisjohnvillamor/Open-pqc-fix/main}"
    target="${PQC_FIX_DIR:-/usr/local/lib/pqc-ready}"

    if [ "$(id -u)" -ne 0 ]; then
        echo "Run as root, for example by piping to 'sudo sh'." >&2
        exit 1
    fi
    for tool in python3 nginx curl; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Missing required program: $tool" >&2
            exit 1
        fi
    done

    apply="--apply"
    if [ "${1:-}" = "--preview" ]; then
        apply=""
        shift
    fi

    staging="$(mktemp -d)"
    trap 'rm -rf "$staging"' EXIT
    for name in pqc-nginx-apply.py pqc-ready.py; do
        curl -fsSL --proto '=https' --tlsv1.2 "$base/$name" -o "$staging/$name"
        python3 -m py_compile "$staging/$name"
    done
    rm -rf "$staging/__pycache__"
    mkdir -p "$target"
    chmod 755 "$target"
    for name in pqc-nginx-apply.py pqc-ready.py; do
        install -m 755 "$staging/$name" "$target/$name"
    done
    echo "Installed to $target"

    # shellcheck disable=SC2086
    python3 "$target/pqc-nginx-apply.py" $apply "$@"
}

main "$@"
