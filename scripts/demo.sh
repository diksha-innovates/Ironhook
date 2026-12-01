#!/usr/bin/env bash
# Build Ironhook, scan a throwaway folder that contains fake leaked secrets,
# then scan this repo itself (it should be clean).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cmake -B "$root/build" -S "$root" >/dev/null
cmake --build "$root/build" >/dev/null
bin="$root/build/ironhook"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Secrets are assembled at runtime so this script never contains a full token.
mkdir -p "$work/app"
{
  echo "AWS_KEY=AK""IAQ7ZP3MXA9TNB2WLC"
  echo "db_password = \"Zk3\$fQ9!xLm2Vb8Rt\""
  echo "api_key = \"your_api_key_here\"      # placeholder: ignored"
  echo "token = \"aaaaaaaaaaaaaaaa\"         # low entropy: ignored"
} > "$work/app/config.env"
echo "-----BEGIN ""RSA PRIVATE KEY-----" > "$work/app/id_rsa"
echo "nothing secret here" > "$work/app/README.txt"

echo "== scanning a folder with fake leaks =="
set +e
"$bin" scan "$work/app"
code=$?
set -e
echo "exit code: $code (1 means findings, so a pre-commit hook would block the commit)"

echo
echo "== scanning Ironhook's own source =="
"$bin" scan "$root"
echo "exit code: $? (0 means clean)"
