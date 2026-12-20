#!/bin/bash
# Key fingerprint (AMP spec 02) against the RFC 8032 test 1 public key. Run: bash tests/fingerprint.sh
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/keys"
# DER SPKI = fixed Ed25519 header + the raw 32-byte key
{ echo "-----BEGIN PUBLIC KEY-----"
  printf '302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a' | xxd -r -p | base64
  echo "-----END PUBLIC KEY-----"; } > "$tmp/keys/public.pem"
# A stale SPKI-form fingerprint in config must be ignored
echo '{"agent":{"name":"acme-agent","address":"acme-agent@example.com","fingerprint":"SHA256:stale"}}' > "$tmp/config.json"

export AMP_DIR="$tmp"
# shellcheck source=../scripts/aid-helper.sh
source scripts/aid-helper.sh
want="SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk="
fail=0

got=$(pubkey_fingerprint "$tmp/keys/public.pem")
[ "$got" = "$want" ] || { echo "FAIL pubkey_fingerprint: $got"; fail=1; }

load_config
[ "$AMP_FINGERPRINT" = "$want" ] || { echo "FAIL load_config: $AMP_FINGERPRINT"; fail=1; }

got=$(generate_keypair "$tmp/new")
[ "$got" = "$(pubkey_fingerprint "$tmp/new/public.pem")" ] && [ "${#got}" -eq 51 ] || { echo "FAIL generate_keypair: $got"; fail=1; }

[ "$fail" = 0 ] && echo "ok: fingerprint tests passed"
exit "$fail"
