#!/bin/sh
# sign.sh FILE: writes FILE.signed = one line of hex (ECDSA P-256 signature) + FILE. The workflows run it with
# SIGNING_KEY in the environment; the app checks it in update.rs (`verified`).
set -eu
umask 077
key=$(mktemp)
trap 'rm -f "$key" "$key.sig"' EXIT
printf '%s\n' "$SIGNING_KEY" > "$key"
openssl dgst -sha256 -sign "$key" -out "$key.sig" "$1"
{ xxd -p "$key.sig" | tr -d '\r\n'; echo; cat "$1"; } > "$1.signed"
# never publish something the app would refuse
openssl ec -in "$key" -pubout 2>/dev/null | tr -d '\r' | diff - "$(dirname "$0")/../rust/src/bundle.pub.pem" --strip-trailing-cr
