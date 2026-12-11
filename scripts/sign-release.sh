#!/usr/bin/env bash
# Detached Ed25519 release/feed signing & verification via OpenSSL 3+
# Usage:
#   ./sign-release.sh sign   <privkey.pem> <file>
#   ./sign-release.sh verify <pubkey.pem>  <file> <file.sig>
set -euo pipefail
MODE="${1:-}"
KEY="${2:-}"
FILE="${3:-}"
SIG="${4:-${FILE}.sig}"

case "$MODE" in
    sign)
        openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$FILE" -out "$SIG"
        echo "Signed $FILE -> $SIG"
        ;;
    verify)
        openssl pkeyutl -verify -pubin -inkey "$KEY" -rawin -in "$FILE" -sigfile "$SIG"
        ;;
    *)
        echo "Usage: $0 <sign|verify> <key.pem> <file> [sig]" >&2
        exit 1
        ;;
esac
