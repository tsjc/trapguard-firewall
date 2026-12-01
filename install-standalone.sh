#!/usr/bin/env bash
# Compatibility shim: the universal installer now handles both editions.
# Kept so existing documentation/scripts keep working.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/install.sh" --edition standalone "$@"
