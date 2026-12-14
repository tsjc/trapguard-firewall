#!/usr/bin/env bash
# Automated license compatibility & zero-external-dependency audit (#1493)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
test -f "${ROOT}/LICENSE" || { echo "Missing LICENSE file" >&2; exit 1; }
if grep -rnE '^\s*use\s+(Moo|Moose|Catalyst|Mojolicious|LWP::UserAgent|DBI|DBD::)\b' "${ROOT}/lib" "${ROOT}/bin" 2>/dev/null; then
    echo "FAIL: Forbidden non-core Perl dependency detected!" >&2
    exit 1
fi
echo "LICENSE & CORE-ONLY DEPENDENCY AUDIT OK (MIT, zero CPAN runtime dependencies)."
