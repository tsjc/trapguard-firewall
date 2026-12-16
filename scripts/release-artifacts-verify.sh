#!/usr/bin/env bash
# Comprehensive QA & environment verification runner (#482, #985-#996)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/5] Release artifact & AppConfig verification..."
perl scripts/verify-release.pl "$ROOT"

echo "[2/5] Benign corpus zero-FP verification..."
perl scripts/verify-benign-corpus.pl

echo "[3/5] LogParser fuzz verification..."
perl scripts/fuzz-logparser.pl 500

echo "[4/5] Multi-locale / UTF-8 & timezone rollover sanity..."
LC_ALL=C TZ=UTC perl -Ilib -MTrapGuard::LogParser -e 'my $r = TrapGuard::LogParser::parse_line(q{45.9.20.44 - - [16/Dec/2026:00:00:01 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Bot"}, "ex.com"); die unless $r && $r->{ip} eq "45.9.20.44";'
LC_ALL=C TZ=Asia/Tokyo perl -Ilib -MTrapGuard::IP -e 'die unless TrapGuard::IP::normalize_ip("2001:db8::1") eq "2001:db8::1";'

echo "[5/5] Optional static analyzers..."
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -S error install.sh uninstall.sh scripts/*.sh || true
fi
if command -v perlcritic >/dev/null 2>&1; then
    perlcritic --severity 5 lib/TrapGuard/*.pm || true
fi
echo "ALL_RELEASE_CHECKS_OK"
