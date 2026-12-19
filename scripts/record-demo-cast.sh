#!/usr/bin/env bash
# Reproducible terminal quickstart GIF/cast recorder (#498, #918)
# Renders asciinema .cast + GIF when asciinema & agg are installed, or validates SVG demos.
set -euo pipefail

OUT_DIR="docs/assets"
mkdir -p "$OUT_DIR"

if [[ "${1:-}" == "--verify" ]] || ! command -v asciinema >/dev/null 2>&1; then
    test -f "${OUT_DIR}/quickstart-demo.svg"
    test -f "${OUT_DIR}/live-attack-ticker.svg"
    echo "OK: Vector quickstart & live attack ticker demos verified in ${OUT_DIR}/"
    exit 0
fi

asciinema rec --overwrite --command "bash install.sh --dry-run-install" "${OUT_DIR}/quickstart.cast"
if command -v agg >/dev/null 2>&1; then
    agg "${OUT_DIR}/quickstart.cast" "${OUT_DIR}/quickstart.gif"
    echo "Rendered ${OUT_DIR}/quickstart.gif"
fi
