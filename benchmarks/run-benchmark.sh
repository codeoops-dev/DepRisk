#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <manifest.json> [out-dir] [deprisk-bin] [analyzer-bin]" >&2
  exit 4
fi

MANIFEST="$1"
OUT_DIR="${2:-benchmarks/results/run}"
DEPRISK="${3:-deprisk}"
ANALYZER="${4:-}"

mkdir -p "$OUT_DIR"

COMMON=(--cases "$MANIFEST" --seed 42 --samples 5000)
ANALYZER_ARGS=()
if [ -n "$ANALYZER" ]; then
  COMMON+=(--analyzer "$ANALYZER")
  ANALYZER_ARGS=(--analyzer "$ANALYZER")
fi

echo "[1/3] Running uncalibrated benchmark on dev split..."
"$DEPRISK" bench "${COMMON[@]}" --split dev --format json --out "$OUT_DIR/bench-dev-uncalibrated.json"

echo "[2/3] Calibrating Reach parameters on dev split..."
"$DEPRISK" bench calibrate --cases "$MANIFEST" --min-count 5 --out "$OUT_DIR/risk-params.calibrated.json" "${ANALYZER_ARGS[@]}"

echo "[3/3] Evaluating calibrated parameters on held-out test split..."
"$DEPRISK" bench "${COMMON[@]}" --split test --risk-params "$OUT_DIR/risk-params.calibrated.json" --format json --out "$OUT_DIR/bench-test-calibrated.json"

echo "Done. Untouched JSON outputs written to $OUT_DIR"
