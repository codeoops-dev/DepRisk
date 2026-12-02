#!/usr/bin/env bash
# Reproducible real-world validation harness for DepRisk (S47).
# Usage: ./scripts/validate-real-project.sh <project_path> <advisories_path> [out_dir] [spark_kernel_bin]
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "Usage: $0 <project_path> <advisories_path> [out_dir] [spark_kernel_bin]" >&2
  exit 4
fi

PROJ="$(cd "$1" && pwd)"
ADV="$(realpath "$2")"
OUT="${3:-./deprisk-validation}"
KERNEL="${4:-}"
DEPRISK="${DEPRISK_BIN:-deprisk}"
BUDGET="${DEPRISK_BUDGET:-6h}"

mkdir -p "$OUT"
cd "$OUT"

[ -d .deprisk ] || "$DEPRISK" init .
"$DEPRISK" doctor --format json > doctor.json
"$DEPRISK" scan "$PROJ" --format json --out scan.json
"$DEPRISK" graph "$PROJ" --format dot --out graph.dot
"$DEPRISK" match "$PROJ" --advisories "$ADV" --format json --out match.json
"$DEPRISK" rank "$PROJ" --advisories "$ADV" --format json --out rank.json

if "$DEPRISK" catalog build "$PROJ" --out catalog.json; then
  "$DEPRISK" plan "$PROJ" --advisories "$ADV" --catalog catalog.json --budget "$BUDGET" --solver milp --format json --out plan.json
  if [ -n "$KERNEL" ]; then
    "$DEPRISK" verify plan.json "$PROJ" --advisories "$ADV" --catalog catalog.json --kernel "$KERNEL" --format json --out verdict.json
  else
    "$DEPRISK" verify plan.json "$PROJ" --advisories "$ADV" --catalog catalog.json --format json --out verdict.json
  fi
  "$DEPRISK" apply plan.json --dry-run "$PROJ" > apply-dry-run.txt
fi

"$DEPRISK" audit verify
echo "Validation complete in $(pwd)"
