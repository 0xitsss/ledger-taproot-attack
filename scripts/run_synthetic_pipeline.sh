#!/usr/bin/env bash
# Generate synthetic Taproot weak-nonce shards and run the full pipeline:
# extraction -> Parquet -> fastcheck -> lattice attack -> manifest validation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-/data/target}"
OUT="${1:-$ROOT/out/synthetic-demo}"
THREADS="${THREADS:-8}"

cd "$ROOT"

CARGO_TARGET_DIR="$TARGET" cargo run --release --example synthetic_pipeline -- \
  --out-dir "$OUT/parquet" \
  --manifest "$OUT/manifest.json" \
  --shards 4

CARGO_TARGET_DIR="$TARGET" cargo build --release --bins --example synthetic_pipeline

"$TARGET/release/taproot-fastcheck" \
  --in-dir "$OUT/parquet" \
  --shards 4 \
  --threads 4

rm -f "$OUT/found_lattice.jsonl" "$OUT/progress.json"

"$TARGET/release/taproot-lattice" \
  --in "$OUT/parquet" \
  --out-jsonl "$OUT/found_lattice.jsonl" \
  --checkpoint "$OUT/progress.json" \
  --bias-bits 6,7,8 \
  --stepping true \
  --threads "$THREADS"

python3 "$ROOT/scripts/check_synthetic_findings.py" \
  "$OUT/manifest.json" \
  "$OUT/found_lattice.jsonl"
