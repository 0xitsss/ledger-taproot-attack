#!/usr/bin/env python3
"""Run reproducible synthetic taproot-lattice benchmarks and write CSV + plots."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CURVE_ORDER = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16
)
PAPER_M_MIN = 52
PAPER_B_MIN = 6

CSV_FIELDS = [
    "benchmark",
    "repeat",
    "keys",
    "records_per_key",
    "total_records",
    "bias_bits",
    "m",
    "threads",
    "shards",
    "bkz_block_size",
    "bkz_tours",
    "max_nodes",
    "wall_seconds",
    "summary_seconds",
    "keys_per_second",
    "attacks",
    "findings",
    "false_positives",
    "failed_keys",
    "invalid_records",
    "valid",
]


def threshold(bias_bits: int) -> int:
    """Same calibration as the paper and src/lattice/mod.rs."""
    x = PAPER_B_MIN - math.log2(CURVE_ORDER) / PAPER_M_MIN
    # Match the Rust implementation's ceil(log2(n) / (b - x)) using the
    # IEEE-754 f64 value of log2(n).
    log2_n = 256.0
    return math.ceil(log2_n / (bias_bits - x))


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def run_one(executable: Path, params: dict, env: dict) -> dict:
    command = [str(executable)]
    for key, value in params.items():
        command.extend([f"--{key.replace('_', '-')}", str(value)])
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.stderr:
        sys.stderr.write(result.stderr)
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError(f"benchmark produced no JSON output: {command}")
    row = json.loads(lines[-1])
    if result.returncode != 0 or not row.get("valid", False):
        raise RuntimeError(
            f"benchmark failed (rc={result.returncode}): {command}\n"
            f"{json.dumps(row, indent=2)}"
        )
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target-dir",
        default=os.environ.get("CARGO_TARGET_DIR", "/data/target"),
        help="Cargo target directory (default: CARGO_TARGET_DIR or /data/target)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(ROOT / "docs" / "performance"),
        help="Directory for CSV, metadata, and plots",
    )
    parser.add_argument(
        "--no-plots",
        action="store_true",
        help="Only collect measurements; do not run the plotting script",
    )
    args = parser.parse_args()

    target_dir = Path(args.target_dir).resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / "lattice-benchmarks.csv"
    metadata_path = output_dir / "benchmark-environment.json"

    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        ["cargo", "build", "--release", "--example", "lattice_bench"],
        cwd=ROOT,
        env=env,
        check=True,
    )
    executable = target_dir / "release" / "examples" / "lattice_bench"
    if os.name == "nt":
        executable = executable.with_suffix(".exe")

    specs: list[tuple[str, int, dict]] = []

    # Thread scaling for one fixed workload: 16 keys, one per available core at
    # the largest thread count on this 16-core benchmark host.
    for threads in (1, 2, 4, 8, 16):
        specs.append(
            (
                "thread_scaling",
                0,
                {
                    "keys": 16,
                    "records_per_key": threshold(6),
                    "bias_bits": 6,
                    "threads": threads,
                    "shards": 8,
                },
            )
        )

    # Dataset-size scaling at the documented eight-worker setting.
    for keys in (8, 16, 32, 64, 100):
        specs.append(
            (
                "key_scaling",
                0,
                {
                    "keys": keys,
                    "records_per_key": threshold(6),
                    "bias_bits": 6,
                    "threads": 8,
                    "shards": 8,
                },
            )
        )

    # Larger zero-suffix biases need smaller windows. Repeat the small batch
    # three times so the plot can use a median.
    window_cases = [(bias, threshold(bias)) for bias in (6, 7, 8)]
    for repeat in range(3):
        for bias, needed in window_cases:
            specs.append(
                (
                    "window_size",
                    repeat,
                    {
                        "keys": 8,
                        "records_per_key": needed,
                        "bias_bits": bias,
                        "threads": 8,
                        "shards": 8,
                    },
                )
            )

    rows: list[dict] = []
    for index, (benchmark, repeat, params) in enumerate(specs, 1):
        print(
            f"[{index}/{len(specs)}] {benchmark} repeat={repeat} "
            f"keys={params['keys']} threads={params['threads']} "
            f"bias={params['bias_bits']} m={params['records_per_key']}",
            flush=True,
        )
        row = run_one(executable, params, env)
        row["benchmark"] = benchmark
        row["repeat"] = repeat
        rows.append(row)

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    rustc = subprocess.run(
        ["rustc", "--version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    metadata = {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "hostname": platform.node(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": cpu_model(),
        "logical_cpus": os.cpu_count(),
        "rustc": rustc,
        "target_dir": str(target_dir),
        "calibration": {
            "b_min": PAPER_B_MIN,
            "m_min": PAPER_M_MIN,
            "thresholds": {str(bias): threshold(bias) for bias in (6, 7, 8)},
        },
        "timing_scope": (
            "run_lattice wall time in the lattice_bench example; fixture "
            "generation, Parquet writing, and process startup are excluded"
        ),
        "benchmarks": {
            "thread_scaling": "16 keys, one signature window per key",
            "key_scaling": "8 threads, one signature window per key",
            "window_size": "8 keys, 8 threads, 3 runs per bias; median plotted",
        },
    }
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {csv_path.relative_to(ROOT)} and {metadata_path.relative_to(ROOT)}")

    if not args.no_plots:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "plot_lattice_benchmarks.py"),
                str(csv_path),
            ],
            cwd=ROOT,
            check=True,
        )


if __name__ == "__main__":
    main()
