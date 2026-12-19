#!/usr/bin/env python3
"""Validate taproot-lattice JSONL findings against a synthetic manifest."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def fail(message: str) -> "NoReturn":
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_findings(path: Path) -> dict[str, dict]:
    findings: dict[str, dict] = {}
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        if not line.strip():
            continue
        try:
            finding = json.loads(line)
        except json.JSONDecodeError as exc:
            fail(f"{path}:{line_number}: invalid JSON: {exc}")
        pubkey = finding.get("pubkey")
        if not isinstance(pubkey, str):
            fail(f"{path}:{line_number}: missing pubkey")
        if pubkey in findings:
            fail(f"{path}:{line_number}: duplicate finding for {pubkey}")
        findings[pubkey] = finding
    return findings


def main() -> None:
    if len(sys.argv) != 3:
        print(
            "usage: check_synthetic_findings.py MANIFEST.json FOUND.jsonl",
            file=sys.stderr,
        )
        raise SystemExit(2)

    manifest_path = Path(sys.argv[1])
    findings_path = Path(sys.argv[2])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    findings = load_findings(findings_path)
    keys = manifest["keys"]

    manifest_pubkeys = {key["pubkey"] for key in keys}
    extra = sorted(set(findings) - manifest_pubkeys)
    if extra:
        fail(f"findings contain keys not present in the manifest: {extra}")

    negative_controls = 0
    positive = 0
    for key in keys:
        name = key["name"]
        pubkey = key["pubkey"]
        expected = key["expected"]
        finding = findings.get(pubkey)

        if expected is None:
            if finding is not None:
                fail(f"{name}: unexpected finding for negative control")
            negative_controls += 1
            print(
                f"OK   {name}: records={key['records']} no finding (negative control)"
            )
            continue

        if finding is None:
            fail(f"{name}: expected finding for {pubkey} is missing")

        checks = {
            "privkey": key["privkey"],
            "bias_bits": expected["bias_bits"],
            "m": expected["m"],
            "history_signatures": expected["history_signatures"],
            "biased_signatures": expected["biased_signatures"],
            "stepping_window_index": expected["stepping_window_index"],
            "bias_type": "zero_suffix",
            "verified": True,
        }
        for field, wanted in checks.items():
            actual = finding.get(field)
            if actual != wanted:
                fail(f"{name}: field {field!r} is {actual!r}, expected {wanted!r}")
        positive += 1
        print(
            f"OK   {name}: records={key['records']} "
            f"bias_bits={finding['bias_bits']} m={finding['m']} "
            f"history={finding['history_signatures']} "
            f"biased={finding['biased_signatures']} "
            f"window={finding['stepping_window_index']} "
            f"heights={finding['height_start']}..{finding['height_end']}"
        )

    if len(findings) != positive:
        fail(f"{len(findings)} findings loaded but {positive} were expected")

    print(
        f"PASS: {positive} recovered key(s), {negative_controls} negative control(s), "
        f"{manifest['total_records']} total records"
    )


if __name__ == "__main__":
    main()
