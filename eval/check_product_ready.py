#!/usr/bin/env python3
"""Product-ready gate: unit tests + required artifacts + CLI smoke."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_ARTIFACTS = [
    ROOT / "eval" / "results" / "THESIS_EVAL_TABLES.md",
    ROOT / "eval" / "results" / "fair_authprobe" / "FAIR_AUTHPROBE.md",
    ROOT / "eval" / "results" / "ablation_hard" / "summary_20261117_151512.json",
    ROOT / "eval" / "results" / "vampi" / "NOTES.md",
    ROOT / "eval" / "results" / "vampi" / "evo_report.json",
    ROOT / "testbed" / "ground_truth.json",
    ROOT / "fuzzer" / "config.yaml",
    ROOT / "fuzzer" / "config.example.yaml",
    ROOT / "PRODUCT.md",
]


def run_unit() -> bool:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(
        ["fuzzer.tests.test_session_unit", "fuzzer.tests.test_openapi"]
    )
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return result.wasSuccessful()


def cli_help_ok() -> bool:
    p = subprocess.run(
        [sys.executable, "-m", "fuzzer", "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    return p.returncode == 0 and "--blind-pool" in p.stdout and "--probe-budget" in p.stdout


def check_artifacts() -> list[str]:
    missing = []
    for p in REQUIRED_ARTIFACTS:
        if not p.exists():
            missing.append(str(p.relative_to(ROOT)))
    return missing


def check_vampi_finding() -> str | None:
    path = ROOT / "eval" / "results" / "vampi" / "evo_report.json"
    if not path.exists():
        return "missing vampi report"
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = data.get("findings") or []
    if not findings:
        return "vampi report has 0 findings"
    ok = any("book" in str(f.get("path_template", "")).lower() for f in findings)
    return None if ok else "vampi report missing books BOLA finding"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true", help="Fast gate (default)")
    ap.add_argument("--strict", action="store_true", help="Fail on any missing artifact")
    args = ap.parse_args()
    strict = args.strict or not args.smoke

    print("=== BOLA fuzzer product check ===")
    ok = True

    print("\n[1] Unit tests")
    if run_unit():
        print("  PASS")
    else:
        print("  FAIL")
        ok = False

    print("\n[2] CLI --help")
    if cli_help_ok():
        print("  PASS")
    else:
        print("  FAIL")
        ok = False

    print("\n[3] Required artifacts")
    missing = check_artifacts()
    if not missing:
        print("  PASS (all present)")
    else:
        for m in missing:
            print(f"  MISSING: {m}")
        if strict:
            ok = False
        else:
            print("  (smoke: missing artifacts warned only)")

    print("\n[4] VAmPI finding artifact")
    err = check_vampi_finding()
    if err is None:
        print("  PASS")
    else:
        print(f"  FAIL: {err}")
        if strict:
            ok = False

    print("\n=== RESULT:", "READY" if ok else "NOT READY", "===")
    if ok:
        print("Next: write thesis chapters using eval/results/THESIS_EVAL_TABLES.md")
    return 0 if ok else 1


if __name__ == "__main__":
    # Ensure repo root on path for unittest imports
    sys.path.insert(0, str(ROOT))
    raise SystemExit(main())
