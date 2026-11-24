#!/usr/bin/env python3
"""Unit tests for eval/compare.py against captured AuthProbe reports.

Run from the repo root:  python3 eval/test_compare.py
"""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "eval/results/authprobe_20261108_184724/authprobe.json"
MANUAL = ROOT / "eval/results/authprobe_20261108_185243_manual/authprobe.json"

_spec = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("compare.py"))
compare = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare)


class CapturedReportTests(unittest.TestCase):
    def test_baseline_report_schema_is_empty(self):
        report = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(set(report), {"summary", "resources", "findings"})
        self.assertEqual(report["summary"], {"total": 0, "by_severity": {}})
        self.assertEqual(report["resources"], [])
        self.assertEqual(compare.findings_of(report), [])

    def test_manual_report_classifies_bola_and_idor_only(self):
        report = json.loads(MANUAL.read_text(encoding="utf-8"))
        findings = compare.findings_of(report)
        self.assertEqual(len(findings), 15)
        detections = [f for f in findings if compare.is_detection(f)]
        informational = [f for f in findings if not compare.is_detection(f)]
        self.assertEqual(sorted(f["probe"] for f in detections), ["bola"] * 10 + ["idor"] * 2)
        self.assertEqual(
            sorted(f["probe"] for f in informational),
            ["enumerable_id", "enumerable_id", "existence_oracle"],
        )
        oracle = next(f for f in findings if f["probe"] == "existence_oracle")
        self.assertEqual(oracle["endpoint"], "/api/documents/{id}/")
        self.assertEqual(oracle["evidence"], {"forbidden_status": 403, "missing_status": 404})
        self.assertFalse(compare.is_detection(oracle))


if __name__ == "__main__":
    unittest.main()
