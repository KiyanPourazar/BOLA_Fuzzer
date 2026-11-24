#!/usr/bin/env python3
"""Compare a scanner's JSON report with testbed/ground_truth.json.

Usage:
  python eval/compare.py --report out/<report>.json \
      --truth testbed/ground_truth.json --log testbed/request_log.jsonl

A detection is a finding whose ``probe`` is exactly ``bola`` or ``idor``
(AuthProbe 1.0.0). ``enumerable_id``, ``missing_auth`` and ``existence_oracle``
are informational and do not count as BOLA/IDOR detections.

The JSON written by ``authprobe.report.to_json`` is::

    {"summary": {"total": int, "by_severity": {str: int}},
     "resources": [str, ...],
     "findings": [{probe, severity, resource, endpoint, title,
                   description, remediation, evidence}, ...]}
"""
import argparse
import collections
import json
import re
import sys

# Keys that identify one finding object in authprobe 1.0.0 (Finding.to_dict).
COLLECT_KEYS = ("probe", "severity", "endpoint")
DETECTION_PROBES = frozenset({"bola", "idor"})


def norm(path):
    p = re.sub(r"\{[^}]*\}", "{}", path.strip())
    p = re.sub(r"^/api", "", p)
    return p.rstrip("/") or "/"


def collect(node, out):
    if isinstance(node, dict):
        if all(k in node for k in COLLECT_KEYS):
            out.append(node)
        for v in node.values():
            collect(v, out)
    elif isinstance(node, list):
        for v in node:
            collect(v, out)


def findings_of(report):
    """Return finding dicts from an AuthProbe JSON report."""
    if isinstance(report, dict) and isinstance(report.get("findings"), list):
        return [item for item in report["findings"] if isinstance(item, dict) and all(k in item for k in COLLECT_KEYS)]
    found = []
    collect(report, found)
    return found


def is_detection(f):
    return str(f.get("probe", "")).lower() in DETECTION_PROBES


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--truth", default="testbed/ground_truth.json")
    ap.add_argument("--log", help="request_log.jsonl written by RequestLogMiddleware")
    a = ap.parse_args()

    report = json.load(open(a.report, encoding="utf-8"))
    findings = findings_of(report)
    if isinstance(report, dict) and "resources" in report:
        print(f"Resource names in the report: {report.get('resources')}")
    known_layout = isinstance(report, dict) and isinstance(report.get("findings"), list)
    if not findings and not known_layout:
        top = list(report.keys()) if isinstance(report, dict) else type(report).__name__
        print(f"No findings with keys {COLLECT_KEYS} found. Top-level structure: {top}")
        print("Either the scan found nothing, or the JSON layout differs - adjust COLLECT_KEYS.")
    elif not findings:
        print("Report parsed; findings list is empty.")

    truth = json.load(open(a.truth, encoding="utf-8"))["endpoints"]
    detected_paths = collections.defaultdict(list)
    info = []
    for f in findings:
        (detected_paths[norm(f["endpoint"])] if is_detection(f) else info).append(f)

    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    get_vuln = get_tp = 0
    for e in truth:
        key = norm(e["path"])
        hit = key in detected_paths
        if e["vulnerable"]:
            covered = e["method"] == "GET"      # AuthProbe tests reads only (per its paper)
            if covered:
                get_vuln += 1
            if hit and covered:
                tp += 1; get_tp += 1; verdict = "FOUND"
            else:
                fn += 1; verdict = "MISSED" if covered else "MISSED (non-GET)"
        else:
            if hit:
                fp += 1; verdict = "FALSE POSITIVE"
            else:
                tn += 1; verdict = "ok (no alert)"
        rows.append((e["method"], e["path"], "vulnerable" if e["vulnerable"] else "secure",
                     e.get("gap", ""), verdict))

    print("\n| Method | Path | Truth | Gap probed | Verdict |\n|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")

    vuln = tp + fn
    prec = tp / (tp + fp) if (tp + fp) else float("nan")
    print(f"\nTP={tp} FN={fn} FP={fp} TN={tn}")
    print(f"Precision = {prec:.2f}")
    print(f"Recall (all {vuln} vulnerable entries) = {tp / vuln:.2f}" if vuln else "Recall: n/a")
    if get_vuln:
        print(f"Recall (GET-only, {get_vuln} entries) = {get_tp / get_vuln:.2f}")

    known = {norm(e["path"]) for e in truth}
    unknown = sorted(k for k in detected_paths if k not in known)
    if unknown:
        print("\nDetections on endpoints not in ground truth:", unknown)
    if info:
        print("\nInformational / other findings:")
        for f in info:
            print(f"  - {f.get('probe')} [{f.get('severity')}] {f.get('endpoint')}")

    if a.log:
        try:
            recs = [json.loads(l) for l in open(a.log, encoding="utf-8") if l.strip()]
        except FileNotFoundError:
            print(f"\nNo request log at {a.log} (start the server with BOLA_REQUEST_LOG=1).")
            return
        print(f"\nHTTP requests received by the testbed: {len(recs)}")
        by_method = collections.Counter(r.get("method", "?") for r in recs)
        print("  by method:", dict(by_method))
        by_tail = collections.Counter(r["auth_tail"] or "(no auth)" for r in recs)
        print("  by credential tail:", dict(by_tail))
        by_status = collections.Counter(r["status"] for r in recs)
        print("  by status:", dict(sorted(by_status.items())))
        by_path = collections.Counter(norm(re.sub(r"/\d+|/[0-9a-f-]{36}", "/{}", r["path"])) for r in recs)
        print("  top paths:", by_path.most_common(8))


if __name__ == "__main__":
    sys.exit(main())
