#!/usr/bin/env python3
"""Compare fuzzer JSON report with ground_truth.json (counts all methods)."""

from __future__ import annotations

import argparse
import collections
import json
import math
import re
import sys

DETECTION_PROBES = frozenset({"bola", "idor"})


def norm(path: str) -> str:
    p = re.sub(r"\{[^}]*\}", "{}", path.strip())
    p = re.sub(r"/\d+(?=/|$)", "/{}", p)
    p = re.sub(r"/[0-9a-f-]{36}(?=/|$)", "/{}", p, flags=re.I)
    p = re.sub(r"^/api", "", p)
    return p.rstrip("/") or "/"


def score_report(report: dict, truth_path: str) -> dict:
    findings = [
        f
        for f in report.get("findings", [])
        if str(f.get("probe", "")).lower() in DETECTION_PROBES
    ]
    detected = collections.defaultdict(list)
    for f in findings:
        ep = f.get("path_template") or f.get("endpoint") or ""
        method = (f.get("method") or "GET").upper()
        detected[(method, norm(ep))].append(f)

    truth = json.load(open(truth_path, encoding="utf-8"))["endpoints"]
    rows = []
    tp = fn = fp = tn = 0
    for e in truth:
        method = e["method"].upper()
        key = (method, norm(e["path"]))
        hit = key in detected
        if e["vulnerable"]:
            if hit:
                tp += 1
                verdict = "FOUND"
            else:
                fn += 1
                verdict = "MISSED"
        else:
            if hit:
                fp += 1
                verdict = "FALSE POSITIVE"
            else:
                tn += 1
                verdict = "ok"
        rows.append(
            {
                "method": method,
                "path": e["path"],
                "truth": "vuln" if e["vulnerable"] else "secure",
                "gap": e.get("gap", ""),
                "verdict": verdict,
            }
        )

    vuln = tp + fn
    prec = tp / (tp + fp) if (tp + fp) else float("nan")
    rec = tp / vuln if vuln else float("nan")
    metrics = report.get("metrics") or {}
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "rows": rows,
        "total_requests": metrics.get("total_requests")
        or (report.get("stats") or {}).get("total"),
        "bootstrap_requests": metrics.get("bootstrap_requests"),
        "probe_requests": metrics.get("probe_requests"),
        "first_finding_at_request": metrics.get("first_finding_at_request"),
        "requests_to_first_finding_after_bootstrap": metrics.get(
            "requests_to_first_finding_after_bootstrap"
        ),
        "mode": metrics.get("mode") or report.get("summary", {}).get("mode"),
        "unique_findings": len(findings),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--truth", default="testbed/ground_truth.json")
    ap.add_argument("--json-out", default="", help="Write machine-readable score JSON")
    args = ap.parse_args()

    report = json.load(open(args.report, encoding="utf-8"))
    s = score_report(report, args.truth)

    print("\n| Method | Path | Truth | Gap | Verdict |\n|---|---|---|---|---|")
    for r in s["rows"]:
        print(f"| {r['method']} | {r['path']} | {r['truth']} | {r['gap']} | {r['verdict']} |")

    prec = s["precision"]
    rec = s["recall"]
    print(f"\nTP={s['tp']} FN={s['fn']} FP={s['fp']} TN={s['tn']}")
    print(f"Precision = {prec:.2f}" if not math.isnan(prec) else "Precision = n/a")
    print(f"Recall = {rec:.2f}" if not math.isnan(rec) else "Recall = n/a")
    print(f"Mode: {s.get('mode')}")
    print(f"HTTP requests (total): {s.get('total_requests')}")
    print(f"Bootstrap requests: {s.get('bootstrap_requests')}")
    print(f"Probe requests: {s.get('probe_requests')}")
    print(f"First finding at request #: {s.get('first_finding_at_request')}")
    print(
        f"Requests to first finding (after bootstrap): "
        f"{s.get('requests_to_first_finding_after_bootstrap')}"
    )

    if args.json_out:
        out = {k: v for k, v in s.items() if k != "rows"}
        out["rows"] = s["rows"]
        # make JSON-safe
        if isinstance(out.get("precision"), float) and math.isnan(out["precision"]):
            out["precision"] = None
        if isinstance(out.get("recall"), float) and math.isnan(out["recall"]):
            out["recall"] = None
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
        print(f"Wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
