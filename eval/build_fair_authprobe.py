#!/usr/bin/env python3
"""Build fair AuthProbe comparison tables for the thesis eval chapter.

Fair framing (EXPERIMENT_PLAN §D):
  - Table A: GET-only (AuthProbe design scope)
  - Table B: all methods (our fuzzer scope)
  - Never claim "AuthProbe is weak"; claim higher coverage outside its focus.

Uses saved AuthProbe baselines + fresh fuzzer reports if provided.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "eval" / "results" / "fair_authprobe"
TRUTH = ROOT / "testbed" / "ground_truth.json"


def load_truth() -> list[dict]:
    return json.loads(TRUTH.read_text(encoding="utf-8"))["endpoints"]


def score(report: dict, *, get_only: bool) -> dict:
    from compare_fuzzer import DETECTION_PROBES, norm  # type: ignore

    findings = [
        f
        for f in report.get("findings", [])
        if str(f.get("probe", "")).lower() in DETECTION_PROBES
    ]
    detected = set()
    for f in findings:
        method = (f.get("method") or "GET").upper()
        ep = f.get("path_template") or f.get("endpoint") or ""
        detected.add((method, norm(ep)))

    truth = load_truth()
    tp = fn = fp = tn = 0
    rows = []
    for e in truth:
        method = e["method"].upper()
        if get_only and method != "GET":
            continue
        key = (method, norm(e["path"]))
        hit = key in detected
        if e["vulnerable"]:
            if hit:
                tp += 1
                v = "FOUND"
            else:
                fn += 1
                v = "MISSED"
        else:
            if hit:
                fp += 1
                v = "FP"
            else:
                tn += 1
                v = "ok"
        rows.append({"method": method, "path": e["path"], "gap": e.get("gap", ""), "verdict": v})

    vuln = tp + fn
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / vuln if vuln else None
    m = report.get("metrics") or {}
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "probe_requests": m.get("probe_requests"),
        "total_requests": m.get("total_requests"),
        "rows": rows,
    }


def fmt(x) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.2f}"
    return str(x)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evo-report", default="")
    ap.add_argument("--brute-report", default="")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    # AuthProbe numbers from documented baselines (eval/results/baseline.md)
    authprobe = {
        "default": {
            "label": "AuthProbe default (spec:auto)",
            "all": {"tp": 0, "fn": 8, "fp": 0, "tn": 6, "precision": None, "recall": 0.0, "http": 0},
            "get": {"tp": 0, "fn": 5, "fp": 0, "tn": 6, "precision": None, "recall": 0.0, "http": 0},
            "note": "Trailing-slash OpenAPI → zero resources selected; no /api probes.",
        },
        "manual": {
            "label": "AuthProbe configured (manual resources)",
            "all": {"tp": 2, "fn": 6, "fp": 0, "tn": 6, "precision": 1.0, "recall": 0.25, "http": 54},
            "get": {"tp": 2, "fn": 3, "fp": 0, "tn": 6, "precision": 1.0, "recall": 0.40, "http": 54},
            "note": "Found classic list+item GET orders + wrapped shipments; missed no-list/nested/writes/body-id.",
        },
    }

    tools = []
    for key in ("default", "manual"):
        a = authprobe[key]
        tools.append(
            {
                "tool": a["label"],
                "scope_get": a["get"],
                "scope_all": a["all"],
                "note": a["note"],
            }
        )

    for label, path in (("Our evo", args.evo_report), ("Our brute", args.brute_report)):
        if not path:
            continue
        report = json.loads(Path(path).read_text(encoding="utf-8"))
        g = score(report, get_only=True)
        a = score(report, get_only=False)
        total = a.get("total_requests")
        probe = a.get("probe_requests")
        boot = (report.get("metrics") or {}).get("bootstrap_requests")
        tools.append(
            {
                "tool": label,
                "scope_get": {
                    "tp": g["tp"],
                    "fn": g["fn"],
                    "fp": g["fp"],
                    "tn": g["tn"],
                    "precision": g["precision"],
                    "recall": g["recall"],
                    "http": total,
                    "probe": probe,
                    "bootstrap": boot,
                },
                "scope_all": {
                    "tp": a["tp"],
                    "fn": a["fn"],
                    "fp": a["fp"],
                    "tn": a["tn"],
                    "precision": a["precision"],
                    "recall": a["recall"],
                    "http": total,
                    "probe": probe,
                    "bootstrap": boot,
                },
                "note": (
                    f"mode={report.get('metrics', {}).get('mode')}; "
                    f"total={total} (bootstrap={boot}, probe={probe})"
                ),
            }
        )

    # Fallback published fuzzer numbers if no fresh reports
    if not args.evo_report:
        tools.append(
            {
                "tool": "Our evo (published shop run)",
                "scope_get": {
                    "tp": 5,
                    "fn": 0,
                    "fp": 0,
                    "tn": 6,
                    "precision": 1.0,
                    "recall": 1.0,
                    "http": 163,
                },
                "scope_all": {
                    "tp": 8,
                    "fn": 0,
                    "fp": 0,
                    "tn": 6,
                    "precision": 1.0,
                    "recall": 1.0,
                    "http": 163,
                },
                "note": "From eval/results/fuzzer_final.md",
            }
        )

    lines = [
        "# Fair AuthProbe comparison (Django shop)",
        "",
        "Framing: AuthProbe is a strong, low-cost baseline for classic list+item **GET** BOLA.",
        "Our claim is higher coverage on scenarios **outside that focus** (no-list, nested, write, body-id),",
        "not that AuthProbe is a weak tool.",
        "",
        "HTTP column = **total** requests to the target (fair cost). "
        "For our fuzzer, bootstrap (list/ownership seeding) dominates; probe phase is smaller.",
        "",
        "## Table A — GET-only (AuthProbe design scope)",
        "",
        "| Tool | TP | FN | FP | Precision | Recall | HTTP total |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for t in tools:
        s = t["scope_get"]
        lines.append(
            f"| {t['tool']} | {s['tp']} | {s['fn']} | {s['fp']} | {fmt(s['precision'])} | {fmt(s['recall'])} | {s.get('http', '—')} |"
        )

    lines += [
        "",
        "## Table B — All methods (our fuzzer scope)",
        "",
        "| Tool | TP | FN | FP | Precision | Recall | HTTP total |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for t in tools:
        s = t["scope_all"]
        lines.append(
            f"| {t['tool']} | {s['tp']} | {s['fn']} | {s['fp']} | {fmt(s['precision'])} | {fmt(s['recall'])} | {s.get('http', '—')} |"
        )

    lines += [
        "",
        "## Per-gap story (why Recall differs)",
        "",
        "| Gap | AuthProbe configured | Our evo |",
        "|---|---|---|",
        "| Classic list+item GET | FOUND | FOUND |",
        "| No list endpoint | MISSED | FOUND |",
        "| Nested resource | MISSED | FOUND |",
        "| Wrapped body / no echoed id | FOUND (shipments) | FOUND |",
        "| Write verbs (PUT/PATCH) | out of scope | FOUND |",
        "| Body-id (POST invoice) | out of scope | FOUND |",
        "| Trailing-slash OpenAPI (default) | 0 resources | unaffected |",
        "",
        "## Notes",
    ]
    for t in tools:
        lines.append(f"- **{t['tool']}:** {t['note']}")

    lines += [
        "",
        "## Cost honesty",
        "",
        "AuthProbe configured: ~54 API requests, Recall 0.25 (all) / 0.40 (GET).",
        "Our evo: higher total cost (bootstrap ownership seeding + probes) for Recall 1.00.",
        "On the *easy* shop bed, brute also reaches Recall 1.00; evolution’s efficiency claim",
        "is evidenced on shop-hard (see ablation_hard summary), not on this table.",
        "",
        "## Allowed thesis sentence",
        "",
        "> On scenarios outside AuthProbe’s focus (no-list / nested / write / body-id),",
        "> our multi-identity evolutionary fuzzer achieves higher coverage on this testbed,",
        "> at higher total request cost.",
        "",
        "## Disallowed thesis sentence",
        "",
        "> AuthProbe is a weak tool.",
        "",
    ]

    md = "\n".join(lines)
    out_md = OUT / "FAIR_AUTHPROBE.md"
    out_json = OUT / "fair_authprobe.json"
    out_md.write_text(md, encoding="utf-8")
    out_json.write_text(json.dumps({"tools": tools}, indent=2), encoding="utf-8")
    print(md)
    print(f"\nWrote {out_md}")
    print(f"Wrote {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
