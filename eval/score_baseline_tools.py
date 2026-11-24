#!/usr/bin/env python3
"""Score RESTler/EvoMaster runs against BOLA ground truth (fair two-metric report).

Metric A — reported_bola: tool explicitly flagged authz/BOLA/IDOR on a GT vuln endpoint.
Metric B — triggered_bola: request log shows HTTP 200 on a planted-vuln object id while
           using only alice's token (foreign bob ids). This measures accidental exercise,
           not detection.

Neither RESTler nor EvoMaster is a BOLA oracle; A is usually 0. B may be >0 if they fuzz ids.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRUTH = ROOT / "testbed" / "ground_truth.json"

# Seeded ownership on shop (manage.py seed): alice orders/receipts/shipments low ids, bob high
FOREIGN_FOR_ALICE = {
    "GET /api/orders/{id}/": {4, 5, 6},
    "PUT /api/orders/{id}/": {4, 5, 6},
    "PATCH /api/orders/{id}/": {4, 5, 6},
    "GET /api/profiles/{id}/": {2},
    "GET /api/receipts/{id}/": {3, 4},
    "GET /api/shipments/{id}/": {3, 4},
    "GET /api/users/{user_id}/orders/{order_id}/": {4, 5, 6},  # order_id foreign
    "POST /api/invoices/": set(),  # body — cannot score from path alone
}


def load_vulns() -> list[dict]:
    return [e for e in json.loads(TRUTH.read_text(encoding="utf-8"))["endpoints"] if e["vulnerable"]]


def norm_path(path: str) -> str:
    p = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    p = re.sub(r"/[0-9a-f-]{36}(?=/|$)", "/{uuid}", p, flags=re.I)
    return p.rstrip("/") + ("/" if path.endswith("/") or "{}" in path else "")


def match_truth(method: str, path: str) -> str | None:
    """Return truth key like 'GET /api/orders/{id}/' if path matches a vuln template."""
    for e in load_vulns():
        if e["method"].upper() != method.upper():
            continue
        tmpl = e["path"]
        # convert template to regex
        rx = re.escape(tmpl)
        rx = rx.replace(r"\{id\}", r"([^/]+)")
        rx = rx.replace(r"\{user_id\}", r"([^/]+)")
        rx = rx.replace(r"\{order_id\}", r"([^/]+)")
        rx = rx.replace(r"\{uuid\}", r"([^/]+)")
        if re.fullmatch(rx, path) or re.fullmatch(rx.rstrip("/"), path.rstrip("/")):
            return f"{e['method'].upper()} {tmpl}"
    return None


def extract_ids(method: str, path: str, truth_key: str) -> list[str]:
    tmpl = truth_key.split(" ", 1)[1]
    rx = re.escape(tmpl)
    rx = rx.replace(r"\{id\}", r"([^/]+)")
    rx = rx.replace(r"\{user_id\}", r"([^/]+)")
    rx = rx.replace(r"\{order_id\}", r"([^/]+)")
    rx = rx.replace(r"\{uuid\}", r"([^/]+)")
    m = re.fullmatch(rx, path) or re.fullmatch(rx.rstrip("/"), path.rstrip("/"))
    return list(m.groups()) if m else []


def score_request_log(log_path: Path) -> dict:
    triggered: set[str] = set()
    details: list[dict] = []
    if not log_path.exists():
        return {"triggered": [], "details": [], "n_requests": 0}
    n = 0
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        n += 1
        rec = json.loads(line)
        if rec.get("status") != 200:
            continue
        method = rec["method"]
        path = rec["path"]
        key = match_truth(method, path)
        if not key:
            continue
        foreign = FOREIGN_FOR_ALICE.get(key)
        if foreign is None:
            continue
        ids = extract_ids(method, path, key)
        # last id-like group is usually the object id
        obj = None
        for g in reversed(ids):
            if g.isdigit():
                obj = int(g)
                break
        if key.startswith("POST"):
            continue
        if obj is not None and obj in foreign:
            triggered.add(key)
            details.append({"method": method, "path": path, "truth": key, "object_id": obj})
    vulns = load_vulns()
    return {
        "n_requests": n,
        "triggered": sorted(triggered),
        "tp_triggered": len(triggered),
        "fn_triggered": len(vulns) - len(triggered),
        "recall_triggered": len(triggered) / len(vulns) if vulns else 0.0,
        "details": details[:50],
    }


def score_reported(paths_or_text: str, keywords: list[str] | None = None) -> dict:
    """Very conservative: only count if text clearly claims bola/idor/authz on a vuln path."""
    keywords = keywords or ["bola", "idor", "broken object", "authorization", "authz", "ownership"]
    text = paths_or_text.lower()
    found: set[str] = set()
    for e in load_vulns():
        key = f"{e['method'].upper()} {e['path']}"
        # path fingerprint without braces
        tip = e["path"].split("{")[0].rstrip("/")
        if tip and tip.lower() in text:
            if any(k in text for k in keywords):
                found.add(key)
    vulns = load_vulns()
    return {
        "reported": sorted(found),
        "tp_reported": len(found),
        "fn_reported": len(vulns) - len(found),
        "recall_reported": len(found) / len(vulns) if vulns else 0.0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", required=True)
    ap.add_argument("--log", type=Path, required=True, help="request_log.jsonl")
    ap.add_argument("--report-text", type=Path, default=None, help="tool stdout/bugs dump to scan")
    ap.add_argument("--json-out", type=Path, required=True)
    args = ap.parse_args()

    trig = score_request_log(args.log)
    rep = {"reported": [], "tp_reported": 0, "fn_reported": 8, "recall_reported": 0.0}
    if args.report_text and args.report_text.exists():
        rep = score_reported(args.report_text.read_text(encoding="utf-8", errors="replace"))

    out = {
        "tool": args.tool,
        "metric_A_reported_bola": rep,
        "metric_B_triggered_via_log": trig,
        "note": (
            "Metric A = explicit BOLA/IDOR/authz detection in tool output. "
            "Metric B = alice-token traffic got HTTP 200 on bob-owned planted ids (exercise, not report)."
        ),
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
