"""One live pass of Kiyan Fuzzer, AuthProbe, EvoMaster, and RESTler.

Used by the local page for a practice app. Does not reset containers: the app
must already be running, and setup only creates two accounts and their objects.
EvoMaster and RESTler get a short budget so a demo can finish; a short run is
not the three-repetition table in the thesis.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval"
sys.path.insert(0, str(EVAL))
sys.path.insert(0, str(EVAL / "external"))

from external_four import (  # type: ignore  # noqa: E402
    tool_authprobe,
    tool_evomaster,
    tool_ours,
    tool_restler,
)
from targets import TARGETS, attach_to_eval_network  # type: ignore  # noqa: E402

from fuzzer.presets import _vampi_accounts
from fuzzer.scan import summarize

EVO_SECONDS = 120
RESTLER_HOURS = 0.05  # about three minutes


def _found(result: dict) -> list[dict]:
    rows = []
    seen: set[tuple[str, str]] = set()
    for row in result.get("endpoints") or []:
        if row.get("status") != "FOUND":
            continue
        key = (str(row.get("method") or "GET"), str(row.get("path") or ""))
        if key in seen or not key[1]:
            continue
        seen.add(key)
        rows.append({"method": key[0], "path": key[1]})
    return rows


def _safe(name: str, fn) -> dict:
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001
        return {"name": name, "findings": [], "error": str(exc)[:500]}
    if result.get("error"):
        return {"name": name, "findings": [], "error": str(result["error"])[:500]}
    return {"name": name, "findings": _found(result), "error": None}


TOOL_ORDER = ("kiyan", "authprobe", "evomaster", "restler")
TOOL_NAMES = {
    "kiyan": "Kiyan Fuzzer",
    "authprobe": "AuthProbe",
    "evomaster": "EvoMaster",
    "restler": "RESTler",
}


def run_four(key: str, tools: list[str] | None = None) -> dict:
    target = TARGETS.get((key or "").strip().lower())
    if target is None:
        raise SystemExit(f"unknown practice app: {key}")
    identities = _vampi_accounts(target) if target.key == "vampi" else target.setup(target)
    if len(identities) < 2:
        raise SystemExit(f"{target.title}: could not create both test accounts")
    work = Path(tempfile.mkdtemp(prefix=f"bola-four-{target.key}-"))
    spec = work / "openapi.json"
    if target.spec_file:
        shutil.copy(target.spec_file, spec)
    else:
        import urllib.request

        with urllib.request.urlopen(
            target.base_url + (target.spec_path_on_server or "/openapi.json"), timeout=20
        ) as resp:
            spec.write_bytes(resp.read())

    wanted = [name for name in TOOL_ORDER if tools is None or name in tools]
    if not wanted:
        raise SystemExit("tick at least one tool")
    board: list[dict] = []
    if "kiyan" in wanted:
        ours_dir = work / "ours"
        ours_dir.mkdir()
        try:
            tool_ours(target, identities, spec, ours_dir, rng_seed=41)
            report = json.loads((ours_dir / "evo_report.json").read_text(encoding="utf-8"))
            board.append({"name": "Kiyan Fuzzer", "findings": summarize(report)["findings"], "error": None})
        except Exception as exc:  # noqa: BLE001
            board.append({"name": "Kiyan Fuzzer", "findings": [], "error": str(exc)[:500]})

    def authprobe():
        found: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for manual in (False, True):
            if manual and not target.authprobe_resources:
                continue
            dest = work / ("authprobe_manual" if manual else "authprobe_auto")
            dest.mkdir(parents=True, exist_ok=True)
            result = tool_authprobe(target, identities, spec, dest, manual=manual)
            for row in _found(result):
                key_ = (row["method"], row["path"])
                if key_ not in seen:
                    seen.add(key_)
                    found.append(row)
        return {"endpoints": [{"method": r["method"], "path": r["path"], "status": "FOUND"} for r in found]}

    if "authprobe" in wanted:
        board.append(_safe("AuthProbe", authprobe))

    slow = [name for name in ("evomaster", "restler") if name in wanted]
    if slow:
        try:
            attach_to_eval_network(target)
        except Exception as exc:  # noqa: BLE001
            msg = f"could not reach this app from the tool network: {exc}"
            for name in slow:
                board.append({"name": TOOL_NAMES[name], "findings": [], "error": msg[:500]})
            return {"tools": board, "accounts": [i.username for i in identities]}

    if "evomaster" in wanted:
        board.append(_safe("EvoMaster", lambda: tool_evomaster(target, identities, spec, work / "evomaster", EVO_SECONDS)))
    if "restler" in wanted:
        board.append(
            _safe(
                "RESTler",
                lambda: tool_restler(target, identities, spec, work / "restler", time_budget_hours=RESTLER_HOURS),
            )
        )
    return {"tools": board, "accounts": [i.username for i in identities]}
