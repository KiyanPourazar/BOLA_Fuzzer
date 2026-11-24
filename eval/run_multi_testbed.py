#!/usr/bin/env python3
"""Start micro-testbeds (if needed) and score the evolutionary fuzzer on each."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "eval" / "results" / "multi"
sys.path.insert(0, str(ROOT))
from testbeds.registry import TESTBEDS  # noqa: E402


def ready(port: int) -> bool:
    try:
        with urlopen(f"http://127.0.0.1:{port}/openapi.json", timeout=0.5) as r:
            return r.status == 200
    except Exception:
        return False


def ensure_suite(py: str) -> subprocess.Popen | None:
    if all(ready(tb["port"]) for tb in TESTBEDS):
        return None
    proc = subprocess.Popen(
        [py, "-m", "testbeds.suite_server"],
        cwd=str(ROOT),
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        if all(ready(tb["port"]) for tb in TESTBEDS):
            return proc
        time.sleep(0.3)
    raise SystemExit("Testbed suite failed to become ready")


def write_config(port: int, path: Path) -> None:
    path.write_text(
        f"""target:
  base_url: "http://127.0.0.1:{port}"
identities:
  - name: alice
    username: alice
    password: alice-pass-123
  - name: bob
    username: bob
    password: bob-pass-123
settings:
  max_requests: 5000
""",
        encoding="utf-8",
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generations", type=int, default=4)
    ap.add_argument("--pop-size", type=int, default=12)
    ap.add_argument("--mode", default="evo")
    args = ap.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    py_fuzzer = sys.executable
    py_suite = str(ROOT / "testbeds" / ".venv" / "bin" / "python")
    if not Path(py_suite).exists():
        py_suite = py_fuzzer

    suite_proc = ensure_suite(py_suite)
    rows = []
    try:
        for tb in TESTBEDS:
            cfg = ROOT / "testbeds" / "configs" / f"{tb['id']}.yaml"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            write_config(tb["port"], cfg)
            report = OUT / f"report_{tb['id']}.json"
            score = OUT / f"score_{tb['id']}.json"
            print("\n====", tb["id"], tb["title"], "====")
            subprocess.run(
                [
                    py_fuzzer,
                    "-m",
                    "fuzzer",
                    "--config",
                    str(cfg),
                    "--mode",
                    args.mode,
                    "--generations",
                    str(args.generations),
                    "--pop-size",
                    str(args.pop_size),
                    "--json-out",
                    str(report),
                ],
                cwd=str(ROOT),
                check=False,
            )
            subprocess.run(
                [
                    py_fuzzer,
                    str(ROOT / "eval" / "compare_fuzzer.py"),
                    "--report",
                    str(report),
                    "--truth",
                    str(tb["truth"]),
                    "--json-out",
                    str(score),
                ],
                cwd=str(ROOT),
                check=True,
            )
            s = json.loads(score.read_text(encoding="utf-8"))
            s["testbed"] = tb["id"]
            s["title"] = tb["title"]
            rows.append(s)

        md = [
            "# Multi-testbed evaluation",
            "",
            "| Testbed | Title | Precision | Recall | TP | FN | FP | TN | Total req |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for s in rows:
            prec = s.get("precision")
            rec = s.get("recall")
            prec_s = f"{prec:.2f}" if isinstance(prec, (int, float)) else "n/a"
            rec_s = f"{rec:.2f}" if isinstance(rec, (int, float)) else "n/a"
            md.append(
                f"| {s['testbed']} | {s['title']} | {prec_s} | {rec_s} | "
                f"{s.get('tp')} | {s.get('fn')} | {s.get('fp')} | {s.get('tn')} | {s.get('total_requests')} |"
            )
        # macro averages over beds with vulnerable endpoints
        beds = [s for s in rows if (s.get("tp", 0) + s.get("fn", 0)) > 0]
        if beds:
            macro_r = sum(s["recall"] for s in beds) / len(beds)
            macro_p = sum(
                (s["precision"] if isinstance(s.get("precision"), float) else 1.0) for s in beds
            ) / len(beds)
            md.extend(["", f"Macro Recall (vulnerable beds): **{macro_r:.2f}**", f"Macro Precision: **{macro_p:.2f}**", ""])
        secure = next((s for s in rows if s["testbed"] == "secure"), None)
        if secure:
            md.append(f"Negative control `secure`: FP={secure.get('fp')} (want 0).")
        summary = OUT / "summary.md"
        summary.write_text("\n".join(md) + "\n", encoding="utf-8")
        (OUT / "summary.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
        print("\n".join(md))
        print("Wrote", summary)
    finally:
        if suite_proc is not None:
            suite_proc.terminate()
            suite_proc.wait(timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
