#!/usr/bin/env python3
"""Statistical ablation on shop-hard (blind pool, smart_seeds=off).

Protocol (see eval/EXPERIMENT_PLAN.md §C):
  for each mode × budget × rep:
    reseed hard testbed, run fuzzer with --blind-pool --no-smart-seeds,
    score vs truth, append CSV/JSON rows (mean±std summarized at end).

Pilot defaults are smaller (N=200, id_max=5k, n=3) so a run finishes quickly;
pass --full for the paper grid (N=1000, id_max=100k, n=10).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "eval" / "results" / "ablation_hard"
HARD_PORT = 8108
HARD_TRUTH = ROOT / "testbeds" / "truth" / "hard.json"
sys.path.insert(0, str(ROOT))


def ready(port: int) -> bool:
    try:
        with urlopen(f"http://127.0.0.1:{port}/openapi.json", timeout=0.5) as r:
            return r.status == 200
    except Exception:
        return False


def stop_port(port: int) -> None:
    subprocess.run(
        ["pkill", "-f", f"uvicorn.*{port}"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)


def start_hard(py: str, n: int, id_max: int, seed: int) -> subprocess.Popen:
    stop_port(HARD_PORT)
    env = os.environ.copy()
    env["HARD_N"] = str(n)
    env["HARD_ID_MAX"] = str(id_max)
    env["HARD_SEED"] = str(seed)
    proc = subprocess.Popen(
        [
            py,
            "-m",
            "uvicorn",
            "testbeds.tb_hard:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(HARD_PORT),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 20
    while time.time() < deadline:
        if ready(HARD_PORT):
            return proc
        if proc.poll() is not None:
            break
        time.sleep(0.15)
    proc.terminate()
    raise SystemExit(f"hard testbed failed to start (seed={seed})")


def write_config(path: Path, max_requests: int) -> None:
    path.write_text(
        f"""target:
  base_url: "http://127.0.0.1:{HARD_PORT}"
identities:
  - name: alice
    username: alice
    password: alice-pass-123
  - name: bob
    username: bob
    password: bob-pass-123
settings:
  max_requests: {max_requests}
""",
        encoding="utf-8",
    )


def mean_std(xs: list[float]) -> tuple[float | None, float | None]:
    vals = [x for x in xs if x is not None and not (isinstance(x, float) and math.isnan(x))]
    if not vals:
        return None, None
    if len(vals) == 1:
        return vals[0], 0.0
    return statistics.mean(vals), statistics.stdev(vals)


def main() -> int:
    ap = argparse.ArgumentParser(description="Hard-space statistical ablation")
    ap.add_argument("--full", action="store_true", help="Paper grid (slower)")
    ap.add_argument("--n-reps", type=int, default=0)
    ap.add_argument("--hard-n", type=int, default=0)
    ap.add_argument("--id-max", type=int, default=0)
    ap.add_argument("--budgets", default="", help="Comma list, e.g. 200,1000")
    ap.add_argument("--modes", default="evo,seed_only,random,brute")
    ap.add_argument("--generations", type=int, default=8)
    ap.add_argument("--pop-size", type=int, default=16)
    ap.add_argument("--universe-samples", type=int, default=64)
    ap.add_argument(
        "--expected-vuln",
        type=int,
        default=2,
        help="Primary Success@budget target (default: ticket GET+PATCH)",
    )
    args = ap.parse_args()

    if args.full:
        n_reps = args.n_reps or 10
        hard_n = args.hard_n or 1000
        id_max = args.id_max or 100_000
        budgets = [int(x) for x in (args.budgets or "200,1000,5000").split(",") if x.strip()]
    else:
        n_reps = args.n_reps or 3
        hard_n = args.hard_n or 200
        id_max = args.id_max or 5_000
        budgets = [int(x) for x in (args.budgets or "200,1000").split(",") if x.strip()]

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    rows_path = OUT / f"runs_{stamp}.csv"
    summary_path = OUT / f"summary_{stamp}.json"

    py_fuzzer = sys.executable
    py_suite = str(ROOT / "testbeds" / ".venv" / "bin" / "python")
    if not Path(py_suite).exists():
        py_suite = py_fuzzer

    cfg = OUT / "hard_config.yaml"
    max_req = max(budgets) + 5000
    write_config(cfg, max_req)

    fieldnames = [
        "mode",
        "budget",
        "rep",
        "hard_n",
        "id_max",
        "seed",
        "precision",
        "recall",
        "tp",
        "fn",
        "fp",
        "findings",
        "probe_requests",
        "req_to_first",
        "req_to_all",
        "time_to_first_s",
        "time_to_all_s",
        "wall_s",
        "success_at_budget",
        "budget_exhausted",
    ]
    rows: list[dict] = []

    print(
        f"Ablation hard: N={hard_n} id_max={id_max} reps={n_reps} "
        f"budgets={budgets} modes={modes} expected_vuln={args.expected_vuln}"
    )

    try:
        with rows_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()

            for budget in budgets:
                for mode in modes:
                    for rep in range(1, n_reps + 1):
                        seed = 1000 * budget + 10 * hash(mode) % 97 + rep
                        print(f"\n--- mode={mode} budget={budget} rep={rep}/{n_reps} seed={seed} ---")
                        proc = start_hard(py_suite, hard_n, id_max, seed)
                        report = OUT / f"report_{mode}_b{budget}_r{rep}.json"
                        score_path = OUT / f"score_{mode}_b{budget}_r{rep}.json"
                        try:
                            cmd = [
                                py_fuzzer,
                                "-m",
                                "fuzzer",
                                "--config",
                                str(cfg),
                                "--mode",
                                mode,
                                "--generations",
                                str(args.generations),
                                "--pop-size",
                                str(args.pop_size),
                                "--no-smart-seeds",
                                "--blind-pool",
                                "--id-universe-max",
                                str(id_max),
                                "--universe-samples",
                                str(args.universe_samples),
                                "--probe-budget",
                                str(budget),
                                "--expected-vuln",
                                str(args.expected_vuln),
                                "--rng-seed",
                                str(seed + 7),
                                "--json-out",
                                str(report),
                            ]
                            subprocess.run(cmd, cwd=str(ROOT), check=False)
                            subprocess.run(
                                [
                                    py_fuzzer,
                                    str(ROOT / "eval" / "compare_fuzzer.py"),
                                    "--report",
                                    str(report),
                                    "--truth",
                                    str(HARD_TRUTH),
                                    "--json-out",
                                    str(score_path),
                                ],
                                cwd=str(ROOT),
                                check=True,
                            )
                            report_j = json.loads(report.read_text(encoding="utf-8"))
                            score_j = json.loads(score_path.read_text(encoding="utf-8"))
                            m = report_j.get("metrics") or {}
                            row = {
                                "mode": mode,
                                "budget": budget,
                                "rep": rep,
                                "hard_n": hard_n,
                                "id_max": id_max,
                                "seed": seed,
                                "precision": score_j.get("precision"),
                                "recall": score_j.get("recall"),
                                "tp": score_j.get("tp"),
                                "fn": score_j.get("fn"),
                                "fp": score_j.get("fp"),
                                "findings": report_j.get("summary", {}).get("total"),
                                "probe_requests": m.get("probe_requests"),
                                "req_to_first": m.get("requests_to_first_finding_after_bootstrap"),
                                "req_to_all": m.get("requests_to_all_after_bootstrap"),
                                "time_to_first_s": m.get("time_to_first_s"),
                                "time_to_all_s": m.get("time_to_all_s"),
                                "wall_s": m.get("wall_time_s"),
                                "success_at_budget": int(bool(m.get("success_at_budget"))),
                                "budget_exhausted": int(bool(m.get("budget_exhausted"))),
                            }
                            rows.append(row)
                            writer.writerow(row)
                            fh.flush()
                            print(
                                f"  recall={row['recall']} success={row['success_at_budget']} "
                                f"probe={row['probe_requests']} req→first={row['req_to_first']}"
                            )
                        finally:
                            proc.terminate()
                            try:
                                proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                            stop_port(HARD_PORT)
    finally:
        stop_port(HARD_PORT)

    # Aggregate mean±std
    cells: dict[tuple, list[dict]] = {}
    for r in rows:
        cells.setdefault((r["mode"], r["budget"]), []).append(r)

    summary = {
        "config": {
            "hard_n": hard_n,
            "id_max": id_max,
            "n_reps": n_reps,
            "budgets": budgets,
            "modes": modes,
            "expected_vuln": args.expected_vuln,
            "blind_pool": True,
            "smart_seeds": False,
            "full": args.full,
        },
        "cells": [],
    }
    print("\n==== mean ± std ====")
    for (mode, budget), cell_rows in sorted(cells.items(), key=lambda x: (x[0][1], x[0][0])):
        def col(name: str) -> list:
            out = []
            for r in cell_rows:
                v = r.get(name)
                if v is None:
                    continue
                try:
                    out.append(float(v))
                except (TypeError, ValueError):
                    continue
            return out

        rec_m, rec_s = mean_std(col("recall"))
        suc_m, suc_s = mean_std(col("success_at_budget"))
        p_m, p_s = mean_std(col("precision"))
        r1_m, r1_s = mean_std(col("req_to_first"))
        ra_m, ra_s = mean_std(col("req_to_all"))
        entry = {
            "mode": mode,
            "budget": budget,
            "n": len(cell_rows),
            "recall_mean": rec_m,
            "recall_std": rec_s,
            "precision_mean": p_m,
            "precision_std": p_s,
            "success_mean": suc_m,
            "success_std": suc_s,
            "req_to_first_mean": r1_m,
            "req_to_first_std": r1_s,
            "req_to_all_mean": ra_m,
            "req_to_all_std": ra_s,
        }
        summary["cells"].append(entry)
        def fmt(m, s):
            if m is None:
                return "n/a"
            if s is None:
                return f"{m:.3f}"
            return f"{m:.3f}±{s:.3f}"

        print(
            f"  {mode:10} budget={budget:5}  "
            f"R={fmt(rec_m, rec_s)}  Suc={fmt(suc_m, suc_s)}  "
            f"Req→1={fmt(r1_m, r1_s)}  Req→all={fmt(ra_m, ra_s)}"
        )

    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nWrote {rows_path}")
    print(f"Wrote {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
