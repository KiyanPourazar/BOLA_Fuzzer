#!/usr/bin/env python3
"""Live four-tool evaluation on EXTERNAL vulnerable APIs (not our own testbeds).

Targets (all self-hosted, localhost only):
  juice  - OWASP Juice Shop
  vampi  - VAmPI (vulnerable=1)
  crapi  - OWASP crAPI
  dvra   - Damn Vulnerable RESTaurant (HELD-OUT: fuzzer heuristics were frozen before it was ever run)

Tools (all executed live, nothing cached):
  ours             - evolutionary multi-identity fuzzer (generic profile)
  authprobe_auto   - AuthProbe, resources auto-detected from the spec
  authprobe_manual - AuthProbe, expert-declared list/fetch resource pairs
  evomaster        - EvoMaster black-box (Docker), both identities passed as auth headers
  restler          - RESTler compile+test (Docker), single identity (tool limitation)

Every repetition resets the target, recreates alice/bob and seeds their data, so all tools
face the same state. Results: eval/results/external/<target>/<stamp>/ (+ LATEST.md).

Usage:
  python3 eval/external_four.py --target juice
  python3 eval/external_four.py --target juice,vampi,crapi --reps 10
  python3 eval/external_four.py --target vampi --tools ours,authprobe_auto
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

EVAL = Path(__file__).resolve().parent
ROOT = EVAL.parent
sys.path.insert(0, str(EVAL))
sys.path.insert(0, str(EVAL / "external"))

from compare import findings_of, is_detection  # type: ignore  # noqa: E402
from compare_fuzzer import norm, score_report  # type: ignore  # noqa: E402
from targets import EVAL_NET, HELD_OUT, TARGETS, Identity, Target, attach_to_eval_network  # type: ignore  # noqa: E402

AUTHPROBE_PY = Path(
    os.environ.get("AUTHPROBE_PYTHON", str(ROOT.parent / "tools" / "AuthProbe" / ".venv" / "bin" / "python"))
)
EVOMASTER_IMAGE = os.environ.get("DEMO_EVOMASTER_IMAGE", "webfuzzing/evomaster:latest")
RESTLER_IMAGE = os.environ.get("DEMO_RESTLER_IMAGE", "restler-local:latest")
OUT_ROOT = EVAL / "results" / "external"
ALL_TOOLS = ["ours", "authprobe_auto", "authprobe_manual", "evomaster", "restler"]
LABELS = {
    "ours": "Our fuzzer (evo)",
    "authprobe_auto": "AuthProbe (auto)",
    "authprobe_manual": "AuthProbe (manual)",
    "evomaster": "EvoMaster",
    "restler": "RESTler",
}


def die(msg: str) -> None:
    sys.exit(f"ERROR: {msg}")


def fmt(x) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "n/a"
    if isinstance(x, float):
        return f"{x:.2f}"
    return str(x)


# --------------------------------------------------------------------------- scoring
def rows_from_detected(target: Target, detected: set[tuple[str, str]]) -> list[dict]:
    """Per ground-truth endpoint verdict from a set of (METHOD, normalised path)."""
    rows = []
    for e in target.truth():
        key = (e["method"].upper(), norm(e["path"]))
        hit = key in detected
        if e["vulnerable"]:
            status, ok = ("FOUND", True) if hit else ("MISSED", False)
        else:
            status, ok = ("FALSE_POSITIVE", False) if hit else ("OK", True)
        rows.append(
            {
                "method": e["method"].upper(),
                "path": e["path"],
                "truth": "vuln" if e["vulnerable"] else "secure",
                "status": status,
                "ok": ok,
                "gap": e.get("gap", ""),
            }
        )
    return rows


def summarize_rows(rows: list[dict]) -> dict:
    tp = sum(r["status"] == "FOUND" for r in rows)
    fn = sum(r["status"] == "MISSED" for r in rows)
    fp = sum(r["status"] == "FALSE_POSITIVE" for r in rows)
    tn = sum(r["status"] == "OK" for r in rows)
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "precision": (tp / (tp + fp)) if (tp + fp) else None,
        "recall": (tp / (tp + fn)) if (tp + fn) else None,
        "endpoints": rows,
    }


def print_progress(label: str, rows: list[dict], extra: str = "") -> None:
    print(f"\n--- {label}: per-API results {extra}---")
    width = max(len(f"{r['method']} {r['path']}") for r in rows)
    for r in rows:
        api = f"{r['method']} {r['path']}"
        print(f"  {api:<{width}}  [{r['status']:<15}]  {'OK' if r['ok'] else 'NOT OK'}")
    print(f"  => {sum(r['ok'] for r in rows)}/{len(rows)} endpoints OK")


# --------------------------------------------------------------------------- tools
def tool_ours(t: Target, ids: list[Identity], spec: Path, dest: Path, rng_seed: int) -> dict:
    cfg = {
        "target": {"base_url": t.base_url, "spec": str(spec)},
        "auth": {
            "login_path": t.login_path,
            "login_json": t.login_json,
            "scheme": "bearer",
            "username_field": t.username_field,
            "password_field": t.password_field,
            "token_path": t.token_path,
        },
        "identities": [
            ({"name": i.name, "username": i.username, "token": i.token} if t.static_tokens
             else {"name": i.name, "username": i.username, "password": i.password})
            for i in ids
        ],
        "settings": {"max_requests": t.fuzzer_max_requests},
    }
    cfg_path = dest / "config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    report_path = dest / "evo_report.json"
    started = time.time()
    proc = subprocess.run(
        [
            sys.executable, "-m", "fuzzer", "--config", str(cfg_path), "--profile", "generic",
            "--mode", "evo", "--rng-seed", str(rng_seed), "--json-out", str(report_path), "--exit-zero",
        ],
        cwd=str(ROOT), capture_output=True, text=True, timeout=900,
    )
    wall = time.time() - started
    (dest / "stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
    if not report_path.exists():
        raise RuntimeError(f"our fuzzer produced no report: {proc.stderr[-400:]}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    s = score_report(report, str(t.gt_file))
    verdict = {"FOUND": ("FOUND", True), "MISSED": ("MISSED", False), "FALSE POSITIVE": ("FALSE_POSITIVE", False)}
    rows = []
    for r in s["rows"]:
        status, ok = verdict.get(r["verdict"], ("OK", True))
        rows.append({"method": r["method"], "path": r["path"], "truth": r["truth"], "status": status, "ok": ok, "gap": r.get("gap", "")})
    out = summarize_rows(rows)
    found_vuln = sorted(f"{r['method']} {r['path']}" for r in rows if r["truth"] == "vuln" and r["status"] == "FOUND")
    out.update(
        requests=s.get("total_requests"), wall_s=round(wall, 1), notes=f"HTTP total={s.get('total_requests')}",
        reach={
            "vuln_total": sum(r["truth"] == "vuln" for r in rows), "reached": found_vuln,
            "reached_by_all_identities": found_vuln, "identities_used": [i.name for i in ids],
        },
    )
    return out


def tool_authprobe(t: Target, ids: list[Identity], spec: Path, dest: Path, manual: bool) -> dict:
    if not AUTHPROBE_PY.is_file():
        raise RuntimeError(f"AuthProbe python missing: {AUTHPROBE_PY}")
    cli = AUTHPROBE_PY.parent / "authprobe"
    lines = [
        "target:",
        f'  base_url: "{t.base_url}"',
        f'  spec: "{spec}"',
        "identities:",
    ]
    for i in ids:
        lines += [f"  - name: {i.name}", "    headers:", f'      Authorization: "Bearer {i.token}"']
    lines += ["settings:", "  fail_on: high", "  enumeration_neighbors: 5", "  allow_remote: false"]
    if manual:
        lines.append("resources:")
        for r in t.authprobe_resources:
            lines += [
                f"  - name: {r['name']}",
                f"    list_path: {r['list_path']}",
                f"    fetch_path: {r['fetch_path']}",
                f"    id_param: {r['id_param']}",
                f"    id_field: {r['id_field']}",
            ]
    cfg = dest / "authprobe.yaml"
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    started = time.time()
    proc = subprocess.run(
        [str(cli), "scan", "--config", str(cfg), "--format", "console", "--format", "json", "--out", str(dest)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=900,
    )
    wall = time.time() - started
    (dest / "stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
    report = dest / "authprobe.json"
    if not report.exists():
        raise RuntimeError(f"AuthProbe produced no report (exit {proc.returncode}): {proc.stderr[-300:]}")
    data = json.loads(report.read_text(encoding="utf-8"))
    detected: set[tuple[str, str]] = set()
    for f in findings_of(data):
        if not is_detection(f):
            continue
        ep = f.get("endpoint") or ""
        parts = ep.split(None, 1)
        method, path = (parts[0].upper(), parts[1]) if len(parts) == 2 else ("GET", ep)
        detected.add((method, norm(path)))
    out = summarize_rows(rows_from_detected(t, detected))
    out.update(requests=None, wall_s=round(wall, 1), notes=f"authprobe findings={len((data or {}).get('findings', []))}")
    return out


BOLA_PATTERNS = [
    r"\bola\b", r"\bidor\b", r"broken object level", r"insecure direct object", r"object level authorization",
    # EvoMaster's multi-user security phase (fault titles, see DefinedFaultCategory)
    r"allowed to modify resource that likely should",
    r"protected resource is accessible without",
]


def extract_bola_found(t: Target, blob: str) -> set[tuple[str, str]]:
    """Metric A: explicit BOLA/IDOR wording near a ground-truth path (generous to baselines)."""
    low = blob.lower()
    matches = [m for pat in BOLA_PATTERNS for m in re.finditer(pat, low)]
    detected: set[tuple[str, str]] = set()
    if not matches:
        return detected
    for e in t.truth():
        frag = e["path"]
        plain = re.sub(r"\{[^}]+\}", "", frag)
        for m in matches:
            window = blob[max(0, m.start() - 400) : m.end() + 400]
            if frag in window or (plain.strip("/") and plain in window):
                detected.add((e["method"].upper(), norm(e["path"])))
                break
    return detected


def _template_regex(path: str) -> re.Pattern:
    return re.compile("^" + re.sub(r"\\\{[^}]+\\\}", r"[^/?]+", re.escape(path.rstrip("/"))) + "/?$")


def match_truth(t: Target, method: str, concrete: str) -> tuple[str, str] | None:
    """Map a concrete request (GET /orders/7?x=1) to a ground-truth template; most literal match wins."""
    path = concrete.split("?", 1)[0]
    best, best_lit = None, -1
    for e in t.truth():
        if e["method"].upper() != method.upper():
            continue
        if _template_regex(e["path"]).match(path):
            lit = len(re.sub(r"\{[^}]+\}", "", e["path"]))
            if lit > best_lit:
                best, best_lit = (e["method"].upper(), norm(e["path"])), lit
    return best


def reach_from_calls(t: Target, calls: list[tuple]) -> set[tuple[str, str]]:
    """Metric B: ground-truth endpoints that the tool exercised successfully (2xx)."""
    hit = set()
    for method, path, status, *_ in calls:
        if 200 <= status < 300:
            m = match_truth(t, method, path)
            if m:
                hit.add(m)
    return hit


def calls_from_evomaster_tests(root: Path, token_owner: dict[str, str]) -> list[tuple[str, str, int, str]]:
    """(method, path, status, identity) for every generated call that asserts a status code."""
    calls = []
    pat = re.compile(
        r"(res_\d+)\s*=\s*requests\s*\\?\s*\.(get|post|put|patch|delete)\(\s*self\.baseUrlOfSut\s*\+\s*\"([^\"]*)\"", re.S
    )
    auth = re.compile(r'headers\["Authorization"\]\s*=\s*"Bearer ([^"]+)"')
    for f in root.rglob("EvoMaster_*_Test.py"):
        text = f.read_text(encoding="utf-8", errors="ignore")
        for m in pat.finditer(text):
            st = re.search(re.escape(m.group(1)) + r"\.status_code\s*==\s*(\d+)", text[m.end() : m.end() + 6000])
            if not st:
                continue
            toks = auth.findall(text[max(0, m.start() - 4000) : m.start()])
            who = token_owner.get(toks[-1], "anonymous") if toks else "anonymous"
            calls.append((m.group(2).upper(), m.group(3), int(st.group(1)), who))
    return calls


def calls_from_restler_logs(work: Path) -> list[tuple[str, str, int]]:
    calls = []
    send = re.compile(r"Sending: '([A-Z]+) (\S+) HTTP/1\.1")
    recv = re.compile(r"Received: 'HTTP/1\.1 (\d+)")
    for f in work.rglob("network.testing.*.txt"):
        pending = None
        for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = send.search(line)
            if m:
                pending = (m.group(1), m.group(2))
                continue
            r = recv.search(line)
            if r and pending:
                calls.append((pending[0], pending[1], int(r.group(1))))
                pending = None
    return calls


def reach_summary(t: Target, per_identity: dict[str, set[tuple[str, str]]]) -> dict:
    vuln = {(e["method"].upper(), norm(e["path"])) for e in t.truth() if e["vulnerable"]}
    union = set().union(*per_identity.values()) if per_identity else set()
    multi = set.intersection(*per_identity.values()) if len(per_identity) > 1 else set()
    return {
        "vuln_total": len(vuln),
        "reached": sorted(f"{m} {p}" for m, p in union & vuln),
        "reached_by_all_identities": sorted(f"{m} {p}" for m, p in multi & vuln),
        "identities_used": sorted(per_identity),
    }


def tool_evomaster(t: Target, ids: list[Identity], spec: Path, dest: Path, seconds: int) -> dict:
    """EvoMaster black-box with BOTH identities declared in a WFC auth file (em.yaml `auth:` with fixedHeaders).
    This enables its multi-user security/access-policy phase. (--header0/1/2 would be merged into one
    Authorization header and EvoMaster would only ever act as a single user.)"""
    gen = dest / "generated_tests"
    gen.mkdir(parents=True, exist_ok=True)
    cfg_dir = dest / "cfg"
    cfg_dir.mkdir(exist_ok=True)
    lines = ["auth:"]
    for i in ids:
        lines += [f"  - name: {i.name}", "    fixedHeaders:", "      - name: Authorization", f'        value: "Bearer {i.token}"']
    (cfg_dir / "em.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    cmd = [
        "docker", "run", "--rm", "--network", EVAL_NET,
        "-v", f"{gen}:/generated_tests", "-v", f"{spec.parent}:/spec:ro", "-v", f"{cfg_dir}:/cfg:ro", EVOMASTER_IMAGE,
        "--blackBox", "true",
        "--bbTargetUrl", f"http://target:{t.container_port}",
        "--bbSwaggerUrl", f"file:///spec/{spec.name}",
        "--maxTime", f"{seconds}s", "--configPath", "/cfg/em.yaml",
        "--outputFormat", "PYTHON_UNITTEST", "--outputFolder", "/generated_tests",
    ]
    started = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 300)
    wall = time.time() - started
    (dest / "stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
    blob = (proc.stdout or "") + "\n" + (proc.stderr or "")
    for p in gen.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".txt", ".md", ".json"}:
            blob += "\n" + p.read_text(encoding="utf-8", errors="ignore")
    if "terminated abruptly" in blob or not list(gen.glob("EvoMaster_*_Test.py")):
        raise RuntimeError(f"EvoMaster produced no tests (exit {proc.returncode}): {(proc.stdout or '')[-200:]}")
    owner = {i.token: i.name for i in ids}
    calls = calls_from_evomaster_tests(gen, owner)
    per_identity: dict[str, set[tuple[str, str]]] = {i.name: set() for i in ids}
    for who in per_identity:
        per_identity[who] = reach_from_calls(t, [c for c in calls if c[3] == who])
    m = re.search(r"Potential faults:\s*(\d+)", blob, re.I) or re.search(r"(\d+)\s+potential fault", blob, re.I)
    out = summarize_rows(rows_from_detected(t, extract_bola_found(t, blob)))
    out.update(
        requests=None, wall_s=round(wall, 1), reach=reach_summary(t, per_identity),
        notes=f"{seconds}s budget, both identities via WFC auth file; parsed_calls={len(calls)}; potential_faults={m.group(1) if m else '?'}",
    )
    return out


def tool_restler(
    t: Target, ids: list[Identity], spec: Path, dest: Path, time_budget_hours: float | None = None
) -> dict:
    work = dest / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    shutil.copy(spec, work / "openapi.json")
    tok = ids[0].token
    (work / "get_token.py").write_text(
        f"#!/usr/bin/env python3\nprint(\"{{u'app1': {{}}}}\")\nprint(\"Authorization: Bearer {tok}\")\n",
        encoding="utf-8",
    )
    os.chmod(work / "get_token.py", 0o755)

    def docker_sh(script: str, timeout: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "run", "--rm", "--network", EVAL_NET, "-v", f"{work}:/mnt", "-w", "/mnt",
             RESTLER_IMAGE, "sh", "-c", script],
            capture_output=True, text=True, timeout=timeout,
        )

    started = time.time()
    c = docker_sh("/RESTler/restler/Restler compile --api_spec /mnt/openapi.json", 240)
    (dest / "compile_stdout.txt").write_text(c.stdout, encoding="utf-8")
    (dest / "compile_stderr.txt").write_text(c.stderr, encoding="utf-8")
    if not (work / "Compile" / "grammar.py").exists():
        raise RuntimeError(f"RESTler compile failed (exit {c.returncode}): {(c.stderr or c.stdout)[-300:]}")
    settings = {
        "max_combinations": 20, "max_request_execution_time": 10, "token_refresh_interval": 300,
        "token_refresh_cmd": "python3 /mnt/get_token.py", "host": "target", "target_port": t.container_port,
    }
    if time_budget_hours:
        settings["time_budget"] = time_budget_hours
    (work / "engine_settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")
    p = docker_sh(
        "/RESTler/restler/Restler test --grammar_file /mnt/Compile/grammar.py --dictionary_file /mnt/Compile/dict.json "
        f"--settings /mnt/engine_settings.json --no_ssl --host target --target_port {t.container_port} "
        '--token_refresh_command "python3 /mnt/get_token.py" --token_refresh_interval 300',
        420,
    )
    wall = time.time() - started
    (dest / "test_stdout.txt").write_text(p.stdout, encoding="utf-8")
    (dest / "test_stderr.txt").write_text(p.stderr, encoding="utf-8")
    parts = [p.stdout or "", p.stderr or ""]
    for f in work.rglob("*"):
        if not f.is_file() or f.stat().st_size > 2_000_000:
            continue
        rel = str(f.relative_to(work)).lower()
        if "bug_bucket" in rel or rel.endswith("bugs.json") or "resultsanalyzer" in rel:
            parts.append(f.read_text(encoding="utf-8", errors="ignore"))
    out = summarize_rows(rows_from_detected(t, extract_bola_found(t, "\n".join(parts))))
    n_bugs = sum(1 for f in work.rglob("*") if f.is_file() and "bug_buckets" in str(f))
    rcalls = calls_from_restler_logs(work)
    out.update(
        requests=None, wall_s=round(wall, 1),
        reach=reach_summary(t, {ids[0].name: reach_from_calls(t, rcalls)}),
        notes=f"bug_bucket_files={n_bugs}; parsed_calls={len(rcalls)}",
    )
    return out


# --------------------------------------------------------------------------- orchestration
def prepare(t: Target, run_dir: Path) -> tuple[list[Identity], Path]:
    print(f"[{t.key}] resetting target and creating identities ...")
    t.reset(t)
    ids = t.setup(t)
    attach_to_eval_network(t)
    if len(ids) < 2:
        die(f"{t.key}: setup produced <2 identities")
    spec = run_dir / "spec" / "openapi.json"
    spec.parent.mkdir(parents=True, exist_ok=True)
    if t.spec_file:
        shutil.copy(t.spec_file, spec)
    else:
        import urllib.request

        with urllib.request.urlopen(t.base_url + (t.spec_path_on_server or "/openapi.json"), timeout=20) as r:
            spec.write_bytes(r.read())
    return ids, spec


def run_tool(name: str, t: Target, ids: list[Identity], spec: Path, run_dir: Path, rep: int, evo_seconds: int) -> dict:
    dest = run_dir / name
    dest.mkdir(parents=True, exist_ok=True)
    print(f"[{t.key}] rep {rep}: {LABELS[name]} ...")
    try:
        if name == "ours":
            res = tool_ours(t, ids, spec, dest, rng_seed=41 + rep)
        elif name == "authprobe_auto":
            res = tool_authprobe(t, ids, spec, dest, manual=False)
        elif name == "authprobe_manual":
            res = tool_authprobe(t, ids, spec, dest, manual=True)
        elif name == "evomaster":
            res = tool_evomaster(t, ids, spec, dest, evo_seconds)
        elif name == "restler":
            res = tool_restler(t, ids, spec, dest)
        else:
            raise RuntimeError(f"unknown tool {name}")
    except Exception as e:  # noqa: BLE001
        print(f"  !! {LABELS[name]} failed: {e}")
        res = {"error": str(e), "endpoints": [], "tp": 0, "fn": 0, "fp": 0, "tn": 0, "precision": None, "recall": None}
    res.update(tool=name, label=LABELS[name], rep=rep, source="live")
    (dest / "score.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    if res.get("endpoints"):
        print_progress(LABELS[name], res["endpoints"])
    return res


def mean_sd(vals: list[float]) -> tuple[float | None, float | None]:
    vals = [v for v in vals if v is not None]
    if not vals:
        return None, None
    return statistics.mean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0)


def pm(vals: list[float]) -> str:
    m, s = mean_sd(vals)
    if m is None:
        return "n/a"
    return f"{m:.2f} ± {s:.2f}" if len(vals) > 1 else f"{m:.2f}"


def write_summary(t: Target, runs: list[dict], out: Path, meta: dict) -> str:
    by_tool: dict[str, list[dict]] = {}
    for r in runs:
        by_tool.setdefault(r["tool"], []).append(r)
    lines = [
        f"# External evaluation — {t.title}",
        "",
        f"- timestamp: `{meta['stamp']}`  repetitions: {meta['reps']}  target: `{t.base_url}`",
        f"- fuzzer source fingerprint (sha256 of fuzzer/*.py): `{meta.get('fuzzer_sha256', '?')}`",
        f"- ground truth: `{t.gt_file.relative_to(ROOT)}` "
        f"({sum(e['vulnerable'] for e in t.truth())} vulnerable, {sum(not e['vulnerable'] for e in t.truth())} secure)",
        "- every number comes from live executions in this run",
        "",
        "| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    agg = {}
    for tool in ALL_TOOLS:
        rs = by_tool.get(tool)
        if not rs:
            continue
        prec = [r["precision"] for r in rs if r.get("precision") is not None]
        rec = [r["recall"] for r in rs if r.get("recall") is not None]
        agg[tool] = {
            "precision": mean_sd(prec), "recall": mean_sd(rec),
            "tp": mean_sd([r["tp"] for r in rs]), "fn": mean_sd([r["fn"] for r in rs]), "fp": mean_sd([r["fp"] for r in rs]),
            "requests": mean_sd([r["requests"] for r in rs if r.get("requests") is not None]),
            "wall": mean_sd([r["wall_s"] for r in rs if r.get("wall_s") is not None]),
            "errors": sum(1 for r in rs if r.get("error")),
        }
        lines.append(
            f"| **{LABELS[tool]}** | {pm(prec) if prec else 'n/a'} | **{pm(rec)}** | {pm([r['tp'] for r in rs])} | "
            f"{pm([r['fn'] for r in rs])} | {pm([r['fp'] for r in rs])} | "
            f"{pm([r['requests'] for r in rs if r.get('requests') is not None]) if any(r.get('requests') for r in rs) else 'n/a'} | "
            f"{pm([r['wall_s'] for r in rs if r.get('wall_s') is not None])} |"
        )
    reach_rows = []
    for tool in ALL_TOOLS:
        rs = [r for r in by_tool.get(tool, []) if r.get("reach")]
        if not rs:
            continue
        vt = rs[0]["reach"]["vuln_total"]
        reach_rows.append(
            f"| {LABELS[tool]} | {pm([len(r['reach']['reached']) for r in rs])} / {vt} | "
            f"{pm([len(r['reach']['reached_by_all_identities']) for r in rs])} / {vt} | "
            f"{pm([r['tp'] for r in rs])} / {vt} |"
        )
    if reach_rows:
        lines += [
            "",
            "## Metric B — reachability of the vulnerable endpoints",
            "A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). "
            "Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / "
            "actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.",
            "",
            "| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |",
            "|---|---:|---:|---:|",
            *reach_rows,
        ]
    lines += ["", "## Per-API results (last repetition)"]
    for tool in ALL_TOOLS:
        rs = by_tool.get(tool)
        if not rs:
            continue
        last = rs[-1]
        lines += ["", f"### {LABELS[tool]}", "| API | Truth | Status | OK? |", "|---|---|---|---|"]
        for e in last.get("endpoints") or []:
            lines.append(f"| `{e['method']} {e['path']}` | {e['truth']} | {e['status']} | {'yes' if e['ok'] else 'no'} |")
        if last.get("error"):
            lines.append(f"\n**ERROR:** {last['error']}")
    lines += ["", "## Notes"]
    for tool in ALL_TOOLS:
        rs = by_tool.get(tool)
        if rs:
            lines.append(f"- **{LABELS[tool]}**: {rs[-1].get('notes', '')}")
    lines += [
        "- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), "
        "generous to the baselines: any ground-truth path mentioned within 400 characters counts.",
        "- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).",
        "",
        f"Artifacts: `{out}`",
    ]
    md = "\n".join(lines) + "\n"
    (out / "summary.md").write_text(md, encoding="utf-8")
    (out / "summary.json").write_text(
        json.dumps({"meta": meta, "runs": runs}, indent=2, default=str), encoding="utf-8"
    )
    latest = OUT_ROOT / t.key / "LATEST.md"
    latest.write_text(md, encoding="utf-8")
    (OUT_ROOT / t.key / "LATEST.json").write_text((out / "summary.json").read_text(encoding="utf-8"), encoding="utf-8")
    return md


def fuzzer_fingerprint() -> str:
    """Hash of the fuzzer sources so a result can be tied to the exact code that produced it."""
    import hashlib

    h = hashlib.sha256()
    for f in sorted((ROOT / "fuzzer").glob("*.py")):
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="juice", help="comma list: juice,vampi,crapi,dvra or 'all' (= the three development targets; dvra is the held-out target and must be named explicitly)")
    ap.add_argument("--tools", default=",".join(ALL_TOOLS))
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--evomaster-seconds", type=int, default=int(os.environ.get("DEMO_EVOMASTER_SECONDS", "90")))
    ap.add_argument("--show", action="store_true", help="print last LATEST.md for the target(s)")
    args = ap.parse_args()

    keys = [k for k in TARGETS if k not in HELD_OUT] if args.target == "all" else [k.strip() for k in args.target.split(",") if k.strip()]
    for k in keys:
        if k not in TARGETS:
            die(f"unknown target {k!r}; choose from {sorted(TARGETS)}")
    if args.show:
        for k in keys:
            p = OUT_ROOT / k / "LATEST.md"
            print(p.read_text(encoding="utf-8") if p.exists() else f"(no results yet for {k})")
        return
    tools = [x.strip() for x in args.tools.split(",") if x.strip()]
    for x in tools:
        if x not in ALL_TOOLS:
            die(f"unknown tool {x!r}; choose from {ALL_TOOLS}")
    if any(x in tools for x in ("evomaster", "restler")):
        if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
            die("Docker is required for EvoMaster/RESTler")

    for k in keys:
        t = TARGETS[k]
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = OUT_ROOT / k / stamp
        out.mkdir(parents=True)
        runs: list[dict] = []
        for rep in range(1, args.reps + 1):
            run_dir = out / f"rep_{rep:02d}"
            run_dir.mkdir()
            ids, spec = prepare(t, run_dir)
            for name in tools:
                if name == "authprobe_manual" and not t.authprobe_resources:
                    continue  # no list/fetch pair to declare for this target
                runs.append(run_tool(name, t, ids, spec, run_dir, rep, args.evomaster_seconds))
        meta = {"fuzzer_sha256": fuzzer_fingerprint(), "stamp": stamp, "reps": args.reps, "target": k, "tools": tools, "evomaster_seconds": args.evomaster_seconds}
        md = write_summary(t, runs, out, meta)
        print("\n" + "=" * 78 + f"\nEXTERNAL BOARD — {t.title}\n" + "=" * 78)
        print(md)


if __name__ == "__main__":
    main()
