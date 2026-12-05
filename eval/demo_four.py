#!/usr/bin/env python3
"""Live four-tool demo on the Django shop testbed — no canned scores.

Runs for real:
  1) our evo fuzzer
  2) AuthProbe (manual resources)
  3) EvoMaster (Docker webfuzzing/evomaster)
  4) RESTler (Docker restler-local: compile + test)

Writes one board:
  eval/results/demo_four/LATEST.md
  eval/results/demo_four/LATEST.json

Usage:
  # start/reuse shop on :8000, run all four live
  python3 eval/demo_four.py --ensure-shop

  # print last board
  python3 eval/demo_four.py --show
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = Path(__file__).resolve().parent
TESTBED = ROOT / "testbed"
TRUTH = TESTBED / "ground_truth.json"
OUT_ROOT = EVAL / "results" / "demo_four"
LATEST_JSON = OUT_ROOT / "LATEST.json"
LATEST_MD = OUT_ROOT / "LATEST.md"
HOST, PORT = "127.0.0.1", 8000
BASE = f"http://{HOST}:{PORT}"

AUTHPROBE_PY = Path(
    os.environ.get(
        "AUTHPROBE_PYTHON",
        str(ROOT.parent / "tools" / "AuthProbe" / ".venv" / "bin" / "python"),
    )
)
EVOMASTER_IMAGE = os.environ.get("DEMO_EVOMASTER_IMAGE", "webfuzzing/evomaster:latest")
RESTLER_IMAGE = os.environ.get("DEMO_RESTLER_IMAGE", "restler-local:latest")
EVOMASTER_SECONDS = int(os.environ.get("DEMO_EVOMASTER_SECONDS", "90"))

TESTBED_PY_CANDIDATES = [
    Path(os.environ["TESTBED_PYTHON"]) if os.environ.get("TESTBED_PYTHON") else None,
    TESTBED / "venv" / "bin" / "python",
    TESTBED / ".venv" / "bin" / "python",
    ROOT.parent / "tools" / "bola-testbed-venv" / "bin" / "python",
]

VULN_URLS = [
    "GET /api/orders/{id}/",
    "PUT /api/orders/{id}/",
    "PATCH /api/orders/{id}/",
    "GET /api/profiles/{id}/",
    "POST /api/invoices/",
    "GET /api/receipts/{id}/",
    "GET /api/users/{user_id}/orders/{order_id}/",
    "GET /api/shipments/{id}/",
]


def die(msg: str) -> None:
    sys.exit(f"ERROR: {msg}")


def testbed_python() -> Path:
    for p in TESTBED_PY_CANDIDATES:
        if p and p.is_file():
            return p
    die("No testbed Python found. Set TESTBED_PYTHON or create testbed/venv.")


def port_open() -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((HOST, PORT)) == 0


def wait_shop(timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    url = BASE + "/openapi.json"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    die(f"Shop not ready at {url}")


def docker_ok() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except Exception:
        return False


def require_docker() -> None:
    if not docker_ok():
        die(
            "Docker is required for live EvoMaster/RESTler. "
            "Start Docker Desktop, then re-run: python3 eval/demo_four.py --ensure-shop"
        )
    # verify images exist
    for img in (EVOMASTER_IMAGE, RESTLER_IMAGE):
        r = subprocess.run(["docker", "image", "inspect", img], capture_output=True)
        if r.returncode != 0:
            die(f"Missing Docker image {img}. Pull/build it first.")


def shop_env() -> dict:
    return {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "PYTHONDONTWRITEBYTECODE": "1",
        "BOLA_REQUEST_LOG": "1",
    }


def reseed_shop() -> None:
    """Reset Django shop to the planted GT (alice/bob only).

    Prior EvoMaster/RESTler runs create hundreds of objects; that inflates the
    id pool and can burn the fuzzer HTTP budget during bootstrap.
    """
    py = testbed_python()
    env = shop_env()
    print("[shop] reseeding clean alice/bob ground truth …")
    # Stop relying on "already seeded" short-circuit: wipe shop tables then seed.
    flush = subprocess.run(
        [str(py), str(TESTBED / "manage.py"), "flush", "--no-input"],
        cwd=str(TESTBED),
        env=env,
        capture_output=True,
        text=True,
    )
    if flush.returncode != 0:
        die(f"shop flush failed:\n{flush.stderr or flush.stdout}")
    seed = subprocess.run(
        [str(py), str(TESTBED / "manage.py"), "seed"],
        cwd=str(TESTBED),
        env=env,
        capture_output=True,
        text=True,
    )
    if seed.returncode != 0:
        die(f"shop seed failed:\n{seed.stderr or seed.stdout}")
    # clear request log so demo artifacts stay readable
    for log in (TESTBED / "request_log.jsonl", EVAL / ".runtime" / "request_log.jsonl"):
        if log.exists():
            log.write_text("", encoding="utf-8")
    print(f"[shop] seed ok: {(seed.stdout or '').strip() or 'done'}")


def ensure_shop(start: bool, *, reseed: bool = True) -> subprocess.Popen | None:
    py = testbed_python()
    env = shop_env()
    OUT_ROOT.mkdir(parents=True, exist_ok=True)

    already = port_open()
    if already:
        # Reuse live server; always reseed so leftover EvoMaster/RESTler rows don't explode bootstrap.
        if reseed:
            reseed_shop()
        print(f"[shop] using existing server at {BASE}")
        return None

    if not start:
        die(f"Shop not running on {BASE}. Pass --ensure-shop or start it yourself.")

    # migrate + reseed before listen
    subprocess.run(
        [str(py), str(TESTBED / "manage.py"), "migrate", "--run-syncdb"],
        cwd=str(TESTBED),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    if reseed:
        reseed_shop()

    print(f"[shop] starting with {py} …")
    log = (OUT_ROOT / "_shop.log").open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(py), str(TESTBED / "manage.py"), "runserver", f"{HOST}:{PORT}", "--noreload"],
        cwd=str(TESTBED),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    wait_shop()
    return proc


def alice_token() -> str:
    py = testbed_python()
    code = (
        "from rest_framework.authtoken.models import Token; "
        "from django.contrib.auth import get_user_model; "
        "u=get_user_model().objects.get(username='alice'); "
        "print(Token.objects.get(user=u).key)"
    )
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [str(py), str(TESTBED / "manage.py"), "shell", "-c", code],
        cwd=str(TESTBED),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line and all(c.isalnum() for c in line) and len(line) >= 20:
            return line
    die(f"Could not read alice token.\nstdout={proc.stdout}\nstderr={proc.stderr}")


def fetch_openapi(dest: Path) -> None:
    with urllib.request.urlopen(BASE + "/openapi.json", timeout=15) as r:
        dest.write_bytes(r.read())


def fmt(x) -> str:
    if x is None:
        return "—"
    if isinstance(x, float):
        return f"{x:.2f}"
    return str(x)


def load_truth_endpoints() -> list[dict]:
    return json.loads(TRUTH.read_text(encoding="utf-8"))["endpoints"]


def verdicts_from_found(found: list[str]) -> list[dict]:
    """Per ground-truth endpoint: FOUND / MISSED / OK / FALSE_POSITIVE."""
    found_set = set(found)
    rows = []
    for e in load_truth_endpoints():
        key = f"{e['method'].upper()} {e['path']}"
        hit = key in found_set
        if e["vulnerable"]:
            status = "FOUND" if hit else "MISSED"
            ok = hit
        else:
            status = "FALSE_POSITIVE" if hit else "OK"
            ok = not hit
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


def score_from_found(found: list[str]) -> dict:
    rows = verdicts_from_found(found)
    tp = sum(1 for r in rows if r["status"] == "FOUND")
    fn = sum(1 for r in rows if r["status"] == "MISSED")
    fp = sum(1 for r in rows if r["status"] == "FALSE_POSITIVE")
    tn = sum(1 for r in rows if r["status"] == "OK")
    return {
        "precision": (tp / (tp + fp)) if (tp + fp) else None,
        "recall": (tp / (tp + fn)) if (tp + fn) else 0.0,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "found_urls": [f"{r['method']} {r['path']}" for r in rows if r["status"] == "FOUND"],
        "endpoints": rows,
    }


def print_endpoint_progress(tool_label: str, endpoints: list[dict]) -> None:
    """Print each tested API with OK / FOUND / MISSED / FALSE_POSITIVE."""
    print()
    print(f"--- {tool_label}: per-API results ---")
    width = max(len(f"{r['method']} {r['path']}") for r in endpoints) if endpoints else 40
    for r in endpoints:
        api = f"{r['method']} {r['path']}"
        tag = r["status"]
        mark = "OK" if r["ok"] else "NOT OK"
        # For vulns, FOUND is the desired outcome (OK). For secure, OK means not reported.
        print(f"  {api:<{width}}  [{tag:<15}]  {mark}")
    n_ok = sum(1 for r in endpoints if r["ok"])
    print(f"  => {n_ok}/{len(endpoints)} endpoints OK for this tool's expected behavior")
    print()


# ---------------- our fuzzer ----------------
def run_our_fuzzer(out: Path) -> dict:
    print("[1/4] LIVE our evo fuzzer …")
    dest = out / "ours"
    dest.mkdir(parents=True, exist_ok=True)
    report = dest / "evo_report.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "fuzzer",
            "--config",
            str(ROOT / "fuzzer" / "config.yaml"),
            "--mode",
            "evo",
            "--json-out",
            str(report),
            "--exit-zero",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    (dest / "stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
    if not report.exists():
        die(f"our fuzzer produced no report (exit {proc.returncode}). See ours/stderr.txt")

    score_path = dest / "score.json"
    score_proc = subprocess.run(
        [
            sys.executable,
            str(EVAL / "compare_fuzzer.py"),
            "--report",
            str(report),
            "--truth",
            str(TRUTH),
            "--json-out",
            str(score_path),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    (dest / "compare.txt").write_text(score_proc.stdout, encoding="utf-8")
    score = json.loads(score_path.read_text(encoding="utf-8"))
    found = [f"{r['method']} {r['path']}" for r in score.get("rows", []) if r.get("verdict") == "FOUND"]
    endpoints = []
    for r in score.get("rows", []):
        v = r.get("verdict")
        if v == "FOUND":
            status, ok = "FOUND", True
        elif v == "MISSED":
            status, ok = "MISSED", False
        elif v == "FALSE POSITIVE":
            status, ok = "FALSE_POSITIVE", False
        else:
            status, ok = "OK", True
        endpoints.append(
            {
                "method": r["method"],
                "path": r["path"],
                "truth": r.get("truth"),
                "status": status,
                "ok": ok,
                "gap": r.get("gap", ""),
            }
        )
    result = {
        "tool": "our_evo",
        "label": "Our fuzzer (evo)",
        "source": "live",
        "precision": score.get("precision"),
        "recall": score.get("recall"),
        "tp": score.get("tp"),
        "fn": score.get("fn"),
        "fp": score.get("fp"),
        "tn": score.get("tn"),
        "found_urls": found,
        "endpoints": endpoints,
        "notes": f"live evo; HTTP total={score.get('total_requests')}",
        "exit_code": proc.returncode,
    }
    print_endpoint_progress(result["label"], endpoints)
    return result


# ---------------- AuthProbe ----------------
def score_authprobe_json(report_path: Path) -> dict:
    sys.path.insert(0, str(EVAL))
    from compare import findings_of, is_detection, norm  # type: ignore

    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = [f for f in findings_of(report) if is_detection(f)]
    detected = set()
    for f in findings:
        ep = f.get("endpoint") or ""
        parts = ep.split(None, 1)
        if len(parts) == 2:
            method, path = parts[0].upper(), parts[1]
        else:
            method, path = "GET", ep
        detected.add((method, norm(path)))

    truth = json.loads(TRUTH.read_text(encoding="utf-8"))["endpoints"]
    tp = fn = fp = tn = 0
    found = []
    for e in truth:
        key = (e["method"].upper(), norm(e["path"]))
        hit = key in detected
        if e["vulnerable"]:
            if hit:
                tp += 1
                found.append(f"{e['method'].upper()} {e['path']}")
            else:
                fn += 1
        else:
            if hit:
                fp += 1
            else:
                tn += 1
    return {
        "precision": (tp / (tp + fp)) if (tp + fp) else None,
        "recall": (tp / (tp + fn)) if (tp + fn) else 0.0,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "found_urls": found,
        "endpoints": verdicts_from_found(found),
    }


def run_authprobe(out: Path) -> dict:
    print("[2/4] LIVE AuthProbe …")
    dest = out / "authprobe"
    dest.mkdir(parents=True, exist_ok=True)
    if not AUTHPROBE_PY.is_file():
        die(f"AuthProbe python missing: {AUTHPROBE_PY}")
    authprobe_cli = AUTHPROBE_PY.parent / "authprobe"
    if not authprobe_cli.is_file():
        die(f"authprobe CLI missing: {authprobe_cli}")

    py = testbed_python()
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join(p for p in (str(TESTBED), os.environ.get("PYTHONPATH", "")) if p),
    }
    subprocess.run(
        [
            sys.executable,
            str(EVAL / "make_config.py"),
            "--python",
            str(py),
            "--spec",
            "auto",
            "--resources",
            str(EVAL / "manual_resources.yaml"),
        ],
        cwd=str(ROOT),
        env=env,
        check=True,
    )
    config = EVAL / "my.yaml"
    scan = subprocess.run(
        [
            str(authprobe_cli),
            "scan",
            "--config",
            str(config),
            "--format",
            "console",
            "json",
            "--out",
            str(dest),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    (dest / "stdout.txt").write_text(scan.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(scan.stderr, encoding="utf-8")
    report = dest / "authprobe.json"
    if not report.exists():
        die(f"AuthProbe produced no authprobe.json (exit {scan.returncode})")
    scored = score_authprobe_json(report)
    if "endpoints" not in scored:
        scored["endpoints"] = verdicts_from_found(scored.get("found_urls") or [])
    (dest / "score.json").write_text(json.dumps(scored, indent=2), encoding="utf-8")
    result = {
        "tool": "authprobe",
        "label": "AuthProbe (manual)",
        "source": "live",
        **scored,
        "notes": "live manual-resources scan",
        "exit_code": scan.returncode,
    }
    print_endpoint_progress(result["label"], result["endpoints"])
    return result


# ---------------- EvoMaster ----------------
def extract_bola_mentions(blob: str) -> list[str]:
    """Metric A — explicit BOLA/IDOR report only (not schema dump + generic warnings).

    Requires a strong keyword with word boundaries (so path '.../bola-fuzzer/...' does NOT
    count as BOLA). Generic EvoMaster 'access policy validation' tips do NOT count.
    """
    low = blob.lower()
    # word-boundary for short tokens; phrases matched literally
    patterns = [
        r"\bola\b",
        r"\bidor\b",
        r"broken object level",
        r"insecure direct object",
        r"object level authorization",
    ]
    matches = []
    for pat in patterns:
        for m in re.finditer(pat, low):
            matches.append(m)
    if not matches:
        return []
    hit = []
    for key in VULN_URLS:
        frag = key.split(" ", 1)[1]
        plain = re.sub(r"\{[^}]+\}", "", frag)
        for m in matches:
            window = blob[max(0, m.start() - 400) : m.end() + 400]
            if frag in window or plain in window:
                hit.append(key)
                break
    return hit


def run_evomaster(out: Path) -> dict:
    print(f"[3/4] LIVE EvoMaster ({EVOMASTER_SECONDS}s) …")
    dest = out / "evomaster"
    dest.mkdir(parents=True, exist_ok=True)
    gen = dest / "generated_tests"
    gen.mkdir(exist_ok=True)
    token = alice_token()
    cmd = [
        "docker",
        "run",
        "--rm",
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        f"{gen}:/generated_tests",
        EVOMASTER_IMAGE,
        "--blackBox",
        "true",
        "--bbSwaggerUrl",
        f"http://host.docker.internal:{PORT}/openapi.json",
        "--maxTime",
        f"{EVOMASTER_SECONDS}s",
        "--outputFormat",
        "PYTHON_UNITTEST",
        "--outputFolder",
        "/generated_tests",
        "--header0",
        f"Authorization: Token {token}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=EVOMASTER_SECONDS + 120)
    (dest / "stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (dest / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
    (dest / "exit_code.txt").write_text(str(proc.returncode) + "\n", encoding="utf-8")

    blob = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # Also scan generated tests for authz assertions
    for p in gen.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".java", ".kt", ".txt", ".md"}:
            try:
                blob += "\n" + p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                pass

    found = extract_bola_mentions(blob)
    # Count generic faults mentioned for notes
    faults = 0
    m = re.search(r"(\d+)\s+potential fault", blob, re.I)
    if m:
        faults = int(m.group(1))
    scored = score_from_found(found)
    # If no BOLA wording, precision for BOLA metric is n/a (0 reported)
    if not found:
        scored["precision"] = None
    result = {
        "tool": "evomaster",
        "label": "EvoMaster",
        "source": "live",
        **scored,
        "notes": f"live docker {EVOMASTER_SECONDS}s; potential_faults≈{faults}; Metric A=explicit BOLA/IDOR only",
        "exit_code": proc.returncode,
        "raw_faults_mentioned": faults,
    }
    (dest / "score.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    if proc.returncode not in (0, 1):  # some versions non-zero even on success
        # still accept if we got stdout with EvoMaster banner
        if "EvoMaster" not in blob:
            die(f"EvoMaster failed (exit {proc.returncode}). See evomaster/stderr.txt")
    print_endpoint_progress(result["label"], result["endpoints"])
    return result


# ---------------- RESTler ----------------
def run_restler(out: Path) -> dict:
    print("[4/4] LIVE RESTler (compile + test) …")
    dest = out / "restler"
    work = dest / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    fetch_openapi(work / "openapi.json")
    token = alice_token()
    (work / "get_token.py").write_text(
        "#!/usr/bin/env python3\n"
        "print(\"{u'app1': {}}\")\n"
        f'print("Authorization: Token {token}")\n',
        encoding="utf-8",
    )
    os.chmod(work / "get_token.py", 0o755)

    # compile
    compile_cmd = [
        "docker",
        "run",
        "--rm",
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        f"{work}:/mnt",
        "-w",
        "/mnt",
        RESTLER_IMAGE,
        "sh",
        "-c",
        "/RESTler/restler/Restler compile --api_spec /mnt/openapi.json",
    ]
    cproc = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=180)
    (dest / "compile_stdout.txt").write_text(cproc.stdout, encoding="utf-8")
    (dest / "compile_stderr.txt").write_text(cproc.stderr, encoding="utf-8")
    grammar = work / "Compile" / "grammar.py"
    dictionary = work / "Compile" / "dict.json"
    if not grammar.exists():
        die(f"RESTler compile failed (exit {cproc.returncode}). See restler/compile_*.txt")

    # optional engine settings override
    settings = {
        "max_combinations": 20,
        "max_request_execution_time": 10,
        "token_refresh_interval": 300,
        "token_refresh_cmd": "python3 /mnt/get_token.py",
        "host": "host.docker.internal",
        "target_port": PORT,
    }
    (work / "engine_settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")

    test_cmd = [
        "docker",
        "run",
        "--rm",
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        f"{work}:/mnt",
        "-w",
        "/mnt",
        RESTLER_IMAGE,
        "sh",
        "-c",
        (
            "/RESTler/restler/Restler test "
            "--grammar_file /mnt/Compile/grammar.py "
            "--dictionary_file /mnt/Compile/dict.json "
            "--settings /mnt/engine_settings.json "
            "--no_ssl "
            "--host host.docker.internal "
            f"--target_port {PORT} "
            '--token_refresh_command "python3 /mnt/get_token.py" '
            "--token_refresh_interval 300"
        ),
    ]
    tproc = subprocess.run(test_cmd, capture_output=True, text=True, timeout=300)
    (dest / "test_stdout.txt").write_text(tproc.stdout, encoding="utf-8")
    (dest / "test_stderr.txt").write_text(tproc.stderr, encoding="utf-8")
    (dest / "exit_code.txt").write_text(str(tproc.returncode) + "\n", encoding="utf-8")

    # Metric A only from bug buckets / analyzer text — NOT OpenAPI/grammar dumps
    blob_parts: list[str] = [tproc.stdout or "", tproc.stderr or ""]
    for p in work.rglob("*"):
        if not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        rel = str(p.relative_to(work)).lower()
        if "bug_bucket" in rel or rel.endswith("bugs.json") or "resultsanalyzer" in rel:
            try:
                blob_parts.append(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                pass
    blob = "\n".join(blob_parts)
    found = extract_bola_mentions(blob)
    # also record non-BOLA bug bucket names for the note
    bucket_names = sorted({p.name for p in work.rglob("bug_buckets*") if p.is_file()})
    scored = score_from_found(found)
    if not found:
        scored["precision"] = None
    # note HTTP 500 buckets if present
    n500 = sum(1 for p in work.rglob("*") if p.is_file() and "500" in p.name.lower())
    result = {
        "tool": "restler",
        "label": "RESTler",
        "source": "live",
        **scored,
        "notes": (
            f"live compile+test; exit={tproc.returncode}; "
            f"http500_bug_files={n500}; Metric A=explicit BOLA/IDOR only"
        ),
        "exit_code": tproc.returncode,
        "bug_bucket_files": bucket_names[:20],
    }
    (dest / "score.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print_endpoint_progress(result["label"], result["endpoints"])
    return result


# ---------------- board ----------------
def write_board(results: list[dict], out: Path, meta: dict) -> None:
    payload = {"meta": meta, "results": results}
    (out / "summary.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    LATEST_JSON.write_text((out / "summary.json").read_text(encoding="utf-8"), encoding="utf-8")

    lines = [
        "# Demo board — live four-tool run on Django shop",
        "",
        f"- timestamp: `{meta['timestamp']}`",
        f"- target: `{meta['base_url']}`",
        f"- OpenAPI: `{meta['base_url']}/openapi.json`",
        "- All rows below come from this live run (`source=live`).",
        "",
        "| Tool | Source | Precision | Recall (BOLA) | TP | FN | FP |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| **{r['label']}** | {r['source']} | {fmt(r.get('precision'))} | "
            f"**{fmt(r.get('recall'))}** | {fmt(r.get('tp'))} | {fmt(r.get('fn'))} | "
            f"{fmt(r.get('fp'))} |"
        )
    lines += ["", "## Per-API results"]
    for r in results:
        lines.append(f"### {r['label']}")
        lines.append("| API | Truth | Status | OK? |")
        lines.append("|---|---|---|---|")
        for e in r.get("endpoints") or []:
            lines.append(
                f"| `{e['method']} {e['path']}` | {e.get('truth')} | {e['status']} | "
                f"{'yes' if e.get('ok') else 'no'} |"
            )
        lines.append("")
    lines += ["## Notes"]
    for r in results:
        lines.append(f"- **{r['label']}**: {r.get('notes')}")
    lines += ["", f"Artifacts: `{out}`", f"Quick view: `{LATEST_MD}`"]
    md = "\n".join(lines) + "\n"
    (out / "summary.md").write_text(md, encoding="utf-8")
    LATEST_MD.write_text(md, encoding="utf-8")


def print_board(results: list[dict]) -> None:
    print()
    print("=" * 78)
    print("LIVE DEMO BOARD — four tools just executed")
    print("=" * 78)
    hdr = f"{'tool':<22} {'src':<8} {'P':>6} {'R':>6} {'TP':>3} {'FN':>3} {'FP':>3}"
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        print(
            f"{r['label']:<22} {r['source']:<8} {fmt(r.get('precision')):>6} "
            f"{fmt(r.get('recall')):>6} {fmt(r.get('tp')):>3} {fmt(r.get('fn')):>3} {fmt(r.get('fp')):>3}"
        )
    print("-" * len(hdr))
    for r in results:
        print(f"\n{r['label']} — note: {r.get('notes')}")
        endpoints = r.get("endpoints") or []
        if endpoints:
            width = max(len(f"{e['method']} {e['path']}") for e in endpoints)
            for e in endpoints:
                api = f"{e['method']} {e['path']}"
                mark = "OK" if e.get("ok") else "NOT OK"
                print(f"  {api:<{width}}  [{e['status']:<15}]  {mark}")
        else:
            print("  (no endpoint rows)")
    print()
    print(f"Saved -> {LATEST_MD}")
    print(f"JSON  -> {LATEST_JSON}")
    print("=" * 78)


def show_latest() -> None:
    if not LATEST_MD.exists():
        die("No LATEST.md yet. Run: python3 eval/demo_four.py --ensure-shop")
    print(LATEST_MD.read_text(encoding="utf-8"))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ensure-shop", action="store_true", help="start Django shop on :8000 if needed")
    ap.add_argument(
        "--no-reseed",
        action="store_true",
        help="do not flush/seed shop before the run (not recommended for demos)",
    )
    ap.add_argument("--show", action="store_true", help="print last LATEST.md")
    ap.add_argument("--evomaster-seconds", type=int, default=None, help="override EvoMaster budget")
    args = ap.parse_args()

    if args.show:
        show_latest()
        return

    global EVOMASTER_SECONDS
    if args.evomaster_seconds:
        EVOMASTER_SECONDS = args.evomaster_seconds

    require_docker()
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = OUT_ROOT / stamp
    out.mkdir(parents=True)

    shop_proc = None
    try:
        shop_proc = ensure_shop(args.ensure_shop, reseed=not args.no_reseed)
        wait_shop(15)

        results = [
            run_our_fuzzer(out),
            run_authprobe(out),
            run_evomaster(out),
            run_restler(out),
        ]
        # hard check: nothing marked cached
        for r in results:
            if r.get("source") != "live":
                die(f"{r['tool']} was not live (source={r.get('source')})")

        meta = {
            "timestamp": stamp,
            "base_url": BASE,
            "truth": str(TRUTH.relative_to(ROOT)),
            "evomaster_seconds": EVOMASTER_SECONDS,
            "evomaster_image": EVOMASTER_IMAGE,
            "restler_image": RESTLER_IMAGE,
            "all_live": True,
        }
        write_board(results, out, meta)
        print_board(results)
    finally:
        if shop_proc is not None:
            shop_proc.terminate()
            try:
                shop_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                shop_proc.kill()


if __name__ == "__main__":
    main()
