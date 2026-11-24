#!/usr/bin/env python3
"""One reproducible AuthProbe baseline run against the local testbed.

Reseeds a sqlite database under eval/.runtime, starts the testbed on
127.0.0.1:8000 with request logging, scans with AuthProbe, and stores the
scan stdout/stderr, reports, OpenAPI document, detected resources, and a copy
of the request log under eval/results/authprobe_<timestamp>/.

The testbed source tree is not written: PYTHONDONTWRITEBYTECODE=1 and
eval/runtime_settings.py redirect the database and the request log.
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = Path(__file__).resolve().parent
TESTBED = ROOT / "testbed"
RUNTIME = EVAL_DIR / ".runtime"
HOST = "127.0.0.1"
PORT = 8000
BASE_URL = f"http://{HOST}:{PORT}"

AUTHPROBE_PYTHON = Path(
    os.environ.get(
        "AUTHPROBE_PYTHON",
        str(ROOT.parent / "tools" / "AuthProbe" / ".venv" / "bin" / "python"),
    )
)
TESTBED_PYTHON = Path(
    os.environ.get(
        "TESTBED_PYTHON",
        str(ROOT.parent / "tools" / "bola-testbed-venv" / "bin" / "python"),
    )
)


def django_env() -> dict:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["DJANGO_SETTINGS_MODULE"] = "runtime_settings"
    env["PYTHONPATH"] = os.pathsep.join(
        p for p in (str(EVAL_DIR), str(TESTBED), env.get("PYTHONPATH", "")) if p
    )
    env.pop("BOLA_REQUEST_LOG", None)
    return env


def manage(*args: str, env: dict, stdout) -> None:
    proc = subprocess.run(
        [str(TESTBED_PYTHON), str(TESTBED / "manage.py"), *args],
        cwd=str(TESTBED),
        env=env,
        stdout=stdout,
        stderr=subprocess.STDOUT,
    )
    if proc.returncode != 0:
        sys.exit(f"manage.py {' '.join(args)} failed (exit {proc.returncode}).")


def wait_until_ready(timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    url = BASE_URL + "/openapi.json"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    sys.exit(f"Testbed did not serve {url} within {timeout}s.")


def port_in_use() -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.3)
        return sock.connect_ex((HOST, PORT)) == 0


def dump_detected(spec_path: Path, dest: Path) -> None:
    code = r"""
import json, sys
from dataclasses import asdict
from authprobe.spec import detect_resources
spec = json.load(open(sys.argv[1], encoding="utf-8"))
resources = [asdict(r) for r in detect_resources(spec)]
json.dump({"paths": sorted(spec.get("paths", {})), "resources": resources}, sys.stdout, indent=2)
sys.stdout.write("\n")
"""
    proc = subprocess.run(
        [str(AUTHPROBE_PYTHON), "-c", code, str(spec_path)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        dest.write_text(proc.stderr, encoding="utf-8")
        sys.exit("detect_resources dump failed.")
    dest.write_text(proc.stdout, encoding="utf-8")


def assert_no_full_tokens(directory: Path, tokens: list[str]) -> None:
    for path in directory.rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for token in tokens:
            if token and token in text:
                sys.exit(f"Full token leaked into {path}. Remove it before keeping this run.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tag", default="", help="optional suffix, e.g. manual")
    ap.add_argument("--resources", type=Path, default=None, help="token-free resources YAML fragment")
    ap.add_argument("--spec", default="auto", help='target.spec passed to make_config ("auto" or a JSON file)')
    args = ap.parse_args()

    if not TESTBED_PYTHON.is_file():
        sys.exit(f"Missing testbed interpreter: {TESTBED_PYTHON}")
    if not AUTHPROBE_PYTHON.is_file():
        sys.exit(f"Missing AuthProbe interpreter: {AUTHPROBE_PYTHON}")
    authprobe = AUTHPROBE_PYTHON.parent / "authprobe"
    if not authprobe.is_file():
        sys.exit(f"Missing authprobe CLI: {authprobe}")
    if port_in_use():
        sys.exit(f"{HOST}:{PORT} is already in use. Stop that process before scanning.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"authprobe_{stamp}" + (f"_{args.tag}" if args.tag else "")
    out = EVAL_DIR / "results" / name
    out.mkdir(parents=True)
    RUNTIME.mkdir(parents=True, exist_ok=True)

    env = django_env()
    db = RUNTIME / "db.sqlite3"
    log_path = RUNTIME / "request_log.jsonl"
    for stale in (db, log_path, RUNTIME / "seed.log"):
        if stale.exists():
            stale.unlink()

    with (RUNTIME / "seed.log").open("w", encoding="utf-8") as seed_log:
        manage("migrate", "--run-syncdb", env=env, stdout=seed_log)
        manage("seed", env=env, stdout=seed_log)

    subprocess.run(
        [sys.executable, str(EVAL_DIR / "make_config.py"), "--python", str(TESTBED_PYTHON), "--spec", args.spec]
        + (["--resources", str(args.resources)] if args.resources else []),
        check=True,
        cwd=str(ROOT),
        env=env,
    )
    config = EVAL_DIR / "my.yaml"

    server_env = django_env()
    server_env["BOLA_REQUEST_LOG"] = "1"
    server_log = open(out / "runserver.log", "w", encoding="utf-8")
    server = subprocess.Popen(
        [
            str(TESTBED_PYTHON),
            str(TESTBED / "manage.py"),
            "runserver",
            f"{HOST}:{PORT}",
            "--noreload",
        ],
        cwd=str(TESTBED),
        env=server_env,
        stdout=server_log,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_until_ready()
        if log_path.exists():
            log_path.unlink()
        with urllib.request.urlopen(BASE_URL + "/openapi.json", timeout=10) as resp:
            (out / "openapi.json").write_bytes(resp.read())
        dump_detected(out / "openapi.json", out / "detected_resources.json")
        if log_path.exists():
            log_path.unlink()

        scan = subprocess.run(
            [
                str(authprobe),
                "scan",
                "--config",
                str(config),
                "--format",
                "console",
                "json",
                "junit",
                "--out",
                str(out),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        (out / "stdout.txt").write_text(scan.stdout, encoding="utf-8")
        (out / "stderr.txt").write_text(scan.stderr, encoding="utf-8")
        (out / "exit_code.txt").write_text(str(scan.returncode) + "\n", encoding="utf-8")
        if log_path.exists():
            shutil.copyfile(log_path, out / "request_log.jsonl")
        else:
            (out / "request_log.jsonl").write_text("", encoding="utf-8")
        assert_no_full_tokens(out, _tokens_from_yaml(config))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        server_log.close()

    print(f"Saved {out} (authprobe exit {scan.returncode}).")


def _tokens_from_yaml(path: Path) -> list[str]:
    tokens = []
    for line in path.read_text(encoding="utf-8").splitlines():
        marker = 'Token '
        if marker in line:
            token = line.split(marker, 1)[1].strip().strip('"').strip("'")
            tokens.append(token)
    return tokens


if __name__ == "__main__":
    main()
