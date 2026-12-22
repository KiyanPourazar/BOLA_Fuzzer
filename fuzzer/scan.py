#!/usr/bin/env python3
"""One-command BOLA check for an API you are allowed to test.

Give a base URL, an OpenAPI spec, and two test accounts. Prints each confirmed
BOLA as NOT OK. No finding is not a safety certificate: it only means this run
saw no confirmed cross-user access.

Localhost runs as-is. Any other host requires --i-am-authorized.

  python3 -m fuzzer.scan --url http://127.0.0.1:5002 --spec http://127.0.0.1:5002/openapi.json \\
      --login /users/v1/login --token-path auth_token \\
      --user1 name1:pass1 --user2 name2:pass2
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from fuzzer.__main__ import main as fuzzer_main

LOCAL = {"localhost", "127.0.0.1", "::1"}


def resolve_spec(spec: str) -> str:
    if spec.startswith("http://") or spec.startswith("https://"):
        return spec
    path = Path(spec)
    if path.is_file():
        return str(path)
    rooted = Path(__file__).resolve().parents[1] / spec
    if rooted.is_file():
        return str(rooted)
    return spec


def host_of(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        raise SystemExit(f"not a URL: {url}")
    return host


def split_user(raw: str) -> tuple[str, str]:
    if ":" not in raw:
        raise SystemExit(f"expected username:password, got {raw!r}")
    user, password = raw.split(":", 1)
    if not user or not password:
        raise SystemExit(f"expected username:password, got {raw!r}")
    return user, password


def build_config(args: argparse.Namespace) -> dict:
    token1 = getattr(args, "token1", None) or None
    token2 = getattr(args, "token2", None) or None
    if token1 and token2:
        u1 = (args.user1 or "alice").split(":", 1)[0] or "alice"
        u2 = (args.user2 or "bob").split(":", 1)[0] or "bob"
        p1 = p2 = None
    else:
        u1, p1 = split_user(args.user1)
        u2, p2 = split_user(args.user2)
    settings = {"profile": "generic", "max_requests": args.max_requests}
    if getattr(args, "read_only", False):
        settings["read_only"] = True
    return {
        "target": {"base_url": args.url.rstrip("/"), "spec": resolve_spec(args.spec), "authorized": args.i_am_authorized},
        "auth": {
            "login_path": args.login or "/login",
            "login_json": not args.form_login,
            "scheme": args.scheme,
            "username_field": args.username_field,
            "password_field": args.password_field,
            "token_path": args.token_path,
            "token_header": getattr(args, "token_header", None) or None,
        },
        "identities": [
            {
                "name": "alice",
                "username": u1,
                "password": p1,
                "token": token1,
                "user_id": getattr(args, "user_id1", None),
                "auth_scheme": args.scheme,
            },
            {
                "name": "bob",
                "username": u2,
                "password": p2,
                "token": token2,
                "user_id": getattr(args, "user_id2", None),
                "auth_scheme": args.scheme,
            },
        ],
        "settings": settings,
    }


def summarize(report: dict) -> dict:
    findings = report.get("findings") or []
    rows = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        key = (str(f.get("method") or "GET"), str(f.get("path_template") or f.get("endpoint")))
        if key in seen:
            continue
        seen.add(key)
        rows.append({"method": key[0], "path": key[1], "attacker": f.get("attacker"), "victim": f.get("victim")})
    metrics = report.get("metrics") or {}
    return {
        "ok": not rows,
        "findings": rows,
        "requests": metrics.get("total_requests"),
        "bootstrap_requests": metrics.get("bootstrap_requests"),
        "probe_requests": metrics.get("probe_requests"),
        "wall_time_s": metrics.get("wall_time_s"),
        "read_only": metrics.get("read_only"),
        "profile": metrics.get("profile"),
    }


def print_board(report: dict) -> int:
    board = summarize(report)
    print("\nBOLA check")
    if board["ok"]:
        print(f"  no confirmed BOLA in this run ({board['requests']} HTTP requests).")
        print("  this is not a certificate that the API is safe.")
        return 0
    for row in board["findings"]:
        print(f"  NOT OK   {row['method']} {row['path']}    {row['attacker']} reached {row['victim']}")
    print(f"  {len(board['findings'])} endpoint(s) NOT OK")
    return 1


def run_scan(args: argparse.Namespace) -> dict:
    """Run the generic fuzzer. Raises SystemExit if the host is not allowed."""
    host = host_of(args.url)
    if host not in LOCAL and not args.i_am_authorized:
        raise SystemExit(
            f"{host} is not this machine. Re-run with --i-am-authorized only if you own it "
            "or have written permission to test it."
        )
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "config.json"
        report_path = Path(tmp) / "report.json"
        cfg_path.write_text(json.dumps(build_config(args), indent=2), encoding="utf-8")
        fargv = [
            "--config", str(cfg_path),
            "--profile", "generic",
            "--mode", "evo",
            "--json-out", str(report_path),
            "--exit-zero",
        ]
        if host not in LOCAL:
            fargv += ["--i-am-authorized", "--allow-host", host]
        if args.allow_writes and not getattr(args, "read_only", False):
            fargv.append("--allow-writes")
        fuzzer_main(fargv)
        return json.loads(report_path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True, help="API base URL, e.g. http://127.0.0.1:5002")
    ap.add_argument("--spec", required=True, help="OpenAPI JSON URL or file path")
    ap.add_argument("--login", default="", help="Login path, e.g. /users/v1/login. Optional when both tokens are given")
    ap.add_argument("--user1", default="", help="username:password of the first test account")
    ap.add_argument("--user2", default="", help="username:password of the second test account")
    ap.add_argument("--token1", default="", help="Bearer/Token value for the first account; skips login")
    ap.add_argument("--token2", default="", help="Bearer/Token value for the second account; skips login")
    ap.add_argument("--user-id1", dest="user_id1", default=None, help="Optional numeric user id for the first account")
    ap.add_argument("--user-id2", dest="user_id2", default=None, help="Optional numeric user id for the second account")
    ap.add_argument("--read-only", action="store_true", help="Send GET/HEAD/OPTIONS only")
    ap.add_argument("--scheme", default="bearer", choices=["bearer", "token"])
    ap.add_argument("--username-field", default="username")
    ap.add_argument("--password-field", default="password")
    ap.add_argument("--token-path", default=None, help="Dot path of the token in the login JSON, e.g. auth_token")
    ap.add_argument("--token-header", default=None, help="Response header that carries the token, e.g. Authorization")
    ap.add_argument("--form-login", action="store_true", help="Login body is form data, not JSON")
    ap.add_argument("--max-requests", type=int, default=3000)
    ap.add_argument("--allow-writes", action="store_true", help="Also send PUT/PATCH/POST (off for non-local hosts)")
    ap.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Required when --url is not localhost: you own this API or have written permission to test it",
    )
    args = ap.parse_args(argv)
    if not ((args.token1 and args.token2) or (args.user1 and args.user2 and args.login)):
        raise SystemExit("give two username:password accounts and a login path, or two tokens")
    return print_board(run_scan(args))


if __name__ == "__main__":
    sys.exit(main())
