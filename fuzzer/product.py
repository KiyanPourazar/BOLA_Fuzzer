#!/usr/bin/env python3
"""Local product: give an API URL, two accounts, and an authorization check.

  python3 -m fuzzer.product
  open http://127.0.0.1:8765

The page stays on your machine. A non-local target is refused unless you tick
"I am authorized to test this host". The scan uses the generic profile, so it
does not assume the Django shop.
"""

from __future__ import annotations

import argparse
import html
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .client import HttpClient
from .config import identities_from_config
from .engine import BolaFuzzer
from .session import SessionManager

HOST = "127.0.0.1"
PORT = 8765
_LOCK = threading.Lock()


def _local(host: str) -> bool:
    return host.lower() in {"127.0.0.1", "localhost", "::1"}


def discover_spec(base_url: str) -> str:
    base = base_url.rstrip("/")
    for path in ("/openapi.json", "/swagger.json", "/api/openapi.json", "/v2/api-docs", "/v3/api-docs"):
        url = base + path
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                if resp.status == 200 and resp.read(1):
                    return url
        except Exception:
            continue
    return ""


def run_scan(form: dict) -> dict:
    """Run the generic fuzzer. Raises ValueError if the request is out of policy."""
    base = (form.get("base_url") or "").strip().rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Base URL must look like http://127.0.0.1:5002")
    host = parsed.hostname
    authorized = form.get("authorized") in {True, "on", "true", "1"}
    if not _local(host) and not authorized:
        raise ValueError(
            "Refusing a non-local host. Tick “I am authorized” only if you own "
            "this API or have written permission to test it."
        )
    users = form.get("users") or []
    if len(users) < 2 or any(not u.get("username") or not u.get("password") for u in users[:2]):
        raise ValueError("BOLA testing needs two accounts, each with a username and password.")

    spec = (form.get("spec") or "").strip() or discover_spec(base)
    if not spec:
        raise ValueError("No OpenAPI spec. Paste the spec URL (often /openapi.json).")

    cfg = {
        "target": {"base_url": base, "spec": spec, "authorized": authorized, "allow_hosts": [host]},
        "auth": {
            "login_path": form.get("login_path") or "/login",
            "login_json": form.get("login_json", True) not in {False, "false", "0"},
            "scheme": form.get("scheme") or "bearer",
            "username_field": form.get("username_field") or "username",
            "password_field": form.get("password_field") or "password",
            "token_path": form.get("token_path") or None,
        },
        "identities": [
            {"name": u.get("name") or f"user{i+1}", "username": u["username"], "password": u["password"]}
            for i, u in enumerate(users[:2])
        ],
        "settings": {"max_requests": int(form.get("max_requests") or 2000), "profile": "generic"},
    }
    allow_writes = form.get("allow_writes") in {True, "on", "true", "1"}
    read_only = False if (_local(host) or allow_writes) else True
    client = HttpClient(
        base_url=base,
        max_requests=cfg["settings"]["max_requests"],
        localhost_only=True,
        allowed_hosts=() if _local(host) else (host,),
        authorized=authorized or _local(host),
        read_only=read_only,
    )
    sessions = SessionManager(
        client,
        identities_from_config(cfg),
        login_path=cfg["auth"]["login_path"],
        login_json=cfg["auth"]["login_json"],
        auth_scheme=cfg["auth"]["scheme"],
        username_field=cfg["auth"]["username_field"],
        password_field=cfg["auth"]["password_field"],
        token_path=cfg["auth"]["token_path"],
    )
    fuzzer = BolaFuzzer(
        client,
        sessions,
        mode="evo",
        profile="generic",
        spec_url=spec,
        generations=int(form.get("generations") or 4),
        pop_size=int(form.get("pop_size") or 12),
    )
    report = fuzzer.run()
    rows = []
    for finding in report["findings"]:
        rows.append(
            {
                "method": finding.get("method", ""),
                "path": finding.get("path_template") or finding.get("endpoint", ""),
                "status": "NOT OK",
                "detail": "confirmed BOLA",
            }
        )
    verdict = "NOT OK" if rows else "OK"
    return {
        "verdict": verdict,
        "base_url": base,
        "spec": spec,
        "requests": report["metrics"]["total_requests"],
        "findings": rows,
        "note": (
            "At least one object-level authorization failure was confirmed."
            if rows
            else "No confirmed BOLA on the endpoints this scan could log into and exercise. "
            "That is not a guarantee that every object in the API is safe."
        ),
    }


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BOLA check</title>
<style>
  html { color-scheme: light; }
  body { font: 16px/1.4 ui-sans-serif, system-ui, sans-serif; margin: 2rem auto; max-width: 42rem; color: #1c1917; background: #fff; }
  input, select { background: #fff; color: #1c1917; border: 1px solid #a8a29e; }
  h1 { font-size: 1.4rem; }
  label { display: block; margin-top: 0.8rem; font-size: 0.85rem; }
  input, select { width: 100%; box-sizing: border-box; padding: 0.4rem; font: inherit; }
  .row { display: flex; gap: 0.8rem; }
  .row > * { flex: 1; }
  button { margin-top: 1rem; padding: 0.55rem 1rem; font: inherit; background: #1f2a44; color: white; border: 0; }
  .ok { color: #166534; } .bad { color: #991b1b; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  td, th { border-bottom: 1px solid #ddd; text-align: left; padding: 0.3rem; font-size: 0.9rem; }
  .hint { color: #57534e; font-size: 0.9rem; }
</style>
</head>
<body>
<h1>BOLA check</h1>
<p class="hint">Point this at an API you are allowed to test. Two accounts are required, because the check is “can user A read user B’s object?”. The page itself never leaves this computer.</p>
<form method="post" action="/scan">
  <label>API base URL <input name="base_url" required placeholder="http://127.0.0.1:5002"></label>
  <label>OpenAPI URL <span class="hint">(optional — tries /openapi.json)</span> <input name="spec" placeholder="http://127.0.0.1:5002/openapi.json"></label>
  <div class="row">
    <label>Login path <input name="login_path" value="/login"></label>
    <label>Auth scheme
      <select name="scheme"><option>bearer</option><option>token</option></select>
    </label>
  </div>
  <div class="row">
    <label>User A username <input name="user_a" required></label>
    <label>User A password <input name="pass_a" type="password" required></label>
  </div>
  <div class="row">
    <label>User B username <input name="user_b" required></label>
    <label>User B password <input name="pass_b" type="password" required></label>
  </div>
  <label><input type="checkbox" name="allow_writes" style="width:auto"> Allow PUT/POST on a non-local host (localhost always may write)</label>
  <label><input type="checkbox" name="authorized" style="width:auto"> I own this API or have written permission to test it</label>
  <button type="submit">Run check</button>
</form>
"""


def _page(body: str) -> bytes:
    return (PAGE + body + "</body></html>").encode()


def _result_html(result: dict) -> str:
    klass = "bad" if result["verdict"] == "NOT OK" else "ok"
    rows = "".join(
        f"<tr><td>{html.escape(r['method'])}</td><td><code>{html.escape(r['path'])}</code></td>"
        f"<td class='bad'>{html.escape(r['status'])}</td></tr>"
        for r in result["findings"]
    )
    table = (
        "<table><tr><th>Method</th><th>Endpoint</th><th>Result</th></tr>" + rows + "</table>"
        if rows
        else ""
    )
    return (
        f"<h2 class='{klass}'>{html.escape(result['verdict'])}</h2>"
        f"<p>{html.escape(result['note'])}</p>"
        f"<p class='hint'>{html.escape(result['base_url'])} · spec {html.escape(result['spec'])} · "
        f"{result['requests']} HTTP requests</p>"
        + table
    )


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in {"/", "/index.html"}:
            self.send_error(404)
            return
        self._send(_page("<p class='hint'>Result appears on this page after the check finishes.</p>"))

    def do_POST(self):
        if self.path != "/scan":
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length") or 0)
        raw = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        form = {k: v[0] for k, v in raw.items()}
        form["users"] = [
            {"name": "a", "username": form.get("user_a", ""), "password": form.get("pass_a", "")},
            {"name": "b", "username": form.get("user_b", ""), "password": form.get("pass_b", "")},
        ]
        if not _LOCK.acquire(blocking=False):
            self._send(_page("<p class='bad'>A check is already running.</p>"), 409)
            return
        try:
            try:
                result = run_scan(form)
                self._send(_page(_result_html(result)))
            except Exception as exc:
                self._send(_page(f"<p class='bad'>{html.escape(str(exc))}</p>"), 400)
        finally:
            _LOCK.release()

    def _send(self, body: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local BOLA check")
    parser.add_argument("--url", default="", help="Scan once and print JSON, instead of serving the page")
    parser.add_argument("--spec", default="")
    parser.add_argument("--login", default="/login")
    parser.add_argument("--scheme", default="bearer", choices=["bearer", "token"])
    parser.add_argument("--user", action="append", default=[], help="username:password (pass twice)")
    parser.add_argument("--i-am-authorized", action="store_true")
    parser.add_argument("--allow-writes", action="store_true")
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args(argv)
    if args.url:
        users = []
        for item in args.user:
            if ":" not in item:
                raise SystemExit("--user must be username:password")
            username, password = item.split(":", 1)
            users.append({"username": username, "password": password})
        result = run_scan(
            {
                "base_url": args.url,
                "spec": args.spec,
                "login_path": args.login,
                "scheme": args.scheme,
                "users": users,
                "authorized": args.i_am_authorized,
                "allow_writes": args.allow_writes,
            }
        )
        print(json.dumps(result, indent=2))
        return 1 if result["verdict"] == "NOT OK" else 0
    server = ThreadingHTTPServer((HOST, args.port), Handler)
    print(f"BOLA check at http://{HOST}:{args.port}  (this machine only)")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
