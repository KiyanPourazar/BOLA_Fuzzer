#!/usr/bin/env python3
"""Local page: paste an API URL and two test accounts, see OK / NOT OK.

  python3 -m fuzzer.web
  open http://127.0.0.1:8876

Only this machine can open the page. A non-local API still needs the
"I am authorized" checkbox, same rule as the command-line scan.
"""
from __future__ import annotations

import json
import threading
import traceback
from argparse import Namespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from fuzzer.scan import LOCAL, host_of, run_scan, summarize

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BOLA check</title>
<style>
  :root { color-scheme: light; }
  body { margin: 0; font-family: "Segoe UI", Helvetica, Arial, sans-serif; background: #f4f6f8; color: #1c2430; }
  main { max-width: 720px; margin: 32px auto; background: #fff; border: 1px solid #d8dee6; border-radius: 12px; padding: 28px; }
  h1 { font-size: 28px; margin: 0 0 8px; }
  p.lead { margin: 0 0 20px; color: #445; }
  label { display: block; margin: 12px 0 4px; font-weight: 700; }
  input[type=text], input[type=password], input[type=url], select { width: 100%; box-sizing: border-box; padding: 8px 10px; font: 16px ui-monospace, monospace; direction: ltr; text-align: left; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 14px 18px; margin-top: 18px; }
  .actions button { margin-top: 0; }
  button { background: #1f2a44; color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-size: 18px; cursor: pointer; }
  button:disabled { opacity: 0.6; cursor: wait; }
  #out { margin-top: 18px; white-space: pre-wrap; font-family: ui-monospace, monospace; direction: ltr; text-align: left; }
  .ok { color: #0b6b32; } .bad { color: #9b1c1c; } .note { color: #445; }
  .check { font-weight: 400; }
</style>
</head>
<body>
<main>
  <h1>BOLA check</h1>
  <p class="lead">Give an API URL, an OpenAPI spec, and two test accounts. If the first account reaches an object that belongs to the second, that path is NOT OK. On a practice app, tick the tools next to Run check. Only the ticked ones run. EvoMaster takes about two minutes and RESTler about three.</p>
  <form id="f">
    <label>Practice app</label>
    <select id="preset">
      <option value="">Custom</option>
      <option value="vampi">VAmPI — port 5002</option>
      <option value="juice">Juice Shop — port 3001</option>
      <option value="crapi">crAPI — port 8888</option>
      <option value="dvra">DVRA — port 8091</option>
      <option value="dvapi">DVAPI — port 3000</option>
    </select>
    <label class="check" id="prepare-row"><input id="prepare" type="checkbox"> Create two accounts and the objects they own on this machine (only if that app is already running)</label>
    <label>API URL</label>
    <input id="url" type="url" required placeholder="http://127.0.0.1:5002" value="http://127.0.0.1:5002">
    <label>OpenAPI URL or file path</label>
    <input id="spec" type="text" required placeholder="http://127.0.0.1:5002/openapi.json" value="http://127.0.0.1:5002/openapi.json">
    <label>Login path</label>
    <input id="login" type="text" required value="/users/v1/login">
    <div class="row">
      <div><label>Username field</label><input id="userfield" type="text" value="username"></div>
      <div><label>Login body</label><select id="loginform"><option value="json">JSON</option><option value="form">Form</option></select></div>
    </div>
    <div class="row">
      <div><label>User 1</label><input id="u1" type="text" required value="name1"></div>
      <div><label>Password 1</label><input id="p1" type="password" required value="pass1"></div>
    </div>
    <div class="row">
      <div><label>User 2</label><input id="u2" type="text" required value="name2"></div>
      <div><label>Password 2</label><input id="p2" type="password" required value="pass2"></div>
    </div>
    <label>Token path in the login JSON</label>
    <input id="token" type="text" placeholder="auth_token" value="auth_token">
    <label>Or response header that carries the token</label>
    <input id="tokenheader" type="text" placeholder="Authorization">
    <label class="check"><input id="auth" type="checkbox"> I own this API or have written permission to test it (required when the URL is not this machine)</label>
    <div class="actions">
      <button id="go" type="submit">Run check</button>
      <label class="check"><input id="tool-kiyan" type="checkbox" checked> Kiyan Fuzzer</label>
      <label class="check"><input id="tool-authprobe" type="checkbox"> AuthProbe</label>
      <label class="check"><input id="tool-evomaster" type="checkbox"> EvoMaster</label>
      <label class="check"><input id="tool-restler" type="checkbox"> RESTler</label>
    </div>
  </form>
  <div id="out"></div>
</main>
<script>
const PRESETS = {
  vampi: {url:"http://127.0.0.1:5002", spec:"http://127.0.0.1:5002/openapi.json", login:"/users/v1/login", userfield:"username", loginform:"json", u1:"name1", p1:"pass1", u2:"name2", p2:"pass2", token:"auth_token", tokenheader:""},
  juice: {url:"http://127.0.0.1:3001", spec:"eval/external/specs/juice_shop.openapi.json", login:"/rest/user/login", userfield:"email", loginform:"json", u1:"alice@bola.test", p1:"Passw0rd!x1", u2:"bob@bola.test", p2:"Passw0rd!x1", token:"authentication.token", tokenheader:""},
  crapi: {url:"http://127.0.0.1:8888", spec:"eval/external/specs/crapi.openapi.json", login:"/identity/api/auth/login", userfield:"email", loginform:"json", u1:"alice@bola.test", p1:"Passw0rd!x1", u2:"bob@bola.test", p2:"Passw0rd!x1", token:"token", tokenheader:""},
  dvra: {url:"http://127.0.0.1:8091", spec:"http://127.0.0.1:8091/openapi.json", login:"/token", userfield:"username", loginform:"form", u1:"alice", p1:"Passw0rd!x1", u2:"bob", p2:"Passw0rd!x1", token:"access_token", tokenheader:""},
  dvapi: {url:"http://127.0.0.1:3000", spec:"eval/external/specs/dvapi.openapi.json", login:"/api/login", userfield:"username", loginform:"json", u1:"alice", p1:"Passw0rd!x1", u2:"bob", p2:"Passw0rd!x1", token:"", tokenheader:"Authorization"}
};
const out = document.getElementById("out");
const btn = document.getElementById("go");
const field = (id) => document.getElementById(id);
field("preset").onchange = () => {
  const p = PRESETS[field("preset").value];
  field("prepare").checked = !!p;
  if (!p) return;
  for (const k of Object.keys(p)) field(k).value = p[k];
};
document.getElementById("f").onsubmit = async (ev) => {
  ev.preventDefault();
  btn.disabled = true;
  const tools = ["kiyan", "authprobe", "evomaster", "restler"].filter(name => field("tool-" + name).checked);
  const names = {kiyan: "Kiyan Fuzzer", authprobe: "AuthProbe", evomaster: "EvoMaster", restler: "RESTler"};
  out.textContent = tools.length ? ("Running " + tools.map(name => names[name]).join(", ") + "...") : "Tick at least one tool.";
  if (!tools.length) { btn.disabled = false; return; }
  const body = {
    preset: field("preset").value, prepare: field("prepare").checked,
    tools: tools,
    url: field("url").value, spec: field("spec").value, login: field("login").value,
    username_field: field("userfield").value, form_login: field("loginform").value === "form",
    user1: field("u1").value, pass1: field("p1").value, user2: field("u2").value, pass2: field("p2").value,
    token_path: field("token").value, token_header: field("tokenheader").value,
    authorized: field("auth").checked
  };
  try {
    const res = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    const data = await res.json();
    if (!res.ok) { out.innerHTML = '<span class="bad">' + data.error + '</span>'; return; }
    const linesOf = (rows) => rows.map(f => '<span class="bad">NOT OK  ' + f.method + ' ' + f.path + '</span>').join("\\n");
    let html = "";
    if (data.accounts) html += '<span class="note">accounts: ' + data.accounts.join(" , ") + '</span>\\n\\n';
    if (data.tools) {
      html += data.tools.map(t => {
        let body = "";
        if (t.error) body = '<span class="bad">' + t.error + '</span>';
        else if (!t.findings.length) body = '<span class="note">no BOLA reported</span>';
        else body = linesOf(t.findings);
        return '<span class="note">' + t.name + ':</span>\\n' + body;
      }).join("\\n\\n");
      html += '\\n\\n<span class="note">No report is not a certificate that the API is safe. EvoMaster runs for two minutes and RESTler for about three; the thesis table used a longer recorded campaign.</span>';
    } else if (data.ok) {
      html += '<span class="ok">No confirmed BOLA in this run (' + data.requests + ' requests).</span>\\n<span class="note">This is not a certificate that the API is safe.</span>';
    } else {
      html += linesOf(data.findings);
    }
    out.innerHTML = html;
  } catch (e) {
    out.textContent = String(e);
  } finally {
    btn.disabled = false;
  }
};
</script>
</body>
</html>
"""

_lock = threading.Lock()


def _args_from(payload: dict) -> Namespace:
    url = str(payload.get("url") or "").strip()
    spec = str(payload.get("spec") or "").strip()
    login = str(payload.get("login") or "").strip()
    for key, value in (("url", url), ("spec", spec), ("login", login)):
        if not value:
            raise SystemExit(f"{key} is required")
    u1, p1 = str(payload.get("user1") or ""), str(payload.get("pass1") or "")
    u2, p2 = str(payload.get("user2") or ""), str(payload.get("pass2") or "")
    if not u1 or not p1 or not u2 or not p2:
        raise SystemExit("both test accounts need a username and a password")
    return Namespace(
        url=url,
        spec=spec,
        login=login,
        user1=f"{u1}:{p1}",
        user2=f"{u2}:{p2}",
        scheme="bearer",
        username_field=(str(payload.get("username_field") or "username").strip() or "username"),
        password_field="password",
        token_path=(str(payload.get("token_path") or "").strip() or None),
        token_header=(str(payload.get("token_header") or "").strip() or None),
        token1=None,
        token2=None,
        form_login=bool(payload.get("form_login")),
        max_requests=int(payload.get("max_requests") or 3000),
        allow_writes=bool(payload.get("allow_writes")),
        i_am_authorized=bool(payload.get("authorized")) or host_of(url) in LOCAL,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/":
            self._send(404, b"not found", "text/plain")
            return
        self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/api/scan":
            self._send(404, b"not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
            preset = str(payload.get("preset") or "").strip()
            args = None if preset else _args_from(payload)
        except (json.JSONDecodeError, SystemExit, ValueError) as exc:
            msg = exc.code if isinstance(exc, SystemExit) and isinstance(exc.code, str) else str(exc)
            self._send(400, json.dumps({"error": msg}).encode(), "application/json")
            return
        if not _lock.acquire(blocking=False):
            self._send(409, json.dumps({"error": "a check is already running"}).encode(), "application/json")
            return
        try:
            if preset:
                from fuzzer.four_demo import TOOL_ORDER, run_four
                picked = payload.get("tools")
                if not isinstance(picked, list) or not picked:
                    raise SystemExit("tick at least one tool")
                unknown = [name for name in picked if name not in TOOL_ORDER]
                if unknown:
                    raise SystemExit("unknown tool: " + ", ".join(unknown))
                board = run_four(preset, tools=picked)
            elif any(name != "kiyan" for name in (payload.get("tools") or ["kiyan"])):
                raise SystemExit("AuthProbe, EvoMaster, and RESTler run on a practice app. Pick one in the list, or run Kiyan Fuzzer alone on a custom URL.")
            else:
                board = summarize(run_scan(args))
            self._send(200, json.dumps(board).encode(), "application/json")
        except SystemExit as exc:
            msg = exc.code if isinstance(exc.code, str) else "refused"
            self._send(400, json.dumps({"error": msg}).encode(), "application/json")
        except Exception as exc:  # noqa: BLE001
            self._send(500, json.dumps({"error": str(exc), "trace": traceback.format_exc()[-800:]}).encode(), "application/json")
        finally:
            _lock.release()


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8876), Handler)
    print("open http://127.0.0.1:8876")
    server.serve_forever()


if __name__ == "__main__":
    main()
