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

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BOLA check</title>
<style>
  :root {
    color-scheme: light;
    --bg: #eef2f5;
    --card: #fff;
    --ink: #1b2430;
    --muted: #526070;
    --line: #d5dde6;
    --accent: #1f3b63;
    --ok: #0d6b38;
    --bad: #9b1c1c;
    --warn: #8a5a00;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--ink); }
  header { background: var(--accent); color: #fff; padding: 22px 28px; }
  header h1 { margin: 0 0 6px; font-size: 26px; font-weight: 650; }
  header p { margin: 0; max-width: 820px; color: #d7e2f0; }
  main { max-width: 1080px; margin: 0 auto; padding: 22px 18px 48px; display: grid; gap: 18px; }
  section { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 20px 22px; }
  h2 { margin: 0 0 12px; font-size: 18px; }
  label { display: block; margin: 12px 0 4px; font-weight: 650; font-size: 14px; }
  input[type=text], input[type=password], input[type=url], input[type=number], select {
    width: 100%; padding: 8px 10px; font: 15px ui-monospace, SFMono-Regular, Menlo, monospace;
    border: 1px solid var(--line); border-radius: 8px; direction: ltr; text-align: left;
  }
  .grid2, .grid3 { display: grid; gap: 12px; }
  .grid2 { grid-template-columns: 1fr 1fr; }
  .grid3 { grid-template-columns: 1fr 1fr 1fr; }
  .hint, .note { color: var(--muted); font-size: 14px; line-height: 1.45; }
  .check { font-weight: 400; display: flex; gap: 8px; align-items: flex-start; margin: 10px 0; }
  .actions { display: flex; flex-wrap: wrap; gap: 12px 16px; align-items: center; margin-top: 16px; }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-size: 16px; cursor: pointer; }
  button:disabled { opacity: 0.6; cursor: wait; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--line); vertical-align: top; }
  .ok { color: var(--ok); font-weight: 650; }
  .bad { color: var(--bad); font-weight: 650; }
  .warn { color: var(--warn); }
  .pill { display: inline-block; border: 1px solid var(--line); border-radius: 999px; padding: 2px 8px; font-size: 12px; }
  #status { min-height: 1.4em; }
  @media (max-width: 760px) { .grid2, .grid3 { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>BOLA check</h1>
  <p>Local multi-identity check for broken object-level authorization. A clean run is not a safety certificate. Use only an API on this machine, or one you own or have written permission to test.</p>
</header>
<main>
  <section>
    <h2>Target</h2>
    <form id="f">
      <div class="grid2">
        <div>
          <label for="preset">Practice app</label>
          <select id="preset">
            <option value="">Custom URL</option>
            <option value="vampi">VAmPI — port 5002</option>
            <option value="juice">Juice Shop — port 3001</option>
            <option value="crapi">crAPI — port 8888</option>
            <option value="dvra">DVRA — port 8091</option>
            <option value="dvapi">DVAPI — port 3000</option>
          </select>
        </div>
        <div>
          <label for="authmode">Authentication</label>
          <select id="authmode">
            <option value="login">Username and password login</option>
            <option value="token">Pre-issued API tokens</option>
          </select>
        </div>
      </div>
      <label class="check" id="prepare-row"><input id="prepare" type="checkbox"> Create two accounts and the objects they own on this machine, only if that practice app is already running</label>
      <label for="url">API URL</label>
      <input id="url" type="url" required placeholder="http://127.0.0.1:5002" value="http://127.0.0.1:5002">
      <label for="spec">OpenAPI URL or file path</label>
      <input id="spec" type="text" required placeholder="http://127.0.0.1:5002/openapi.json" value="http://127.0.0.1:5002/openapi.json">

      <div id="login-fields">
        <label for="login">Login path</label>
        <input id="login" type="text" value="/users/v1/login">
        <div class="grid2">
          <div><label for="userfield">Username field</label><input id="userfield" type="text" value="username"></div>
          <div><label for="loginform">Login body</label><select id="loginform"><option value="json">JSON</option><option value="form">Form</option></select></div>
        </div>
        <div class="grid2">
          <div><label for="u1">User 1</label><input id="u1" type="text" value="name1"></div>
          <div><label for="p1">Password 1</label><input id="p1" type="password" value="pass1"></div>
        </div>
        <div class="grid2">
          <div><label for="u2">User 2</label><input id="u2" type="text" value="name2"></div>
          <div><label for="p2">Password 2</label><input id="p2" type="password" value="pass2"></div>
        </div>
        <label for="token">Token path in the login JSON</label>
        <input id="token" type="text" placeholder="auth_token" value="auth_token">
        <label for="tokenheader">Or response header that carries the token</label>
        <input id="tokenheader" type="text" placeholder="Authorization">
      </div>

      <div id="token-fields" hidden>
        <p class="hint">Use this when the API has no password-to-token login, for example Kimai. Tokens stay in this browser form and are not written into the result table.</p>
        <div class="grid2">
          <div><label for="tu1">Account 1 name</label><input id="tu1" type="text" value="alice"></div>
          <div><label for="tid1">Account 1 user id</label><input id="tid1" type="text" placeholder="optional"></div>
        </div>
        <label for="tok1">Account 1 token</label>
        <input id="tok1" type="password" autocomplete="off">
        <div class="grid2">
          <div><label for="tu2">Account 2 name</label><input id="tu2" type="text" value="bob"></div>
          <div><label for="tid2">Account 2 user id</label><input id="tid2" type="text" placeholder="optional"></div>
        </div>
        <label for="tok2">Account 2 token</label>
        <input id="tok2" type="password" autocomplete="off">
      </div>

      <div class="grid3">
        <div><label for="scheme">Auth scheme</label><select id="scheme"><option value="bearer">Bearer</option><option value="token">Token</option></select></div>
        <div><label for="maxreq">Max HTTP requests</label><input id="maxreq" type="number" min="20" value="3000"></div>
        <div><label for="profile">Profile</label><input id="profile" type="text" value="generic" readonly></div>
      </div>
      <label class="check"><input id="readonly" type="checkbox" checked> Read-only: send GET, HEAD, and OPTIONS only</label>
      <label class="check"><input id="writes" type="checkbox"> Allow POST, PUT, PATCH, and DELETE on this run</label>
      <label class="check"><input id="auth" type="checkbox"> I own this API or have written permission to test it (required when the URL is not this machine)</label>
      <div class="actions">
        <button id="go" type="submit">Run check</button>
        <label class="check"><input id="tool-kiyan" type="checkbox" checked> Kiyan Fuzzer</label>
        <label class="check"><input id="tool-authprobe" type="checkbox"> AuthProbe</label>
        <label class="check"><input id="tool-evomaster" type="checkbox"> EvoMaster</label>
        <label class="check"><input id="tool-restler" type="checkbox"> RESTler</label>
      </div>
      <p class="hint">On a practice app, only the ticked tools run. EvoMaster takes about two minutes and RESTler about three. Those short demo budgets are not the three-repetition thesis table.</p>
    </form>
  </section>

  <section>
    <h2>Result</h2>
    <div id="status" class="note">No run yet.</div>
    <div id="out"></div>
  </section>
</main>
<script>
const PRESETS = {
  vampi: {url:"http://127.0.0.1:5002", spec:"http://127.0.0.1:5002/openapi.json", login:"/users/v1/login", userfield:"username", loginform:"json", u1:"name1", p1:"pass1", u2:"name2", p2:"pass2", token:"auth_token", tokenheader:""},
  juice: {url:"http://127.0.0.1:3001", spec:"eval/external/specs/juice_shop.openapi.json", login:"/rest/user/login", userfield:"email", loginform:"json", u1:"alice@bola.test", p1:"Passw0rd!x1", u2:"bob@bola.test", p2:"Passw0rd!x1", token:"authentication.token", tokenheader:""},
  crapi: {url:"http://127.0.0.1:8888", spec:"eval/external/specs/crapi.openapi.json", login:"/identity/api/auth/login", userfield:"email", loginform:"json", u1:"alice@bola.test", p1:"Passw0rd!x1", u2:"bob@bola.test", p2:"Passw0rd!x1", token:"token", tokenheader:""},
  dvra: {url:"http://127.0.0.1:8091", spec:"http://127.0.0.1:8091/openapi.json", login:"/token", userfield:"username", loginform:"form", u1:"alice", p1:"Passw0rd!x1", u2:"bob", p2:"Passw0rd!x1", token:"access_token", tokenheader:""},
  dvapi: {url:"http://127.0.0.1:3000", spec:"eval/external/specs/dvapi.openapi.json", login:"/api/login", userfield:"username", loginform:"json", u1:"alice", p1:"Passw0rd!x1", u2:"bob", p2:"Passw0rd!x1", token:"", tokenheader:"Authorization"}
};
const field = (id) => document.getElementById(id);
const out = field("out");
const status = field("status");
const btn = field("go");
function syncAuthMode() {
  const tokenMode = field("authmode").value === "token";
  field("login-fields").hidden = tokenMode;
  field("token-fields").hidden = !tokenMode;
}
field("authmode").onchange = syncAuthMode;
field("preset").onchange = () => {
  const p = PRESETS[field("preset").value];
  field("prepare").checked = !!p;
  field("authmode").value = "login";
  syncAuthMode();
  if (!p) return;
  for (const k of Object.keys(p)) field(k).value = p[k];
};
field("writes").onchange = () => { if (field("writes").checked) field("readonly").checked = false; };
field("readonly").onchange = () => { if (field("readonly").checked) field("writes").checked = false; };
function findingsTable(rows) {
  if (!rows.length) return '<p class="note">No BOLA reported in this run. This is not a certificate that the API is safe.</p>';
  const body = rows.map(f => `<tr><td class="bad">NOT OK</td><td>${f.method || ""}</td><td>${f.path || ""}</td><td>${f.attacker || ""}</td><td>${f.victim || ""}</td></tr>`).join("");
  return `<table><thead><tr><th>Status</th><th>Method</th><th>Path</th><th>Attacker</th><th>Victim</th></tr></thead><tbody>${body}</tbody></table>`;
}
document.getElementById("f").onsubmit = async (ev) => {
  ev.preventDefault();
  btn.disabled = true;
  const tools = ["kiyan", "authprobe", "evomaster", "restler"].filter(name => field("tool-" + name).checked);
  const names = {kiyan: "Kiyan Fuzzer", authprobe: "AuthProbe", evomaster: "EvoMaster", restler: "RESTler"};
  status.textContent = tools.length ? ("Running " + tools.map(name => names[name]).join(", ") + "...") : "Tick at least one tool.";
  out.innerHTML = "";
  if (!tools.length) { btn.disabled = false; return; }
  const body = {
    preset: field("preset").value, prepare: field("prepare").checked, tools,
    url: field("url").value, spec: field("spec").value, login: field("login").value,
    username_field: field("userfield").value, form_login: field("loginform").value === "form",
    user1: field("u1").value, pass1: field("p1").value, user2: field("u2").value, pass2: field("p2").value,
    token_path: field("token").value, token_header: field("tokenheader").value,
    auth_mode: field("authmode").value, scheme: field("scheme").value,
    token_user1: field("tu1").value, token_user2: field("tu2").value,
    token1: field("tok1").value, token2: field("tok2").value,
    user_id1: field("tid1").value, user_id2: field("tid2").value,
    max_requests: Number(field("maxreq").value || 3000),
    read_only: field("readonly").checked, allow_writes: field("writes").checked,
    authorized: field("auth").checked
  };
  try {
    const res = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    const data = await res.json();
    if (!res.ok) { status.innerHTML = '<span class="bad">' + data.error + '</span>'; return; }
    let html = "";
    if (data.accounts) html += '<p class="note">Accounts: ' + data.accounts.join(", ") + "</p>";
    if (data.tools) {
      html += data.tools.map(t => {
        let block = "<h3>" + t.name + "</h3>";
        if (t.error) block += '<p class="bad">' + t.error + "</p>";
        else block += findingsTable(t.findings || []);
        return block;
      }).join("");
      html += '<p class="note">No report is not a certificate that the API is safe. Short demo budgets are not the thesis table.</p>';
      status.innerHTML = '<span class="ok">Practice-app run finished.</span>';
    } else {
      const req = data.requests == null ? "?" : data.requests;
      const boot = data.bootstrap_requests == null ? "?" : data.bootstrap_requests;
      const probe = data.probe_requests == null ? "?" : data.probe_requests;
      html += `<p><span class="pill">HTTP ${req}</span> <span class="pill">bootstrap ${boot}</span> <span class="pill">probe ${probe}</span> <span class="pill">${data.read_only ? "read-only" : "writes allowed"}</span></p>`;
      html += findingsTable(data.findings || []);
      status.innerHTML = data.ok
        ? '<span class="ok">No confirmed BOLA in this run (' + req + ' requests).</span>'
        : '<span class="bad">' + (data.findings || []).length + ' endpoint(s) NOT OK.</span>';
    }
    out.innerHTML = html;
  } catch (e) {
    status.textContent = String(e);
  } finally {
    btn.disabled = false;
  }
};
syncAuthMode();
</script>
</body>
</html>
"""

_lock = threading.Lock()


def _args_from(payload: dict) -> Namespace:
    url = str(payload.get("url") or "").strip()
    spec = str(payload.get("spec") or "").strip()
    if not url or not spec:
        raise SystemExit("url and spec are required")
    token_mode = str(payload.get("auth_mode") or "login") == "token"
    token1 = str(payload.get("token1") or "").strip()
    token2 = str(payload.get("token2") or "").strip()
    login = str(payload.get("login") or "").strip()
    if token_mode:
        if not token1 or not token2:
            raise SystemExit("both accounts need a token")
        user1 = str(payload.get("token_user1") or "alice").strip() or "alice"
        user2 = str(payload.get("token_user2") or "bob").strip() or "bob"
        pass1 = pass2 = ""
    else:
        user1, pass1 = str(payload.get("user1") or ""), str(payload.get("pass1") or "")
        user2, pass2 = str(payload.get("user2") or ""), str(payload.get("pass2") or "")
        if not login:
            raise SystemExit("login is required")
        if not user1 or not pass1 or not user2 or not pass2:
            raise SystemExit("both test accounts need a username and a password")
        token1 = token2 = ""
    uid1 = str(payload.get("user_id1") or "").strip()
    uid2 = str(payload.get("user_id2") or "").strip()
    read_only = bool(payload.get("read_only")) and not bool(payload.get("allow_writes"))
    return Namespace(
        url=url,
        spec=spec,
        login=login,
        user1=f"{user1}:{pass1}" if pass1 else user1,
        user2=f"{user2}:{pass2}" if pass2 else user2,
        scheme=str(payload.get("scheme") or "bearer"),
        username_field=(str(payload.get("username_field") or "username").strip() or "username"),
        password_field="password",
        token_path=(str(payload.get("token_path") or "").strip() or None),
        token_header=(str(payload.get("token_header") or "").strip() or None),
        token1=token1 or None,
        token2=token2 or None,
        user_id1=int(uid1) if uid1.isdigit() else (uid1 or None),
        user_id2=int(uid2) if uid2.isdigit() else (uid2 or None),
        form_login=bool(payload.get("form_login")),
        max_requests=int(payload.get("max_requests") or 3000),
        allow_writes=bool(payload.get("allow_writes")),
        read_only=read_only,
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
