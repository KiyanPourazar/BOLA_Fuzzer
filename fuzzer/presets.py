"""Known local practice apps. Setup never resets containers.

Choosing one on the page creates two accounts and the objects the check needs,
then scans that app. Juice Shop is on port 3001 so it can run beside DVAPI on 3000.
"""
from __future__ import annotations

import urllib.error
import urllib.request
import uuid

from eval.external.targets import (
    CRAPI,
    DVAPI,
    DVRA,
    JUICE,
    VAMPI,
    Identity,
    http,
    jloads,
)


def _get(url: str) -> tuple[int | None, str]:
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return resp.status, resp.read(400).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(400).decode("utf-8", "replace")
    except Exception:
        return None, ""


def _require(url: str, title: str) -> None:
    status, _body = _get(url)
    if status is None:
        raise SystemExit(f"{title} is not answering on {url}. Start that app on this machine first.")
    if status >= 500:
        raise SystemExit(f"{title} answered HTTP {status} at {url}")


def _juice_up() -> bool:
    status, body = _get(JUICE.base_url + "/rest/admin/application-version")
    return status == 200 and body.lstrip().startswith("{")


def _dvapi_up() -> bool:
    status, body = _get(DVAPI.base_url + "/login")
    return status == 200 and "au theme template" in body


def _spec(target) -> str:
    if target.spec_file:
        return str(target.spec_file)
    if target.spec_path_on_server:
        return target.base_url.rstrip("/") + target.spec_path_on_server
    raise SystemExit(f"{target.title} has no OpenAPI file")


def _pack(target, idents: list[Identity]) -> dict:
    if len(idents) < 2 or not idents[0].username or not idents[1].username:
        raise SystemExit(f"{target.title}: could not create both test accounts")
    # Only DVAPI keeps the token from setup: its login puts the token in a header.
    # The others log in during the scan, so the fuzzer sees the login body (Juice Shop's basket id).
    keep = bool(target.static_tokens)
    if keep and (not idents[0].token or not idents[1].token):
        raise SystemExit(f"{target.title}: login returned no token")
    return {
        "url": target.base_url,
        "spec": _spec(target),
        "login": target.login_path,
        "username_field": target.username_field,
        "password_field": target.password_field,
        "token_path": target.token_path,
        "token_header": "Authorization" if keep else None,
        "form_login": not target.login_json,
        "user1": f"{idents[0].username}:{idents[0].password}",
        "user2": f"{idents[1].username}:{idents[1].password}",
        "token1": idents[0].token if keep else None,
        "token2": idents[1].token if keep else None,
        "accounts": [idents[0].username, idents[1].username],
    }


def _vampi_accounts(target) -> list[Identity]:
    """Two fresh users. The image's name2 password is not always pass2."""
    out = []
    for name in ("alice", "bob"):
        user = f"{name}{uuid.uuid4().hex[:6]}"
        http(
            "POST",
            target.base_url,
            "/users/v1/register",
            body={"username": user, "password": "pass1", "email": f"{user}@bola.test"},
        )
        status, text = http(
            "POST",
            target.base_url,
            "/users/v1/login",
            body={"username": user, "password": "pass1"},
        )
        token = (jloads(text) or {}).get("auth_token")
        if not token:
            raise SystemExit(f"VAmPI login failed for {user}: HTTP {status} {text[:180]}")
        # A book this user owns. Without one, GET /books/v1/{book_title} has nobody to cross-read.
        http(
            "POST",
            target.base_url,
            "/books/v1",
            token,
            {"book_title": f"{user}-book", "secret": f"secret-of-{user}"},
        )
        out.append(Identity(name, user, "pass1", token))
    return out


def prepare_target(key: str) -> dict:
    key = (key or "").strip().lower()
    if key == "vampi":
        _require(VAMPI.base_url + "/", VAMPI.title)
        return _pack(VAMPI, _vampi_accounts(VAMPI))
    if key == "juice":
        if not _juice_up():
            raise SystemExit(f"Juice Shop is not answering on {JUICE.base_url}")
        return _pack(JUICE, JUICE.setup(JUICE))
    if key == "crapi":
        _require(CRAPI.base_url + "/identity/api/auth/login", CRAPI.title)
        return _pack(CRAPI, CRAPI.setup(CRAPI))
    if key == "dvra":
        _require(DVRA.base_url + "/healthcheck", DVRA.title)
        return _pack(DVRA, DVRA.setup(DVRA))
    if key == "dvapi":
        if not _dvapi_up():
            raise SystemExit(f"DVAPI is not answering on {DVAPI.base_url}")
        return _pack(DVAPI, DVAPI.setup(DVAPI))
    raise SystemExit(f"unknown practice app: {key}")

