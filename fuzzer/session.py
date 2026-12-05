"""Multi-identity session manager: login + token isolation."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .client import HttpClient


@dataclass
class Identity:
    name: str
    username: str | None = None
    password: str | None = None
    token: str | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)
    # "token" = DRF TokenAuthentication; "bearer" = JWT (VAmPI etc.)
    auth_scheme: str = "token"
    user_id: Any = None
    email: str | None = None
    # id-like scalars revealed by the login response / JWT (e.g. Juice Shop "bid")
    hints: dict[str, Any] = field(default_factory=dict)

    def auth_headers(self) -> dict[str, str]:
        headers = dict(self.extra_headers)
        if self.token:
            scheme = (self.auth_scheme or "token").lower()
            if scheme == "bearer":
                headers.setdefault("Authorization", f"Bearer {self.token}")
            else:
                headers.setdefault("Authorization", f"Token {self.token}")
        return headers


def jwt_claims(token: str | None) -> dict[str, Any]:
    """Decode (without verifying) the claims of a JWT; {} if token is not a JWT."""
    if not token or token.count(".") != 2:
        return {}
    try:
        seg = token.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        data = json.loads(base64.urlsafe_b64decode(seg.encode()).decode("utf-8", "replace"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _header_token(headers: dict[str, str], name: str) -> str | None:
    """Token carried in a response header (DVAPI puts it in Authorization)."""
    for key, value in headers.items():
        if key.lower() != name.lower() or not value:
            continue
        raw = value.strip()
        parts = raw.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in {"bearer", "token"}:
            return parts[1].strip() or None
        return raw or None
    return None


def _dig(payload: Any, dotted: str) -> Any:
    node = payload
    for part in dotted.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node


class SessionManager:
    """Keeps concurrent identities without mixing Authorization headers."""

    def __init__(
        self,
        client: HttpClient,
        identities: list[Identity],
        login_path: str = "/api/auth/login/",
        *,
        login_json: bool = False,
        auth_scheme: str = "token",
        username_field: str = "username",
        password_field: str = "password",
        token_path: str | None = None,
        token_header: str | None = None,
    ):
        self.username_field = username_field or "username"
        self.password_field = password_field or "password"
        self.token_path = token_path or None
        self.token_header = token_header or None
        self.client = client
        self.login_path = login_path
        self.login_json = login_json
        self.auth_scheme = auth_scheme
        self._idents: dict[str, Identity] = {i.name: i for i in identities}
        for ident in self._idents.values():
            if not ident.auth_scheme or ident.auth_scheme == "token":
                ident.auth_scheme = auth_scheme
        if len(self._idents) < 2:
            raise ValueError("Need at least two identities for BOLA probing")

    def names(self) -> list[str]:
        return list(self._idents.keys())

    def get(self, name: str) -> Identity:
        try:
            return self._idents[name]
        except KeyError as e:
            raise KeyError(f"Unknown identity {name!r}; have {self.names()}") from e

    def ensure_tokens(self) -> None:
        """Login any identity that has username/password but no token yet."""
        for ident in self._idents.values():
            if ident.token:
                continue
            if not ident.username or not ident.password:
                raise ValueError(
                    f"Identity {ident.name!r} has neither token nor username/password"
                )
            body = {self.username_field: ident.username, self.password_field: ident.password}
            if self.login_json:
                resp = self.client.request(
                    "POST",
                    self.login_path,
                    identity=ident.name,
                    json_body=body,
                    policy_exempt=True,
                )
            else:
                resp = self.client.request(
                    "POST",
                    self.login_path,
                    identity=ident.name,
                    form_body=body,
                    policy_exempt=True,
                )
            if resp.status not in (200, 201):
                raise RuntimeError(
                    f"Login failed for {ident.name}: HTTP {resp.status} {resp.text()[:200]}"
                )
            payload = resp.json()
            token = _header_token(resp.headers, self.token_header) if self.token_header else None
            if token is None and self.token_path:
                tok = _dig(payload, self.token_path)
                if isinstance(tok, str) and tok:
                    token = tok
            if token is None and isinstance(payload, dict):
                for key in ("token", "auth_token", "access_token", "access", "jwt", "id_token"):
                    if payload.get(key):
                        token = payload[key]
                        break
                if not token and isinstance(payload.get("data"), dict):
                    for key in ("token", "access_token", "jwt"):
                        if payload["data"].get(key):
                            token = payload["data"][key]
                            break
            if not token:
                raise RuntimeError(f"Login response for {ident.name} has no token: {payload}")
            ident.token = token
            ident.auth_scheme = self.auth_scheme
            self._learn_hints(ident, payload)
            self._learn_from_jwt(ident)

    @staticmethod
    def _learn_hints(ident: Identity, payload: Any) -> None:
        """Remember id-like scalar fields of the login response (not the token itself)."""

        def walk(node: Any, prefix: str = "") -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, f"{prefix}.{k}" if prefix else str(k))
            elif isinstance(node, (int, str)) and not isinstance(node, bool):
                leaf = prefix.rsplit(".", 1)[-1]
                if re.search(r"(^|_)(id|uid|bid|uuid)$|[a-z]Id$|ID$", leaf) and len(str(node)) < 64:
                    ident.hints[prefix] = node

        walk(payload)

    @staticmethod
    def _learn_from_jwt(ident: Identity) -> None:
        """Identity markers (id/email/username) from JWT claims, when the token is a JWT."""
        claims = jwt_claims(ident.token)
        if not claims:
            return
        inner = claims.get("data") if isinstance(claims.get("data"), dict) else {}
        for src in (inner, claims):
            if ident.user_id is None:
                for key in ("id", "user_id", "userId", "uid"):
                    if src.get(key) is not None:
                        ident.user_id = src[key]
                        break
            if ident.email is None and isinstance(src.get("email"), str):
                ident.email = src["email"]
        if ident.user_id is None and isinstance(claims.get("sub"), (int, str)):
            ident.user_id = claims["sub"]
        if ident.email is None and isinstance(claims.get("sub"), str) and "@" in claims["sub"]:
            ident.email = claims["sub"]

    def headers_for(self, name: str) -> dict[str, str]:
        return self.get(name).auth_headers()

    def request(
        self,
        name: str,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        form_body: dict[str, str] | None = None,
    ):
        return self.client.request(
            method,
            path,
            identity=name,
            headers=self.headers_for(name),
            json_body=json_body,
            form_body=form_body,
        )
