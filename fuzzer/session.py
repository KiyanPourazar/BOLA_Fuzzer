"""Multi-identity session manager: login + token isolation."""

from __future__ import annotations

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

    def auth_headers(self) -> dict[str, str]:
        headers = dict(self.extra_headers)
        if self.token:
            scheme = (self.auth_scheme or "token").lower()
            if scheme == "bearer":
                headers.setdefault("Authorization", f"Bearer {self.token}")
            else:
                headers.setdefault("Authorization", f"Token {self.token}")
        return headers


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
    ):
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
            body = {"username": ident.username, "password": ident.password}
            if self.login_json:
                resp = self.client.request(
                    "POST",
                    self.login_path,
                    identity=ident.name,
                    json_body=body,
                )
            else:
                resp = self.client.request(
                    "POST",
                    self.login_path,
                    identity=ident.name,
                    form_body=body,
                )
            if resp.status != 200:
                raise RuntimeError(
                    f"Login failed for {ident.name}: HTTP {resp.status} {resp.text()[:200]}"
                )
            payload = resp.json()
            token = None
            if isinstance(payload, dict):
                token = payload.get("token") or payload.get("auth_token") or payload.get("access")
            if not token:
                raise RuntimeError(f"Login response for {ident.name} has no token: {payload}")
            ident.token = token
            ident.auth_scheme = self.auth_scheme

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
