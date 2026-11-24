"""Shared helpers for FastAPI BOLA micro-testbeds."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.responses import JSONResponse


USERS = {
    "alice": {"password": "alice-pass-123", "uid": 1},
    "bob": {"password": "bob-pass-123", "uid": 2},
}


@dataclass
class Store:
    tokens: dict[str, str] = field(default_factory=dict)  # token -> username
    data: dict[str, Any] = field(default_factory=dict)


def make_app(title: str, seed: Callable[[Store], None]) -> tuple[FastAPI, Store]:
    store = Store()
    seed(store)
    app = FastAPI(title=title, version="1.0.0")

    @app.post("/api/auth/login/")
    def login(username: str = Form(...), password: str = Form(...)):
        # form-encoded to match the fuzzer SessionManager (DRF-style)
        u = USERS.get(username)
        if not u or u["password"] != password:
            raise HTTPException(status_code=400, detail="bad credentials")
        token = f"tok-{username}"
        store.tokens[token] = username
        return {"token": token}

    def current_user(authorization: str | None = Header(default=None)) -> str:
        if not authorization:
            raise HTTPException(status_code=401, detail="auth required")
        parts = authorization.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() not in {"token", "bearer"}:
            raise HTTPException(status_code=401, detail="bad auth header")
        token = parts[1].strip()
        user = store.tokens.get(token)
        if not user:
            # accept deterministic tokens without prior login for convenience
            if token.startswith("tok-") and token[4:] in USERS:
                user = token[4:]
                store.tokens[token] = user
            else:
                raise HTTPException(status_code=401, detail="invalid token")
        return user

    app.state.store = store  # type: ignore[attr-defined]
    app.state.current_user = current_user  # type: ignore[attr-defined]
    return app, store


def uid(username: str) -> int:
    return USERS[username]["uid"]


def json_error(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})
