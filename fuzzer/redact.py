"""Remove credentials from a report before it is written to disk."""

from __future__ import annotations

from typing import Any

_SECRET_KEYS = {
    "apitoken",
    "api_token",
    "token",
    "password",
    "passwd",
    "authorization",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
}


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            norm = str(key).lower().replace("-", "_")
            compact = norm.replace("_", "")
            if (
                norm in _SECRET_KEYS
                or compact in {"apitoken", "plainapitoken", "plainpassword"}
                or "token" in compact
                or "password" in compact
                or "secret" in compact
                or compact == "authorization"
            ):
                out[key] = "[redacted]"
            else:
                out[key] = redact(item)
        return out
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        low = value.lower()
        if low.startswith("bearer ") or low.startswith("token "):
            return "[redacted]"
    return value
