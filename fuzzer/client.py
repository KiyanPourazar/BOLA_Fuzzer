"""HTTP client with mandatory request accounting (localhost-only by default)."""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: float

    def json(self) -> Any:
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class RequestRecord:
    method: str
    path: str
    identity: str | None
    status: int
    elapsed_ms: float


@dataclass
class HttpClient:
    base_url: str
    max_requests: int | None = 500
    localhost_only: bool = True
    timeout_s: float = 10.0
    _count: int = 0
    _by_identity: Counter = field(default_factory=Counter)
    _by_status: Counter = field(default_factory=Counter)
    _by_path: Counter = field(default_factory=Counter)
    log: list[RequestRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/") + "/"
        host = urlparse(self.base_url).hostname or ""
        if self.localhost_only and host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(
                f"Refusing non-local host {host!r}. "
                "Set localhost_only=False only for authorized targets."
            )

    @property
    def request_count(self) -> int:
        return self._count

    def stats(self) -> dict[str, Any]:
        return {
            "total": self._count,
            "by_identity": dict(self._by_identity),
            "by_status": {str(k): v for k, v in self._by_status.items()},
            "by_path": dict(self._by_path),
        }

    def request(
        self,
        method: str,
        path: str,
        *,
        identity: str | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        form_body: dict[str, str] | None = None,
    ) -> Response:
        if self.max_requests is not None and self._count >= self.max_requests:
            raise RuntimeError(f"HTTP budget exhausted ({self.max_requests} requests)")

        url = urljoin(self.base_url, path.lstrip("/"))
        hdrs = {"Accept": "application/json", **(headers or {})}
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif form_body is not None:
            from urllib.parse import urlencode

            data = urlencode(form_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")

        req = Request(url, data=data, headers=hdrs, method=method.upper())
        started = time.perf_counter()
        try:
            with urlopen(req, timeout=self.timeout_s) as resp:
                body = resp.read()
                status = resp.status
                resp_headers = {k: v for k, v in resp.headers.items()}
        except HTTPError as e:
            body = e.read() if e.fp else b""
            status = e.code
            resp_headers = {k: v for k, v in (e.headers.items() if e.headers else [])}
        except URLError as e:
            raise RuntimeError(f"Request failed: {method} {url}: {e}") from e

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._count += 1
        self._by_identity[identity or "(none)"] += 1
        self._by_status[status] += 1
        self._by_path[f"{method.upper()} {path}"] += 1
        self.log.append(
            RequestRecord(
                method=method.upper(),
                path=path,
                identity=identity,
                status=status,
                elapsed_ms=elapsed_ms,
            )
        )
        return Response(status=status, headers=resp_headers, body=body, elapsed_ms=elapsed_ms)
