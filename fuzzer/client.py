"""HTTP client with mandatory request accounting (localhost-only by default)."""

from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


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


LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "host.docker.internal"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_USER_AGENT = "bola-fuzzer/1.0 (authorized security testing)"


class ScopeError(RuntimeError):
    """Raised when a request would leave the authorized scope."""


class _ScopedRedirectHandler(HTTPRedirectHandler):
    """Refuse redirects that would leave the original target host."""

    def __init__(self, allowed_host: str):
        self.allowed_host = allowed_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = (urlparse(newurl).hostname or "").lower()
        if host != self.allowed_host:
            raise ScopeError(f"Blocked redirect off authorized host: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class HttpClient:
    """HTTP client with budget, scope guard, rate limit and retry.

    Scope policy (real-world safety):
    - localhost targets are always allowed.
    - any other host must be listed in ``allowed_hosts`` AND ``authorized`` must be True
      (the operator attests they own the target or have written permission).
    - ``read_only`` blocks every method except GET/HEAD/OPTIONS (default for non-local).
    """

    base_url: str
    max_requests: int | None = 500
    localhost_only: bool = True
    timeout_s: float = 10.0
    allowed_hosts: tuple[str, ...] = ()
    authorized: bool = False
    read_only: bool | None = None  # None -> True for non-local hosts, False for local
    delay_s: float = 0.0
    max_retries: int = 2
    user_agent: str = DEFAULT_USER_AGENT
    extra_headers: dict[str, str] = field(default_factory=dict)
    verify_tls: bool = True
    _count: int = 0
    _blocked: int = 0
    _retries: int = 0
    _last_sent: float = 0.0
    _by_identity: Counter = field(default_factory=Counter)
    _by_status: Counter = field(default_factory=Counter)
    _by_path: Counter = field(default_factory=Counter)
    log: list[RequestRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/") + "/"
        parsed = urlparse(self.base_url)
        host = (parsed.hostname or "").lower()
        self.host = host
        self.is_local = host in LOCAL_HOSTS
        allowed = {h.lower() for h in self.allowed_hosts}
        if not self.is_local:
            if host not in allowed:
                raise ScopeError(
                    f"Refusing host {host!r}: not local and not in allowed_hosts "
                    f"({sorted(allowed) or 'empty'}). Add it to target.allow_hosts "
                    "only if you are authorized to test it."
                )
            if not self.authorized:
                raise ScopeError(
                    f"Refusing host {host!r}: pass --i-am-authorized (or "
                    "target.authorized: true) to confirm you own this target or have "
                    "written permission to test it."
                )
        elif self.localhost_only is False and not allowed:
            pass  # explicit opt-out on local is harmless
        if self.read_only is None:
            self.read_only = not self.is_local
        self._ssl_ctx = None
        if parsed.scheme == "https" and not self.verify_tls:
            import ssl

            self._ssl_ctx = ssl.create_default_context()
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE
        handlers: list[Any] = [_ScopedRedirectHandler(self.host)]
        if self._ssl_ctx is not None:
            handlers.append(HTTPSHandler(context=self._ssl_ctx))
        self._opener = build_opener(*handlers)

    @property
    def request_count(self) -> int:
        return self._count

    def stats(self) -> dict[str, Any]:
        return {
            "total": self._count,
            "by_identity": dict(self._by_identity),
            "by_status": {str(k): v for k, v in self._by_status.items()},
            "by_path": dict(self._by_path),
            "blocked_by_policy": self._blocked,
            "retries": self._retries,
            "read_only": bool(self.read_only),
            "host": self.host,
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
        policy_exempt: bool = False,
    ) -> Response:
        method = method.upper()
        if self.max_requests is not None and self._count >= self.max_requests:
            raise RuntimeError(f"HTTP budget exhausted ({self.max_requests} requests)")

        # Scope guard: a path must never redirect the request to another host.
        url = urljoin(self.base_url, path.lstrip("/"))
        if (urlparse(url).hostname or "").lower() != self.host:
            self._blocked += 1
            raise ScopeError(f"Blocked out-of-scope URL: {url}")

        # Read-only guard (login is exempt: it only creates a session, not data).
        if self.read_only and method not in SAFE_METHODS and not policy_exempt:
            self._blocked += 1
            return Response(
                status=0,
                headers={"X-Blocked-By-Policy": "read-only"},
                body=b"",
                elapsed_ms=0.0,
            )

        hdrs = {"Accept": "application/json", "User-Agent": self.user_agent}
        hdrs.update(self.extra_headers)
        hdrs.update(headers or {})
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif form_body is not None:
            from urllib.parse import urlencode

            data = urlencode(form_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")

        attempt = 0
        while True:
            if self.delay_s > 0:
                wait = self.delay_s - (time.perf_counter() - self._last_sent)
                if wait > 0:
                    time.sleep(wait)
            req = Request(url, data=data, headers=hdrs, method=method)
            started = time.perf_counter()
            try:
                with self._opener.open(req, timeout=self.timeout_s) as resp:
                    body = resp.read()
                    status = resp.status
                    resp_headers = {k: v for k, v in resp.headers.items()}
            except HTTPError as e:
                body = e.read() if e.fp else b""
                status = e.code
                resp_headers = {k: v for k, v in (e.headers.items() if e.headers else [])}
            except URLError as e:
                raise RuntimeError(f"Request failed: {method} {url}: {e}") from e
            finally:
                self._last_sent = time.perf_counter()

            # Back off politely on throttling / transient gateway errors (idempotent only).
            if (
                status in {429, 502, 503, 504}
                and attempt < self.max_retries
                and method in SAFE_METHODS
            ):
                retry_after = 0.0
                for k, v in resp_headers.items():
                    if k.lower() == "retry-after":
                        try:
                            retry_after = min(30.0, float(v))
                        except ValueError:
                            retry_after = 0.0
                time.sleep(max(retry_after, 0.5 * (2**attempt)))
                attempt += 1
                self._retries += 1
                continue
            break

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._count += 1
        self._by_identity[identity or "(none)"] += 1
        self._by_status[status] += 1
        self._by_path[f"{method} {path}"] += 1
        self.log.append(
            RequestRecord(
                method=method,
                path=path,
                identity=identity,
                status=status,
                elapsed_ms=elapsed_ms,
            )
        )
        return Response(status=status, headers=resp_headers, body=body, elapsed_ms=elapsed_ms)
