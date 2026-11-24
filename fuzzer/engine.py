"""End-to-end BOLA evolutionary fuzzer (with ablation + brute-force modes)."""

from __future__ import annotations

import json
from typing import Any, Literal

from .client import HttpClient
from .evolution import (
    CONTAINER_PARAMS,
    EvolutionaryEngine,
    Genome,
    body_payload,
    render_path,
)
from .openapi_parser import (
    Operation,
    candidates_for_fuzzing,
    extract_operations,
    list_operations,
    load_openapi,
)
from .oracle import is_confirmed_leak
from .session import SessionManager

Mode = Literal["evo", "seed_only", "random", "brute"]


def json_dumps_stable(body: Any) -> str:
    if body is None:
        return ""
    return json.dumps(body, sort_keys=True, default=str)


def item_template_from_list(list_path: str) -> str:
    base = list_path if list_path.endswith("/") else list_path + "/"
    return base + "{id}/"


class BolaFuzzer:
    def __init__(
        self,
        client: HttpClient,
        sessions: SessionManager,
        *,
        generations: int = 5,
        pop_size: int = 14,
        spec_url: str | None = None,
        mode: Mode = "evo",
        dedupe_endpoints: bool = True,
        smart_seeds: bool = True,
        extra_id_max: int | None = None,
        brute_early_stop: bool = True,
        blind_pool: bool = False,
        id_universe_max: int | None = None,
        universe_samples: int = 100,
        probe_budget: int | None = None,
        expected_vuln_count: int | None = None,
        rng_seed: int = 42,
    ):
        self.client = client
        self.sessions = sessions
        self.generations = generations
        self.pop_size = pop_size
        self.spec_url = spec_url or (client.base_url.rstrip("/") + "/openapi.json")
        self.mode: Mode = mode
        self.dedupe_endpoints = dedupe_endpoints
        self.blind_pool = blind_pool
        # Blind search must not inject foreign IDs via smart seeds
        self.smart_seeds = smart_seeds and not blind_pool
        self.extra_id_max = extra_id_max
        self.brute_early_stop = brute_early_stop
        self.id_universe_max = id_universe_max
        self.universe_samples = universe_samples
        self.probe_budget = probe_budget
        self.expected_vuln_count = expected_vuln_count
        self.rng_seed = rng_seed

        self.id_pool: list[Any] = []
        self.own_ids: dict[str, list[Any]] = {n: [] for n in sessions.names()}
        self.universe_pool: list[Any] = []
        self.owner_by_resource_id: dict[tuple[str, Any], str] = {}
        self.references: dict[tuple[str, str, Any], Any] = {}
        self.own_bodies: dict[str, list[Any]] = {n: [] for n in sessions.names()}
        self.identity_user_ids: dict[str, Any] = {}
        self.identity_bindings: dict[str, dict[str, Any]] = {n: {} for n in sessions.names()}
        self.findings: list[dict[str, Any]] = []
        self._cache: dict[tuple, tuple[int, Any]] = {}

        self.bootstrap_requests = 0
        self.probe_start_count = 0
        self.first_finding_at: int | None = None
        self.all_vuln_found_at: int | None = None
        self.first_finding_by_endpoint: dict[str, int] = {}

    def _remember(
        self,
        resource: str,
        oid: Any,
        owner: str,
        body: Any | None = None,
        *,
        into_search_pool: bool = True,
    ) -> None:
        self.owner_by_resource_id[(resource, oid)] = owner
        if owner in self.own_ids and oid not in self.own_ids[owner]:
            self.own_ids[owner].append(oid)
        if into_search_pool and oid not in self.id_pool:
            self.id_pool.append(oid)
        if body is not None:
            self.references[(owner, resource, oid)] = body

    def _budget_left(self) -> bool:
        if self.probe_budget is None:
            return True
        return (self.client.request_count - self.probe_start_count) < self.probe_budget

    def _probe_count(self) -> int:
        return max(0, self.client.request_count - self.probe_start_count)

    def bootstrap_seeds(self, ops: list[Operation]) -> None:
        before = self.client.request_count
        skip_list_paths = {
            "/",
            "/createdb",
            "/me",
            "/users/v1/_debug",
            "/ui",
            "/openapi.json",
        }
        for op in list_operations(ops):
            if op.path in skip_list_paths or op.path.rstrip("/") in {p.rstrip("/") for p in skip_list_paths}:
                continue
            # Skip obvious non-collection utility endpoints
            if "createdb" in op.path.lower() or op.path.rstrip("/").endswith(("/me", "/debug")):
                continue
            item_tmpl = item_template_from_list(op.path)
            for name in self.sessions.names():
                resp = self.sessions.request(name, "GET", op.path)
                if resp.status != 200:
                    continue
                try:
                    payload = resp.json()
                except Exception:
                    continue
                rows = payload if isinstance(payload, list) else []
                if isinstance(payload, dict):
                    for key in ("results", "data", "items", "Books", "books", "Users", "users"):
                        if isinstance(payload.get(key), list):
                            rows = payload[key]
                            break
                    # Fallback: sole list-valued key in object wrapper
                    if not rows:
                        list_vals = [v for v in payload.values() if isinstance(v, list)]
                        if len(list_vals) == 1:
                            rows = list_vals[0]
                if not isinstance(rows, list):
                    continue
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    # Prefer numeric/string object keys used by OpenAPI path params
                    oid = None
                    for key in ("id", "book_title", "title", "uuid", "pk"):
                        if key in row and row[key] is not None:
                            oid = row[key]
                            break
                    if oid is None:
                        continue
                    # Prefer explicit owner fields when list is global (e.g. VAmPI books)
                    owner_name = name
                    for ok in ("user", "owner_name", "owner", "username"):
                        val = row.get(ok)
                        if isinstance(val, str) and val in self.sessions.names():
                            owner_name = val
                            break
                    into = not self.blind_pool
                    self._remember(op.path, oid, owner_name, row, into_search_pool=into)
                    self._remember(item_tmpl, oid, owner_name, row, into_search_pool=into)
                    if "book" in op.path.lower():
                        self._remember(
                            "/books/v1/{book_title}", oid, owner_name, row, into_search_pool=into
                        )
                    if owner_name == name:
                        self.own_bodies[name].append(row)
                    if "owner" in row and isinstance(row["owner"], int):
                        self.identity_user_ids[name] = row["owner"]
                    # Bind container ids from list endpoints
                    path_l = op.path.lower()
                    if "account" in path_l:
                        self.identity_bindings[name]["account_id"] = oid
                    if "org" in path_l:
                        self.identity_bindings[name]["org_id"] = oid
                    if "user" in path_l and "order" not in path_l:
                        self.identity_bindings[name]["user_id"] = oid

        import random as _random

        rng = _random.Random(self.rng_seed)

        if self.blind_pool:
            # Blind: do not densify around listed IDs (would collapse sparse space)
            u_max = self.id_universe_max or self.extra_id_max or 100_000
            n_samp = max(8, self.universe_samples)
            known = {i for ids in self.own_ids.values() for i in ids if isinstance(i, int)}
            candidates = [i for i in range(1, u_max + 1) if i not in known]
            if len(candidates) > n_samp:
                self.universe_pool = rng.sample(candidates, n_samp)
            else:
                self.universe_pool = candidates
            # Shared id_pool for reporting = own ∪ universe (per-attacker sampling in evo)
            own_flat: list[Any] = []
            for ids in self.own_ids.values():
                own_flat.extend(ids)
            self.id_pool = list(dict.fromkeys(own_flat + self.universe_pool))
        else:
            numeric = [i for i in self.id_pool if isinstance(i, int)]
            if numeric:
                lo, hi = min(numeric), max(numeric)
                for i in range(max(1, lo - 2), hi + 4):
                    if i not in self.id_pool:
                        self.id_pool.append(i)
            else:
                self.id_pool.extend([1, 2, 3, 4, 5, 6, 7, 8])

        # Blind hard-space: skip no-list bootstrap (O(|ids|×|templates|) would burn the budget).
        # Ownership for listed resources already comes from list endpoints; no-list discovery
        # is deferred to the probe phase under probe_budget.
        if not self.blind_pool:
            no_list_templates = [
                "/api/profiles/{id}/",
                "/api/receipts/{id}/",
                "/api/shipments/{id}/",
                "/api/orders/{id}/",
                "/api/files/{id}/",
                "/api/files/{id}",
                "/api/notes/{id}",
                "/api/transfers/{id}",
                "/api/dms/{id}",
                "/api/records/{id}",
                "/api/items/{id}",
                "/api/secrets/{id}/",
                "/api/vault/{id}/",
                "/api/tickets/{id}/",
            ]
            for op in ops:
                if op.method == "GET" and len(op.path_params) == 1 and op.path_params[0] in {"id", "pk"}:
                    if op.path not in no_list_templates:
                        no_list_templates.append(op.path)
            trial_ids = list(
                dict.fromkeys([i for i in self.id_pool if isinstance(i, int)] + list(range(1, 9)))
            )
            for name in self.sessions.names():
                my_uid = self.identity_user_ids.get(name)
                for tmpl in no_list_templates:
                    for oid in trial_ids:
                        path = tmpl.format(id=oid)
                        resp = self.sessions.request(name, "GET", path)
                        if resp.status != 200:
                            continue
                        try:
                            body = resp.json()
                        except Exception:
                            continue
                        body_owner = None
                        if isinstance(body, dict):
                            body_owner = body.get("owner")
                            if body_owner is None and isinstance(body.get("data"), dict):
                                body_owner = body["data"].get("owner")
                        if body_owner is None:
                            continue
                        if my_uid is None and self.owner_by_resource_id.get((tmpl, oid)) == name:
                            self.identity_user_ids[name] = body_owner
                            my_uid = body_owner
                        if isinstance(body_owner, int) and name not in [
                            n for n, u in self.identity_user_ids.items() if u == body_owner
                        ]:
                            if self.owner_by_resource_id.get((tmpl, oid)) == name or (
                                my_uid is not None and body_owner == my_uid
                            ):
                                self.identity_user_ids.setdefault(name, body_owner)
                                my_uid = self.identity_user_ids.get(name, my_uid)
                        owner_name = None
                        for iname, uid in self.identity_user_ids.items():
                            if uid == body_owner:
                                owner_name = iname
                                break
                        if owner_name is None and my_uid is not None and body_owner == my_uid:
                            owner_name = name
                            self.identity_user_ids.setdefault(name, body_owner)
                        if owner_name:
                            self._remember(tmpl, oid, owner_name, body)

        for (res, oid), owner in list(self.owner_by_resource_id.items()):
            if res == "/api/orders/{id}/":
                self._remember("/api/invoices/", oid, owner, into_search_pool=not self.blind_pool)

        self.id_pool = list(dict.fromkeys(self.id_pool))
        if not self.blind_pool:
            if self.extra_id_max is not None:
                for i in range(1, self.extra_id_max + 1):
                    if i not in self.id_pool:
                        self.id_pool.append(i)
            # Small sequential probe range for easy no-list / nested object ids
            for i in range(1, 13):
                if i not in self.id_pool:
                    self.id_pool.append(i)
        self.bootstrap_requests = self.client.request_count - before

    def _execute(self, g: Genome) -> tuple[int, Any]:
        if not self._budget_left():
            return 429, None
        op = g.operation
        path = render_path(op.path, g.params)
        if "{" in path:
            return 400, None
        body = body_payload(op, g.params)
        cache_key = (g.identity, op.method, path, json_dumps_stable(body))
        if cache_key in self._cache:
            return self._cache[cache_key]
        resp = self.sessions.request(g.identity, op.method, path, json_body=body)
        try:
            parsed = resp.json()
        except Exception:
            parsed = None
        self._cache[cache_key] = (resp.status, parsed)
        return resp.status, parsed

    def _victim_for(self, op: Operation, primary: Any, body: Any, attacker: str) -> str:
        victim = self.owner_by_resource_id.get((op.path, primary), "unknown")
        if victim == "unknown" and isinstance(body, dict):
            if body.get("issued_to") in self.sessions.names():
                return body["issued_to"]
            body_owner = body.get("owner")
            if body_owner is None and isinstance(body.get("data"), dict):
                body_owner = body["data"].get("owner")
            for iname, uid in self.identity_user_ids.items():
                if uid == body_owner:
                    return iname
        if victim == attacker:
            return "unknown"
        return victim

    def _record_finding(self, op: Operation, g: Genome) -> None:
        path = render_path(g.operation.path, g.params)
        primary = (
            g.params.get("id")
            or g.params.get("order_id")
            or next(iter(g.params.values()), None)
        )
        victim = self._victim_for(op, primary, g.last_body, g.identity)
        if victim == g.identity:
            return
        if victim == "unknown" and not (
            isinstance(g.last_body, dict) and g.last_body.get("issued_to") not in {None, g.identity}
        ):
            # still allow body.owner-confirmed leaks with unknown name
            if not (
                isinstance(g.last_body, dict)
                and (
                    (g.last_body.get("owner") not in {None, self.identity_user_ids.get(g.identity)})
                    or (
                        isinstance(g.last_body.get("data"), dict)
                        and g.last_body["data"].get("owner")
                        not in {None, self.identity_user_ids.get(g.identity)}
                    )
                )
            ):
                return

        ep_key = f"{op.method} {op.path}"
        if self.first_finding_at is None:
            self.first_finding_at = self.client.request_count
        self.first_finding_by_endpoint.setdefault(ep_key, self.client.request_count)

        finding = {
            "probe": "bola",
            "severity": "high",
            "resource": op.path,
            "endpoint": path,
            "method": op.method,
            "path_template": op.path,
            "attacker": g.identity,
            "victim": victim,
            "object_id": primary,
            "params": g.params,
            "status": g.last_status,
            "fitness": g.fitness,
            "found_at_request": self.client.request_count,
            "title": f"BOLA via {op.method} {op.path}",
            "description": f"{g.identity} accessed object owned by {victim}",
            "evidence": {"body": g.last_body, "params": g.params},
            "remediation": "Enforce object-level ownership checks.",
        }

        if self.dedupe_endpoints:
            for existing in self.findings:
                if existing["method"] == op.method and existing["path_template"] == op.path:
                    return
        self.findings.append(finding)
        if (
            self.expected_vuln_count is not None
            and self.all_vuln_found_at is None
            and len(self.findings) >= self.expected_vuln_count
        ):
            self.all_vuln_found_at = self.client.request_count

    def _fuzz_targets(self, ops: list[Operation]) -> list[Operation]:
        fuzz_targets = [o for o in candidates_for_fuzzing(ops) if o.id_like and o.method != "DELETE"]
        fuzz_targets = [
            o
            for o in fuzz_targets
            if not (
                o.method == "GET"
                and o.path.endswith("/orders/")
                and "user_id" in o.path
                and "order_id" not in o.path
            )
        ]
        # Skip collection GETs that only carry container scope params
        fuzz_targets = [
            o
            for o in fuzz_targets
            if not (
                o.method == "GET"
                and o.id_like
                and all(p in CONTAINER_PARAMS for p in o.id_like)
                and o.path.rstrip("/").endswith(("transfers", "projects", "orders"))
            )
        ]
        fuzz_targets.sort(
            key=lambda o: (
                # Prefer primary resources, then GET before write (hot-id transfer helps write)
                0
                if "ticket" in o.path and "v2" not in o.path
                else 1
                if any(x in o.path for x in ("order", "invoice", "secret", "note", "file"))
                else 2,
                0 if o.method == "GET" else 1 if o.method in {"PUT", "PATCH", "POST"} else 2,
                0 if "{id}" in o.path else 1,
                o.key,
            )
        )
        return fuzz_targets

    def _run_brute(self, ops: list[Operation]) -> None:
        """Exhaustive / budgeted scan over id pool (blind: own ∪ universe samples)."""
        import random as _random

        evo = EvolutionaryEngine(
            identities=self.sessions.names(),
            id_pool=self.id_pool,
            owner_by_resource_id=self.owner_by_resource_id,
            references=self.references,
            own_bodies=self.own_bodies,
            identity_user_ids=self.identity_user_ids,
            identity_bindings=self.identity_bindings,
            own_ids=self.own_ids,
            universe_pool=self.universe_pool,
            blind_pool=self.blind_pool,
            id_universe_max=self.id_universe_max,
            rng=_random.Random(self.rng_seed),
        )
        for op in self._fuzz_targets(ops):
            if not self._budget_left():
                break
            if "document" in op.path:
                pool = [i for i in self.id_pool if not isinstance(i, int)]
            elif self.blind_pool:
                # Blind brute: scan universe samples (not foreign listed IDs)
                pool = list(dict.fromkeys(
                    [i for i in self.universe_pool if isinstance(i, int)]
                    + [i for ids in self.own_ids.values() for i in ids if isinstance(i, int)]
                ))
            else:
                pool = [i for i in self.id_pool if isinstance(i, int)] or self.id_pool
            if not pool:
                continue
            found_for_op = False
            for attacker in self.sessions.names():
                if found_for_op and self.brute_early_stop and self.dedupe_endpoints:
                    break
                for oid in pool:
                    if not self._budget_left():
                        return
                    params: dict[str, Any] = {}
                    for n in op.id_like:
                        params[n] = evo._bind_param(attacker, n, oid)
                    g = Genome(operation=op, identity=attacker, params=params)
                    evo.evaluate(g, self._execute)
                    if g.confirmed:
                        self._record_finding(op, g)
                        found_for_op = True
                        if self.brute_early_stop and self.dedupe_endpoints:
                            break

    def run(self) -> dict[str, Any]:
        import random as _random
        import time as _time

        self.sessions.ensure_tokens()
        login_requests = self.client.request_count
        spec = load_openapi(self.spec_url)
        ops = extract_operations(spec)
        self.bootstrap_seeds(ops)
        probe_start = self.client.request_count
        self.probe_start_count = probe_start
        t0 = _time.perf_counter()
        time_to_first: float | None = None
        time_to_all: float | None = None

        if self.mode == "brute":
            self._run_brute(ops)
        else:
            # Ensure user_id binding mirrors numeric uid when known
            for name, uid in self.identity_user_ids.items():
                self.identity_bindings.setdefault(name, {})["user_id"] = uid
            # If still missing uids, use common alice=1 bob=2 convention from testbeds
            for name in self.sessions.names():
                self.identity_user_ids.setdefault(name, {"alice": 1, "bob": 2}.get(name, 0))
                self.identity_bindings.setdefault(name, {}).setdefault(
                    "user_id", self.identity_user_ids[name]
                )

            evo = EvolutionaryEngine(
                identities=self.sessions.names(),
                id_pool=self.id_pool,
                owner_by_resource_id=self.owner_by_resource_id,
                references=self.references,
                own_bodies=self.own_bodies,
                identity_user_ids=self.identity_user_ids,
                smart_seeds=self.smart_seeds,
                identity_bindings=self.identity_bindings,
                own_ids=self.own_ids,
                universe_pool=self.universe_pool,
                blind_pool=self.blind_pool,
                id_universe_max=self.id_universe_max,
                rng=_random.Random(self.rng_seed),
            )
            hot_ids: list[Any] = []
            for op in self._fuzz_targets(ops):
                if not self._budget_left():
                    break
                if "document" in op.path or "book_title" in (op.id_like or []) or "book" in op.path:
                    str_pool = [i for i in self.id_pool if not isinstance(i, int)]
                    if not str_pool:
                        continue
                    evo.id_pool = str_pool
                else:
                    evo.id_pool = [i for i in self.id_pool if isinstance(i, int)] or self.id_pool
                # Cross-op ID memory only for evo (fitness-guided reuse across methods)
                if self.mode == "evo":
                    evo.priority_ids = list(hot_ids)
                else:
                    evo.priority_ids = []

                # Cheap transfer: try known leaking IDs on this op before searching
                if self.mode == "evo" and hot_ids and self._budget_left():
                    for oid in list(hot_ids):
                        if not self._budget_left():
                            break
                        for attacker in self.sessions.names():
                            params = {
                                n: evo._bind_param(attacker, n, oid) for n in op.id_like
                            }
                            g = Genome(operation=op, identity=attacker, params=params)
                            evo.evaluate(g, self._execute)
                            if g.confirmed:
                                before = len(self.findings)
                                self._record_finding(op, g)
                                if len(self.findings) > before:
                                    if time_to_first is None and self.first_finding_at is not None:
                                        time_to_first = _time.perf_counter() - t0
                                    if self.all_vuln_found_at is not None and time_to_all is None:
                                        time_to_all = _time.perf_counter() - t0
                                break
                        else:
                            continue
                        break
                    if (
                        self.expected_vuln_count is not None
                        and len(self.findings) >= self.expected_vuln_count
                    ):
                        break
                    # Skip full search on this op if hot-id already confirmed it
                    if any(
                        f["method"] == op.method and f["path_template"] == op.path
                        for f in self.findings
                    ):
                        continue

                confirmed = evo.evolve(
                    op,
                    self._execute,
                    generations=self.generations,
                    pop_size=self.pop_size,
                    mode=self.mode if self.mode in {"evo", "seed_only", "random"} else "evo",
                    stop_when=lambda: not self._budget_left(),
                )
                for g in confirmed:
                    before = len(self.findings)
                    self._record_finding(op, g)
                    oid = g.params.get("id") or g.params.get("order_id")
                    if self.mode == "evo" and oid is not None and oid not in hot_ids:
                        hot_ids.append(oid)
                    if len(self.findings) > before:
                        if time_to_first is None and self.first_finding_at is not None:
                            time_to_first = _time.perf_counter() - t0
                        if self.all_vuln_found_at is not None and time_to_all is None:
                            time_to_all = _time.perf_counter() - t0
                if (
                    self.expected_vuln_count is not None
                    and len(self.findings) >= self.expected_vuln_count
                ):
                    break

        wall = _time.perf_counter() - t0
        if time_to_first is None and self.first_finding_at is not None:
            time_to_first = wall
        if time_to_all is None and self.all_vuln_found_at is not None:
            time_to_all = wall

        total = self.client.request_count
        probe_requests = max(0, total - probe_start)
        success_all = (
            self.expected_vuln_count is not None
            and len(self.findings) >= self.expected_vuln_count
        )
        metrics = {
            "mode": self.mode,
            "smart_seeds": self.smart_seeds,
            "blind_pool": self.blind_pool,
            "extra_id_max": self.extra_id_max,
            "id_universe_max": self.id_universe_max,
            "universe_samples": len(self.universe_pool),
            "probe_budget": self.probe_budget,
            "expected_vuln_count": self.expected_vuln_count,
            "id_pool_size": len(self.id_pool),
            "total_requests": total,
            "login_requests": login_requests,
            "bootstrap_requests": self.bootstrap_requests,
            "probe_requests": probe_requests,
            "first_finding_at_request": self.first_finding_at,
            "requests_to_first_finding": self.first_finding_at,
            "requests_to_first_finding_after_bootstrap": (
                None
                if self.first_finding_at is None
                else max(0, self.first_finding_at - probe_start)
            ),
            "all_vuln_found_at_request": self.all_vuln_found_at,
            "requests_to_all_after_bootstrap": (
                None
                if self.all_vuln_found_at is None
                else max(0, self.all_vuln_found_at - probe_start)
            ),
            "time_to_first_s": time_to_first,
            "time_to_all_s": time_to_all,
            "wall_time_s": wall,
            "success_at_budget": success_all,
            "budget_exhausted": self.probe_budget is not None
            and probe_requests >= self.probe_budget,
            "first_finding_by_endpoint": self.first_finding_by_endpoint,
            "unique_endpoints_found": len({(f["method"], f["path_template"]) for f in self.findings}),
            "rng_seed": self.rng_seed,
        }

        return {
            "summary": {
                "total": len(self.findings),
                "by_severity": {"high": len(self.findings)},
                "mode": self.mode,
            },
            "resources": sorted({f["path_template"] for f in self.findings}),
            "findings": self.findings,
            "stats": self.client.stats(),
            "metrics": metrics,
            "seeds": {
                "id_pool": self.id_pool[:50],
                "own_ids": {k: v[:20] for k, v in self.own_ids.items()},
                "universe_pool_size": len(self.universe_pool),
                "owner_by_resource_id_size": len(self.owner_by_resource_id),
                "identity_user_ids": self.identity_user_ids,
            },
        }
