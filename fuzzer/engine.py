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
        profile: str = "testbed",
        bootstrap_budget: int = 400,
    ):
        self.profile = profile
        self.bootstrap_budget = bootstrap_budget
        self.suppressed: list[dict[str, Any]] = []
        self.public_ids: set[tuple[str, Any]] = set()
        self._row_cache: dict[tuple[str, Any], dict] = {}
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
            # Cap no-list probing: a polluted DB (other fuzzers creating hundreds of
            # objects) must not burn the global HTTP budget during bootstrap.
            known: list[int] = []
            seen_ids: set[int] = set()
            for i in self.id_pool:
                if isinstance(i, int) and i not in seen_ids:
                    known.append(i)
                    seen_ids.add(i)
            # Prefer ids already listed. A long polluted pool must not be scanned in full.
            if len(known) > 12:
                low = [i for i in known if i <= 12]
                rest = [i for i in known if i > 12]
                known = list(dict.fromkeys(low + rest))[:12]
            tail = [i for i in range(1, 9) if i not in seen_ids]
            # Known ids are always tried. The 1..8 tail stops after three misses so a
            # template with no objects costs three requests, not two accounts times eight ids.
            trial_ids = [(i, False) for i in known] + [(i, True) for i in tail]
            # One pass per id. A 404 means the object is absent, so the other account is
            # not called. Three ids in a row with no object ends that template: the probe
            # phase still tries cross-account reads of ids we did learn.
            for tmpl in no_list_templates:
                misses = 0
                for oid, stoppable in trial_ids:
                    found = False
                    for i, name in enumerate(self.sessions.names()):
                        my_uid = self.identity_user_ids.get(name)
                        path = tmpl.format(id=oid)
                        resp = self.sessions.request(name, "GET", path)
                        if resp.status == 404 and i == 0:
                            break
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
                        found = True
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
                            break
                    if found or not stoppable:
                        misses = 0
                    else:
                        misses += 1
                        if misses >= 3:
                            break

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

    # ------------------------------------------------------------------
    # Generic (real-world) profile: no app-specific paths or identities.
    # ------------------------------------------------------------------
    OWNER_KEYS = (
        "owner", "owner_id", "ownerId", "user", "user_id", "userId", "UserId", "username",
        "email", "created_by", "createdBy", "author", "author_id", "customer_id",
        "account_id", "member_id",
    )
    ID_KEYS = ("id", "uuid", "pk", "_id", "slug")
    WHOAMI_TAILS = ("me", "whoami", "self", "current", "profile", "account", "user")
    SKIP_LIST_TAILS = ("health", "healthz", "status", "ping", "version", "docs", "openapi.json",
                       "logout", "login", "signup", "register", "createdb", "debug", "metrics")

    def _identity_markers(self, name: str) -> set[Any]:
        ident = self.sessions.get(name)
        marks: set[Any] = {name}
        for v in (getattr(ident, "username", None), getattr(ident, "email", None),
                  getattr(ident, "user_id", None), self.identity_user_ids.get(name)):
            if v is not None:
                marks.add(v)
                if isinstance(v, str) and v.isdigit():
                    marks.add(int(v))
        return marks

    def _owner_from_body(self, body: Any) -> str | None:
        """Map an owner-ish field in a response row to one of our identities."""
        if not isinstance(body, dict):
            return None
        nodes: list[dict] = []

        def collect(node: Any, depth: int) -> None:
            if isinstance(node, dict):
                nodes.append(node)
                if depth < 3:
                    for v in node.values():
                        collect(v, depth + 1)

        collect(body, 0)
        for node in nodes:
            for key in self.OWNER_KEYS:
                if key not in node:
                    continue
                val = node[key]
                if isinstance(val, dict):  # nested {"owner": {"id": 3, "username": "x"}}
                    cands = [val.get(k) for k in ("id", "username", "email", "uuid")]
                else:
                    cands = [val]
                for cand in cands:
                    if cand is None:
                        continue
                    for iname in self.sessions.names():
                        if cand in self._identity_markers(iname):
                            return iname
        return self._owner_from_foreign_key(nodes)

    def _owner_from_foreign_key(self, nodes: list[dict]) -> str | None:
        """Child rows (cart items, order lines) often carry no owner, only a parent reference
        (`BasketId`, `order_id`). If that parent is a resource whose owner we already learned,
        the child is owned by the same identity."""
        if not self.owner_by_resource_id:
            return None
        by_noun: dict[str, dict[Any, str]] = {}
        for (res, oid), owner in self.owner_by_resource_id.items():
            if owner in self.sessions.names():
                by_noun.setdefault(self._singular(self._noun(res)), {})[oid] = owner
        for node in nodes:
            for key, val in node.items():
                if key in self.OWNER_KEYS or key.lower() in {"id", "uuid"}:
                    continue
                low = key.lower()
                if not (low.endswith("id") and len(low) > 2) or isinstance(val, (dict, list, bool)):
                    continue
                noun = self._singular(low[:-2].rstrip("_"))
                owner = by_noun.get(noun, {}).get(val)
                if owner is None and isinstance(val, str) and val.isdigit():
                    owner = by_noun.get(noun, {}).get(int(val))
                if owner is not None:
                    return owner
        return None

    def _discover_whoami(self, ops: list[Operation]) -> None:
        """Learn each identity's user id/email from /me-style endpoints (read-only)."""
        for op in ops:
            if op.method != "GET" or op.path_params:
                continue
            tail = op.path.rstrip("/").rsplit("/", 1)[-1].lower()
            if tail not in self.WHOAMI_TAILS:
                continue
            for name in self.sessions.names():
                resp = self.sessions.request(name, "GET", op.path)
                if resp.status != 200:
                    continue
                try:
                    body = resp.json()
                except Exception:
                    continue
                if isinstance(body, dict) and isinstance(body.get("data"), dict):
                    body = body["data"]
                if not isinstance(body, dict):
                    continue
                for key in ("id", "user_id", "userId", "uuid", "pk"):
                    if body.get(key) is not None:
                        self.identity_user_ids.setdefault(name, body[key])
                        break
                ident = self.sessions.get(name)
                if getattr(ident, "email", None) is None and isinstance(body.get("email"), str):
                    ident.email = body["email"]

    def _item_ops_for(self, list_path: str, ops: list[Operation]) -> list[Operation]:
        """GET item operations whose collection is `list_path` (e.g. /books/ -> /books/{title})."""
        base = list_path.rstrip("/")
        for suffix in ("/all", "/list", "/index"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                break
        out = []
        for o in ops:
            if o.method != "GET" or len(o.path_params) != 1:
                continue
            head, _, tail = o.path.rstrip("/").rpartition("/")
            if head == base and tail.startswith("{"):
                out.append(o)
        return out

    @staticmethod
    def _rows_of(payload: Any) -> list[dict]:
        if isinstance(payload, list):
            rows = payload
        elif isinstance(payload, dict):
            rows = []
            for key in ("results", "data", "items", "records", "content", "rows"):
                if isinstance(payload.get(key), list):
                    rows = payload[key]
                    break
            if not rows:
                lists = [v for v in payload.values() if isinstance(v, list)]
                if len(lists) == 1:
                    rows = lists[0]
        else:
            rows = []
        return [r for r in rows if isinstance(r, dict)]

    def bootstrap_generic(self, ops: list[Operation]) -> None:
        """Ownership discovery without hardcoded paths/identities.

        1. /me-style endpoints -> identity ids.
        2. Every parameterless GET collection, requested as each identity.
        3. Ownership = explicit owner field if present, else "the identity that lists it".
        4. Ids visible to several identities with no explicit owner are PUBLIC and removed
           from the ownership map (prevents false BOLA on shared catalogs).
        """
        before = self.client.request_count
        for iname in self.sessions.names():
            uid = getattr(self.sessions.get(iname), "user_id", None)
            if uid is not None:
                self.identity_user_ids.setdefault(iname, uid)
        self._discover_whoami(ops)
        seen_by: dict[tuple[str, Any], set[str]] = {}
        explicit: set[tuple[str, Any]] = set()

        for op in list_operations(ops):
            tail = op.path.rstrip("/").rsplit("/", 1)[-1].lower()
            if tail in self.SKIP_LIST_TAILS or tail in self.WHOAMI_TAILS:
                continue
            if self.client.request_count - before >= self.bootstrap_budget:
                break
            item_ops = self._item_ops_for(op.path, ops)
            param_names = [o.path_params[0] for o in item_ops]
            for name in self.sessions.names():
                resp = self.sessions.request(name, "GET", op.path)
                if resp.status != 200:
                    continue
                try:
                    payload = resp.json()
                except Exception:
                    continue
                for row in self._rows_of(payload):
                    # every id-like scalar of the row can address it (e.g. numeric id AND uuid)
                    oids: list[Any] = []
                    for key in param_names + list(self.ID_KEYS):
                        v = row.get(key)
                        if v is not None and isinstance(v, (int, str)) and not isinstance(v, bool) and v not in oids:
                            oids.append(v)
                    if not oids:
                        continue
                    owner = self._owner_from_body(row)
                    keys = [op.path] + [o.path for o in item_ops]
                    owners_final = owner or name
                    for oid in oids:
                        for res in keys:
                            seen_by.setdefault((res, oid), set()).add(name)
                            self._row_cache.setdefault((res, oid), row)
                            if owner:
                                explicit.add((res, oid))
                        for res in keys:
                            # first writer wins; shared ids are pruned below
                            if (res, oid) not in self.owner_by_resource_id or owner:
                                self._remember(res, oid, owners_final, row)
                    if owners_final == name:
                        self.own_bodies[name].append(row)

        for (res, oid), who in seen_by.items():
            if len(who) > 1 and (res, oid) not in explicit:
                self.public_ids.add((res, oid))
                self.owner_by_resource_id.pop((res, oid), None)
                for iname in self.own_ids:
                    if oid in self.own_ids[iname]:
                        self.own_ids[iname].remove(oid)
                    self.references.pop((iname, res, oid), None)
                if oid in self.id_pool:
                    self.id_pool.remove(oid)

        self._learn_owner_markers(seen_by)
        self._seed_self_identifying(ops)

        # No-list item endpoints (e.g. GET /profiles/{id}): probe a few ids per identity
        # and infer ownership from owner-ish fields in the body.
        self._probe_no_list_items(ops, before)
        self._reclaim_public_by_fk()

        # Alias ownership across paths that share the same resource noun
        # (/api/orders/ -> /api/users/{user_id}/orders/{order_id}/).
        self._alias_by_noun(ops)
        # Any string slot, whatever it is called, filled with each identity's own marker.
        # Kept only when the bodies differ and a cross-identity read reproduces the victim's body.
        self._probe_identity_swap(ops)

        # Bind container ids (user_id / account_id) from learned identities.
        for name, uid in self.identity_user_ids.items():
            self.identity_bindings.setdefault(name, {}).setdefault("user_id", uid)

        # Small neighbourhood for sequential-int APIs (cheap exploration).
        ints = sorted(i for i in self.id_pool if isinstance(i, int))
        if ints:
            for i in range(max(1, ints[0] - 2), ints[-1] + 4):
                if i not in self.id_pool:
                    self.id_pool.append(i)
        self.bootstrap_requests = self.client.request_count - before

    SELF_ID_PARAMS = {"username", "user_name", "login", "handle", "email", "userid", "user_id_str"}

    def _seed_self_identifying(self, ops: list[Operation]) -> None:
        """Resources addressed by the owner's own username/email (/users/{username}/...)."""
        for op in ops:
            if len(op.path_params) == 1:
                pname = op.path_params[0]
            elif not op.path_params and op.method in {"PUT", "PATCH"}:
                # owner named in the request body (PUT /profile {"username": ...})
                pname = next((n for n in op.id_like if n in op.body_params and n.lower() in self.SELF_ID_PARAMS), "")
            elif not op.path_params and op.method == "GET":
                # owner named in the query string (GET /getNote?username=...)
                pname = next((n for n in op.id_like if n in op.query_params and n.lower() in self.SELF_ID_PARAMS), "")
            else:
                continue
            if pname.lower() not in self.SELF_ID_PARAMS:
                continue
            for iname in self.sessions.names():
                ident = self.sessions.get(iname)
                if pname.lower() == "email":
                    val = ident.email or (ident.username if ident.username and "@" in ident.username else None)
                else:
                    val = ident.username
                if val:
                    ref = None
                    if op.method == "GET" and not op.path_params and self._budget_left():
                        # the owner reads their own object once: the reference body that a
                        # foreign read is later compared against
                        resp = self.sessions.request(iname, "GET", self._rendered(op, {pname: val}))
                        if resp.status == 200:
                            try:
                                ref = resp.json()
                            except Exception:
                                ref = None
                    self._remember(op.path, val, iname, ref, into_search_pool=False)

    _SWAP_SKIP = {
        "password", "pass", "pwd", "secret", "token", "otp", "code",
        "limit", "offset", "page", "q", "query", "search", "sort", "order", "format", "filter",
    }

    def _swap_slots(self, op: Operation) -> list[str]:
        """String parameters that might name an owner, excluding the ones already seeded by name."""
        if len(op.path_params) > 1:
            return []
        names: list[str] = []
        if len(op.path_params) == 1:
            names.append(op.path_params[0])
        elif op.path_params:
            return []
        else:
            names.extend(op.query_params)
            if op.method in {"PUT", "PATCH"}:
                for bname in op.body_params:
                    if op.body_types.get(bname, "string") in {"integer", "number", "boolean", "array", "object"}:
                        continue
                    names.append(bname)
        out = []
        for n in names:
            if not n or n.lower() in self.SELF_ID_PARAMS or n.lower() in self._SWAP_SKIP:
                continue
            if n not in out:
                out.append(n)
        return out[:4]

    def _swap_call(self, op: Operation, pname: str, value: str, identity: str) -> tuple[int, Any]:
        params = {pname: value}
        path = self._rendered(op, params)
        if "{" in path:
            return 400, None
        body = body_payload(op, params, generic=True) if op.method != "GET" else None
        resp = self.sessions.request(identity, op.method, path, json_body=body)
        try:
            parsed = resp.json()
        except Exception:
            parsed = None
        return resp.status, parsed

    @staticmethod
    def _canon(body: Any) -> str:
        return json.dumps(body, sort_keys=True, default=str)

    @classmethod
    def _blank_exact(cls, body: Any, marker: str) -> str:
        def walk(node: Any) -> Any:
            if isinstance(node, dict):
                return {k: walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v) for v in node]
            if node == marker:
                return "\x00"
            return node

        return cls._canon(walk(body))

    def _probe_identity_swap(self, ops: list[Operation]) -> None:
        """Owner referenced by an arbitrary string parameter (not only one named username)."""
        names = self.sessions.names()
        if len(names) < 2:
            return
        markers: dict[str, str] = {}
        for n in names:
            ident = self.sessions.get(n)
            markers[n] = ident.username or ident.email or ""
        if any(not markers[n] for n in names):
            return
        for op in ops:
            if op.method not in {"GET", "PUT", "PATCH"}:
                continue
            for pname in self._swap_slots(op):
                if not self._budget_left():
                    return
                own: dict[str, Any] = {}
                for n in names:
                    status, body = self._swap_call(op, pname, markers[n], n)
                    if 200 <= status < 300 and body is not None:
                        own[n] = body
                if len(own) < 2:
                    continue
                blobs = {n: self._canon(b) for n, b in own.items()}
                if len(set(blobs.values())) < 2:
                    continue
                # Drop parameters that only reflect the exact value we sent.
                blanked = {n: self._blank_exact(own[n], markers[n]) for n in names}
                if len(set(blanked.values())) < 2:
                    continue
                for victim in names:
                    attacker = next(n for n in names if n != victim)
                    status, body = self._swap_call(op, pname, markers[victim], attacker)
                    if not (200 <= status < 300) or body is None:
                        continue
                    named = self._owner_from_body(body)
                    same = self._canon(body) == blobs[victim]
                    if named == victim or same:
                        if pname not in op.id_like:
                            op.id_like.append(pname)
                        self._remember(op.path, markers[victim], victim, own[victim], into_search_pool=False)

    @staticmethod
    def _noun(path: str) -> str:
        parts = [x for x in path.split("/") if x and not x.startswith("{")]
        while len(parts) > 1 and parts[-1].lower() in {"all", "list", "index", "search"}:
            parts.pop()
        return parts[-1].lower() if parts else ""

    @staticmethod
    def _singular(word: str) -> str:
        w = word.lower()
        if w.endswith("ies") and len(w) > 4:
            return w[:-3] + "y"
        if w.endswith("ses") and len(w) > 4:
            return w[:-2]
        if w.endswith("s") and not w.endswith("ss") and len(w) > 3:
            return w[:-1]
        return w

    @classmethod
    def _noun_before_param(cls, path: str) -> str:
        """Collection word right before the first {param} (/vehicle/{vehicleId}/location -> vehicle)."""
        segs = [x for x in path.split("/") if x]
        for i, seg in enumerate(segs):
            if seg.startswith("{") and i > 0:
                return cls._singular(segs[i - 1])
        return ""

    def _learn_owner_markers(self, seen_by: dict[tuple[str, Any], set[str]]) -> None:
        """Learn which owner-field value belongs to which identity from rows only it can list."""
        values: dict[str, dict[str, set[Any]]] = {n: {} for n in self.sessions.names()}
        for (res, oid), who in seen_by.items():
            if len(who) != 1:
                continue
            name = next(iter(who))
            row = self.references.get((name, res, oid))
            if not isinstance(row, dict):
                continue
            for key in self.OWNER_KEYS:
                v = row.get(key)
                if isinstance(v, (int, str)):
                    values[name].setdefault(key, set()).add(v)
        names = self.sessions.names()
        for key in self.OWNER_KEYS:
            per = {n: values[n].get(key) for n in names}
            if any(v is None or len(v) != 1 for v in per.values()):
                continue
            singles = {n: next(iter(v)) for n, v in per.items()}
            if len(set(singles.values())) != len(names):
                continue  # not discriminative
            for n, val in singles.items():
                self.identity_user_ids.setdefault(n, val)
            return

    @staticmethod
    def _id_params(op: Operation) -> list[str]:
        """Object-reference parameters: path params, else id-like query params."""
        if op.path_params:
            return list(op.path_params)
        return [q for q in op.query_params if q in op.id_like]

    @staticmethod
    def _rendered(op: Operation, params: dict[str, Any]) -> str:
        """Concrete request target: path template filled + query-string id params."""
        from urllib.parse import urlencode

        path = render_path(op.path, params)
        query = {q: params[q] for q in op.query_params if q in params}
        return path + ("?" + urlencode(query) if query else "")

    def _probe_no_list_items(self, ops: list[Operation], before: int) -> None:
        item_ops = [
            o for o in ops
            if o.method == "GET" and len(self._id_params(o)) == 1
            and not any(k[0] == o.path for k in self.owner_by_resource_id)
        ]
        if not item_ops:
            return
        ints = [i for i in self.id_pool if isinstance(i, int)]
        # ids the login response / JWT reveals for each identity (user id, basket id, ...)
        revealed: list[int] = []
        for iname in self.sessions.names():
            ident = self.sessions.get(iname)
            for v in [getattr(ident, "user_id", None), *getattr(ident, "hints", {}).values()]:
                if isinstance(v, str) and v.isdigit():
                    v = int(v)
                if isinstance(v, int) and not isinstance(v, bool):
                    revealed.append(v)
        known = list(dict.fromkeys(revealed + sorted(ints)[:8]))[:12]
        tail = [i for i in range(1, 7) if i not in set(known)]
        trial = [(i, False) for i in known] + [(i, True) for i in tail]
        names = self.sessions.names()
        for op in item_ops:
            param = self._id_params(op)[0]
            misses = 0
            for oid, stoppable in trial:
                if self.client.request_count - before >= self.bootstrap_budget:
                    return
                found = False
                for i, name in enumerate(names):
                    resp = self.sessions.request(name, "GET", self._rendered(op, {param: oid}))
                    if resp.status == 404 and i == 0:
                        break
                    if resp.status != 200:
                        continue
                    try:
                        body = resp.json()
                    except Exception:
                        continue
                    owner = self._owner_from_body(body)
                    if owner:
                        self._remember(op.path, oid, owner, body)
                        found = True
                        break
                if found or not stoppable:
                    misses = 0
                else:
                    misses += 1
                    if misses >= 3:
                        break

    def _reclaim_public_by_fk(self) -> None:
        """A global list is visible to everyone, so its rows were pruned as 'public'. Rows whose
        parent reference (BasketId, order_id ...) points at a parent we learned the owner of are
        private after all: restore them with that owner."""
        for key in list(self.public_ids):
            row = self._row_cache.get(key)
            if row is None:
                continue
            owner = self._owner_from_foreign_key([row])
            if owner is None:
                continue
            res, oid = key
            self.public_ids.discard(key)
            self._remember(res, oid, owner, row)

    def _alias_by_noun(self, ops: list[Operation]) -> None:
        by_noun: dict[str, dict[Any, tuple[str, Any]]] = {}
        for (res, oid), owner in list(self.owner_by_resource_id.items()):
            ref = None
            for n in self.sessions.names():
                if (n, res, oid) in self.references:
                    ref = self.references[(n, res, oid)]
                    break
            by_noun.setdefault(self._singular(self._noun(res)), {})[oid] = (owner, ref)
        for op in ops:
            if op.method != "GET" or not op.path_params:
                continue
            if any(k[0] == op.path for k in self.owner_by_resource_id):
                continue
            candidates = [self._noun_before_param(op.path), self._singular(self._noun(op.path))]
            for noun in dict.fromkeys(c for c in candidates if c):
                for oid, (owner, ref) in by_noun.get(noun, {}).items():
                    self._remember(op.path, oid, owner, ref, into_search_pool=False)

    def _pool_for(self, op: Operation, evo: EvolutionaryEngine) -> list[Any]:
        family = [i for i in evo._owners_for(op).keys()]
        if not family:
            return []
        pool = list(family)
        ints = [i for i in family if isinstance(i, int)]
        if ints:
            for i in range(max(1, min(ints) - 2), max(ints) + 4):
                if i not in pool:
                    pool.append(i)
        return pool

    def _anon_control(self, op: Operation, path: str, body: Any) -> bool:
        """True if the same URL returns the same body with NO credentials (public resource)."""
        if op.method != "GET":
            return False
        resp = self.client.request("GET", path, identity="(anon)")
        if resp.status != 200:
            return False
        try:
            anon = resp.json()
        except Exception:
            return False
        from .oracle import similarity

        if similarity(anon, body) < 0.9:
            return False
        # A body that names one of OUR identities as owner is private data that is merely
        # exposed without credentials (broken authentication + BOLA), not a public catalog.
        if self._owner_from_body(anon) is not None:
            return False
        return True

    def _execute(self, g: Genome) -> tuple[int, Any]:
        if not self._budget_left():
            return 429, None
        op = g.operation
        path = self._rendered(op, g.params)
        if "{" in path:
            return 400, None
        body = body_payload(op, g.params, generic=self.profile == "generic")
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

    def _write_control(self, g: Genome) -> bool:
        """True if the same write on a nonexistent id is rejected (so success was meaningful)."""
        if not self._budget_left():
            return False
        op = g.operation
        params: dict[str, Any] = {}
        for n in op.id_like:
            cur = g.params.get(n)
            numeric = isinstance(cur, int) or (isinstance(cur, str) and cur.isdigit())
            params[n] = 987654321 if numeric else "bola-nonexistent-0000"
        path = self._rendered(op, params)
        if "{" in path:
            return False
        resp = self.sessions.request(g.identity, op.method, path, json_body=body_payload(op, params, generic=self.profile == "generic"))
        return resp.status >= 400

    def _victim_for(self, op: Operation, primary: Any, body: Any, attacker: str) -> str:
        victim = self.owner_by_resource_id.get((op.path, primary), "unknown")
        if victim == "unknown" and getattr(self, "_evo", None) is not None:
            # sub-resource / sibling-verb ownership (e.g. POST /basket/{id}/checkout)
            victim = self._evo._owners_for(op).get(primary, "unknown")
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
        path = self._rendered(g.operation, g.params)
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

        if self.profile == "generic" and self._budget_left():
            if self._anon_control(op, path, g.last_body):
                self.suppressed.append(
                    {
                        "reason": "public_resource (same body without credentials)",
                        "method": op.method,
                        "path_template": op.path,
                        "endpoint": path,
                        "attacker": g.identity,
                    }
                )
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
        if getattr(self.client, "read_only", False):
            fuzz_targets = [o for o in fuzz_targets if o.method in {"GET", "HEAD"}]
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
        if self.profile == "generic":
            evo.write_control = self._write_control
            evo.body_owner = self._owner_from_body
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
        if self.profile == "generic":
            self.bootstrap_generic(ops)
        else:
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
                if self.profile == "generic":
                    uid = self.identity_user_ids.get(name)
                    if uid is not None:
                        self.identity_bindings.setdefault(name, {}).setdefault("user_id", uid)
                    continue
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
            if self.profile == "generic":
                evo.write_control = self._write_control
                evo.body_owner = self._owner_from_body
            self._evo = evo
            hot_ids: list[Any] = []
            for op in self._fuzz_targets(ops):
                if not self._budget_left():
                    break
                if self.profile == "generic":
                    evo.id_pool = self._pool_for(op, evo)
                    if not evo.id_pool:
                        continue
                elif "document" in op.path or "book_title" in (op.id_like or []) or "book" in op.path:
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
            "profile": self.profile,
            "read_only": bool(getattr(self.client, "read_only", False)),
            "public_ids_pruned": len(self.public_ids),
        }

        return {
            "summary": {
                "total": len(self.findings),
                "by_severity": {"high": len(self.findings)},
                "mode": self.mode,
            },
            "resources": sorted({f["path_template"] for f in self.findings}),
            "findings": self.findings,
            "suppressed": self.suppressed,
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
