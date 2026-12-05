"""Simple evolutionary search over identity × id-like parameters."""

from __future__ import annotations

import random
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Callable

from .openapi_parser import Operation
from .oracle import fitness_score, is_confirmed_leak

# Path params that must usually belong to the attacker (container / tenant scope)
CONTAINER_PARAMS = frozenset({"user_id", "account_id", "org_id", "tenant_id"})


@dataclass
class Genome:
    operation: Operation
    identity: str  # sender (attacker)
    params: dict[str, Any] = field(default_factory=dict)
    fitness: float = 0.0
    last_status: int | None = None
    last_body: Any = None
    confirmed: bool = False

    def clone(self) -> "Genome":
        g = Genome(
            operation=self.operation,
            identity=self.identity,
            params=dict(self.params),
            fitness=self.fitness,
            last_status=self.last_status,
            last_body=deepcopy(self.last_body),
            confirmed=self.confirmed,
        )
        return g


def render_path(template: str, params: dict[str, Any]) -> str:
    path = template
    for name, value in params.items():
        path = path.replace("{" + name + "}", str(value))
    return path


def _typed_default(name: str, typ: str) -> Any:
    low = name.lower()
    if "password" in low or low in {"pass", "pwd", "secret"}:
        return "Fuzzed#12345"
    if "email" in low:
        return "fuzz@example.com"
    if "phone" in low or "mobile" in low:
        # A word like "fuzzed" is rejected by apps that store a real phone number (DVRA).
        return "+15555550100"
    if typ in {"integer", "number"}:
        return 1
    if typ == "boolean":
        return False
    if typ == "array":
        return []
    if typ == "object":
        return {}
    return "fuzzed"


def body_payload(op: Operation, params: dict[str, Any], *, generic: bool = False) -> dict[str, Any] | None:
    if op.method == "GET":
        return None
    body: dict[str, Any] = {}
    if generic:
        # Real-world specs: fill every declared property with a type-correct value, then let
        # genome params override id-like ones.
        for name in op.body_params:
            body[name] = params[name] if name in params else _typed_default(name, op.body_types.get(name, "string"))
        return body or ({} if op.method in {"POST", "PUT", "PATCH"} else None)
    for name in op.body_params:
        if name in params:
            body[name] = params[name]
        elif name in {"title", "name", "label", "memo", "note", "text", "body"}:
            body[name] = "fuzzed"
        elif name in {"amount", "total"}:
            body[name] = "1.00"
        elif name.endswith("_id") or name in {"id", "pk", "order_id", "project_id"}:
            # id-like body fields come from genome params when present
            if "id" in params:
                body[name] = params["id"]
            elif name in params:
                body[name] = params[name]
        elif name == "shipping_address":
            body[name] = "x"
        elif name == "item":
            body[name] = "fuzzed"
    if op.method in {"PUT", "PATCH"} and not body:
        body = {"item": "fuzzed", "amount": "1.00", "shipping_address": "x", "title": "fuzzed", "body": "fuzzed", "note": "fuzzed"}
    return body or None


class EvolutionaryEngine:
    def __init__(
        self,
        *,
        identities: list[str],
        id_pool: list[Any],
        owner_by_resource_id: dict[tuple[str, Any], str],
        references: dict[tuple[str, str, Any], Any],
        own_bodies: dict[str, list[Any]],
        identity_user_ids: dict[str, Any],
        rng: random.Random | None = None,
        smart_seeds: bool = True,
        identity_bindings: dict[str, dict[str, Any]] | None = None,
        own_ids: dict[str, list[Any]] | None = None,
        universe_pool: list[Any] | None = None,
        blind_pool: bool = False,
        id_universe_max: int | None = None,
    ):
        self.identities = identities
        self.id_pool = list(id_pool) or [1, 2, 3, 4, 5, 6]
        self.owner_by_resource_id = owner_by_resource_id
        self.references = references
        self.own_bodies = own_bodies
        self.identity_user_ids = identity_user_ids
        self.identity_bindings = identity_bindings or {}
        self.rng = rng or random.Random(42)
        self.smart_seeds = smart_seeds and not blind_pool
        self.own_ids = own_ids or {}
        self.universe_pool = list(universe_pool or [])
        self.priority_ids: list[Any] = []
        self.write_control: Callable[[Genome], bool] | None = None
        self.body_owner: Callable[[Any], str | None] | None = None
        self.blind_pool = blind_pool
        self.id_universe_max = id_universe_max

    def _sample_id(self, identity: str) -> Any:
        """Pick an object id for this attacker without leaking foreign listed IDs when blind."""
        if self.blind_pool:
            own = [i for i in (self.own_ids.get(identity) or []) if isinstance(i, int)]
            r = self.rng.random()
            # Reuse IDs that already leaked on another method/endpoint (evo cross-op)
            if r < 0.35 and self.priority_ids:
                return self.rng.choice(self.priority_ids)
            # Rare own-id probes (oracle calibration); explore the universe otherwise
            if r < 0.4 and own:
                return self.rng.choice(own)
            if r < 0.55 and self.universe_pool:
                return self.rng.choice(self.universe_pool)
            if self.id_universe_max:
                return self.rng.randint(1, self.id_universe_max)
            pool = [i for i in self.universe_pool if isinstance(i, int)] or own or self.id_pool
            return self.rng.choice(pool)
        return self.rng.choice(self.id_pool)

    def _bind_param(self, identity: str, name: str, fallback: Any) -> Any:
        if name in CONTAINER_PARAMS:
            bound = (self.identity_bindings.get(identity) or {}).get(name)
            if bound is not None:
                return bound
            if name == "user_id" and identity in self.identity_user_ids:
                return self.identity_user_ids[identity]
        return fallback

    def _owners_for(self, op: Operation) -> dict[Any, str]:
        """Ownership map for this operation's resource family."""
        out: dict[Any, str] = {}
        # Match keys whose resource path shares the same prefix family
        family = op.path
        for (res, oid), owner in self.owner_by_resource_id.items():
            if res == family or res.rstrip("/") == family.rstrip("/"):
                out[oid] = owner
            # list path ownership also applies to item path with same collection
            elif op.list_path and res == op.list_path:
                out[oid] = owner
            elif "{id}" in family and res.endswith("/{id}/") and res.split("/{id}")[0] == family.split("/{id}")[0]:
                out[oid] = owner
            # action sub-resource inherits the parent object's owner
            # (/rest/basket/{id}/checkout <- /rest/basket/{id})
            elif res.rstrip("/").endswith("}") and family.startswith(res.rstrip("/") + "/"):
                out[oid] = owner
        # Fallback: for invoices use orders ownership
        if not out and "invoice" in op.path:
            for (res, oid), owner in self.owner_by_resource_id.items():
                if "orders" in res and "{id}" in res:
                    out[oid] = owner
        # Nested transfer/project: reuse ownership learned on sibling item paths
        if not out:
            for (res, oid), owner in self.owner_by_resource_id.items():
                if "transfer" in op.path and "transfer" in res and "{id}" in res:
                    out[oid] = owner
                if "project" in op.path and "project" in res:
                    out[oid] = owner
                if "note" in op.path and "note" in res:
                    out[oid] = owner
                if "record" in op.path and "record" in res:
                    out[oid] = owner
                if "file" in op.path and "file" in res:
                    out[oid] = owner
                if "dm" in op.path and "dm" in res:
                    out[oid] = owner
        return out

    def seed_population(self, op: Operation, size: int = 12) -> list[Genome]:
        pop: list[Genome] = []
        owner_by_id = self._owners_for(op)
        # Smart seeds first: attacker × foreign object ids (core BOLA pattern)
        if self.smart_seeds:
            for attacker in self.identities:
                foreign = [(i, o) for i, o in owner_by_id.items() if o != attacker]
                foreign_sorted = sorted(
                    foreign,
                    key=lambda t: (0 if isinstance(t[0], int) else 1, str(t[0])),
                )[:8]
                for obj_id, _owner in foreign_sorted:
                    params: dict[str, Any] = {}
                    for name in op.id_like:
                        params[name] = self._bind_param(attacker, name, obj_id)
                    pop.append(Genome(operation=op, identity=attacker, params=params))
        elif self.blind_pool:
            # Sparse space: random draws from universe (neighborhood of own IDs is useless)
            for attacker in self.identities:
                for _ in range(max(2, size // max(1, len(self.identities)))):
                    oid = self._sample_id(attacker)
                    params = {}
                    for name in op.id_like:
                        params[name] = self._bind_param(attacker, name, oid)
                    pop.append(Genome(operation=op, identity=attacker, params=params))
        else:
            # Blind but structured: walk neighborhood of each identity's own ids
            for attacker in self.identities:
                own_ids = [i for i, o in owner_by_id.items() if o == attacker and isinstance(i, int)]
                bases = own_ids[:3] or [1]
                for base in bases:
                    for delta in (-5, -2, -1, 1, 2, 5, 10, 20):
                        oid = max(1, int(base) + delta)
                        params = {}
                        for name in op.id_like:
                            params[name] = self._bind_param(attacker, name, oid)
                        pop.append(Genome(operation=op, identity=attacker, params=params))
        # Fill with random genomes
        while len(pop) < size:
            ident = self.rng.choice(self.identities)
            params = {}
            for name in op.id_like:
                params[name] = self._bind_param(ident, name, self._sample_id(ident))
            pop.append(Genome(operation=op, identity=ident, params=params))
        return pop[:size]

    def mutate(self, g: Genome) -> Genome:
        child = g.clone()
        child.confirmed = False
        child.fitness = 0.0
        op = child.operation
        choice = self.rng.random()
        if choice < 0.25 and len(self.identities) > 1:
            child.identity = self.rng.choice([i for i in self.identities if i != child.identity] or self.identities)
            for name in list(child.params):
                if name in CONTAINER_PARAMS:
                    child.params[name] = self._bind_param(child.identity, name, child.params[name])
        elif self.blind_pool and choice < 0.85 and child.params:
            # Large jumps dominate in sparse ID spaces
            key = self.rng.choice(list(child.params.keys()))
            if key in CONTAINER_PARAMS:
                child.params[key] = self._bind_param(child.identity, key, child.params[key])
            else:
                child.params[key] = self._sample_id(child.identity)
        elif choice < 0.7 and child.params:
            key = self.rng.choice(list(child.params.keys()))
            base = child.params[key]
            if isinstance(base, int) or (isinstance(base, str) and str(base).isdigit()):
                n = int(base)
                child.params[key] = max(1, n + self.rng.choice([-3, -2, -1, 1, 2, 3]))
            else:
                child.params[key] = self._sample_id(child.identity)
        else:
            if op.id_like:
                key = self.rng.choice(op.id_like)
                child.params[key] = self._sample_id(child.identity)
        return child

    def evaluate(
        self,
        g: Genome,
        execute: Callable[[Genome], tuple[int, Any]],
    ) -> float:
        status, body = execute(g)
        g.last_status = status
        g.last_body = body

        # pick owner reference if we know the primary object id
        primary = None
        for key in ("id", "order_id", "pk", "receipt_id", "shipment_id", "book_title", "title"):
            if key in g.params:
                primary = g.params[key]
                break
        if primary is None and g.params:
            primary = next(iter(g.params.values()))

        owner_by_id = self._owners_for(g.operation)
        owner = owner_by_id.get(primary)
        ref = None
        if owner and primary is not None:
            ref = self.references.get((owner, g.operation.path, primary))
            if ref is None:
                for (o, pth, i), val in self.references.items():
                    if i == primary and o != g.identity and (
                        pth == g.operation.path or pth.rstrip("/") == g.operation.list_path
                    ):
                        ref = val
                        owner = o
                        break

        req = dict(g.params)
        if owner and owner != g.identity:
            req["victim_owner"] = self.identity_user_ids.get(owner, owner)

        score = fitness_score(
            status,
            body,
            requested_ids=req,
            owner_reference=ref,
            attacker_own_bodies=self.own_bodies.get(g.identity, []),
        )
        if owner == g.identity:
            score = min(score, 0.3)

        g.fitness = score
        g.confirmed = bool(
            owner
            and owner != g.identity
            and is_confirmed_leak(
                status,
                body,
                requested_ids=req,
                owner_reference=ref,
            )
        )
        if not g.confirmed and score >= 0.85 and owner and owner != g.identity and status == 200:
            g.confirmed = True

        my_uid = self.identity_user_ids.get(g.identity)
        body_owner = None
        if isinstance(body, dict):
            body_owner = body.get("owner")
            if body_owner is None and isinstance(body.get("data"), dict):
                body_owner = body["data"].get("owner")
        # Own-object guards (numeric uid or username string)
        owns_body = body_owner is not None and (
            body_owner == my_uid or body_owner == g.identity
        )
        if owns_body:
            g.confirmed = False
            # In blind sparse search, own hits must not dominate elites over exploration
            g.fitness = 0.0 if self.blind_pool else min(g.fitness, 0.3)
        elif (
            not g.confirmed
            and status == 200
            and body_owner is not None
            and not owns_body
        ):
            # Foreign owner field (int uid or other username)
            foreign = False
            if isinstance(body_owner, int) and my_uid is not None and body_owner != my_uid:
                foreign = True
            if isinstance(body_owner, str) and body_owner in self.identities and body_owner != g.identity:
                foreign = True
            if foreign:
                g.confirmed = True
                g.fitness = max(g.fitness, 0.95)
        # Invoice-like: issued_to is victim username
        if (
            not g.confirmed
            and status == 200
            and isinstance(body, dict)
            and "issued_to" in body
            and body.get("issued_to") in self.identities
            and body.get("issued_to") != g.identity
        ):
            g.confirmed = True
            g.fitness = max(g.fitness, 0.95)
        # Real APIs often wrap or omit the object id, but name the owner in the payload
        # (e.g. {"order": {"user": {"email": ...}}}). If a successful response names ANOTHER
        # identity of ours as its owner, the attacker read a foreign object.
        if (
            not g.confirmed
            and self.body_owner is not None
            and status == 200
            and g.operation.method == "GET"
        ):
            named = self.body_owner(body)
            if named is not None and named != g.identity:
                g.confirmed = True
                g.fitness = max(g.fitness, 0.9)
        # State-changing ops rarely echo the object. Differential write oracle: the attacker
        # succeeded on a victim-owned id while the SAME request on a nonexistent id is rejected,
        # i.e. the server really resolved (and mutated) the victim's object.
        if (
            not g.confirmed
            and self.write_control is not None
            and g.operation.method in {"POST", "PUT", "PATCH"}
            and owner
            and owner != g.identity
            and status in {200, 201, 202, 204}
        ):
            if self.write_control(g):
                g.confirmed = True
                g.fitness = max(g.fitness, 0.9)
        return g.fitness

    def evolve(
        self,
        op: Operation,
        execute: Callable[[Genome], tuple[int, Any]],
        *,
        generations: int = 6,
        pop_size: int = 16,
        mode: str = "evo",
        stop_when: Callable[[], bool] | None = None,
        early_stop_on_confirm: bool = True,
    ) -> list[Genome]:
        """
        Modes (ablation):
          - evo: smart seeds + fitness-guided mutation (default)
          - seed_only: evaluate smart/random seed population once, no evolution
          - random: random genomes each generation, ignore fitness when selecting parents
        """
        confirmed: list[Genome] = []

        def _stop() -> bool:
            return bool(stop_when and stop_when())

        if mode == "seed_only":
            pop = self.seed_population(op, size=pop_size)
            for g in pop:
                if _stop():
                    break
                self.evaluate(g, execute)
                if g.confirmed:
                    confirmed.append(g.clone())
                    if early_stop_on_confirm:
                        break
            return _unique_genomes(confirmed)

        if mode == "random":
            def random_genome() -> Genome:
                ident = self.rng.choice(self.identities)
                params: dict[str, Any] = {}
                for n in op.id_like:
                    params[n] = self._bind_param(ident, n, self._sample_id(ident))
                return Genome(operation=op, identity=ident, params=params)

            pop = [random_genome() for _ in range(pop_size)]
            for _ in range(generations):
                if _stop():
                    break
                for g in pop:
                    if _stop():
                        break
                    self.evaluate(g, execute)
                    if g.confirmed:
                        confirmed.append(g.clone())
                        if early_stop_on_confirm:
                            return _unique_genomes(confirmed)
                pop = [random_genome() for _ in range(pop_size)]
            return _unique_genomes(confirmed)

        # default: evo — stop this op after first confirm, move budget to next endpoint
        pop = self.seed_population(op, size=pop_size)
        for _ in range(generations):
            if _stop():
                break
            for g in pop:
                if _stop():
                    break
                self.evaluate(g, execute)
                if g.confirmed:
                    confirmed.append(g.clone())
                    # Keep successful id for cross-op transfer
                    oid = g.params.get("id")
                    if oid is not None and oid not in self.priority_ids:
                        self.priority_ids.append(oid)
                    if early_stop_on_confirm:
                        return _unique_genomes(confirmed)
            pop.sort(key=lambda x: x.fitness, reverse=True)
            elites = pop[: max(2, pop_size // 4)]
            next_pop = [e.clone() for e in elites]
            while len(next_pop) < pop_size:
                parent = self.rng.choice(elites)
                next_pop.append(self.mutate(parent))
            pop = next_pop
        for g in pop:
            if _stop():
                break
            if g.last_status is None:
                self.evaluate(g, execute)
                if g.confirmed:
                    confirmed.append(g.clone())
        return _unique_genomes(confirmed)


def _unique_genomes(confirmed: list[Genome]) -> list[Genome]:
    uniq: dict[str, Genome] = {}
    for g in confirmed:
        key = f"{g.identity}|{render_path(g.operation.path, g.params)}|{g.operation.method}"
        uniq[key] = g
    return list(uniq.values())
