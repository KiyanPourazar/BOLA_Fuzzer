"""BOLA oracles: strict id match + soft body similarity (wrapped responses)."""

from __future__ import annotations

import json
from typing import Any


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.update(_flatten(v, key))
            else:
                out[key] = v
    elif isinstance(obj, list):
        out[prefix or "list"] = json.dumps(obj, sort_keys=True, default=str)
    else:
        out[prefix or "value"] = obj
    return out


def similarity(a: Any, b: Any) -> float:
    """Jaccard similarity over flattened key-value pairs."""
    if a is None or b is None:
        return 0.0
    fa, fb = _flatten(a), _flatten(b)
    if not fa and not fb:
        return 1.0
    sa = {f"{k}={fa[k]}" for k in fa}
    sb = {f"{k}={fb[k]}" for k in fb}
    if not sa and not sb:
        return 1.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


def extract_id(body: Any, id_field: str = "id") -> Any | None:
    if not isinstance(body, dict):
        return None
    if id_field in body:
        return body[id_field]
    data = body.get("data")
    if isinstance(data, dict) and id_field in data:
        return data[id_field]
    return None


def fitness_score(
    status: int,
    body: Any,
    *,
    requested_ids: dict[str, Any],
    owner_reference: Any | None = None,
    attacker_own_bodies: list[Any] | None = None,
) -> float:
    """
    Graded fitness for evolutionary search (black-box).
    0 = denied/error, ~1 = confirmed cross-identity leak.
    """
    if status in {401, 403, 404}:
        return 0.0
    if status >= 500:
        return 0.05
    if status != 200:
        return 0.1
    if body is None:
        return 0.15

    # Strict AuthProbe-style match on any requested id value appearing as object id
    eid = extract_id(body, "id")
    for val in requested_ids.values():
        if eid is not None and eid == val:
            return 1.0
        # body field echo (invoice order_id)
        if isinstance(body, dict) and body.get("order_id") == val:
            return 0.95

    if owner_reference is not None:
        sim = similarity(body, owner_reference)
        if sim >= 0.75:
            return 0.9 + 0.1 * sim
        if sim >= 0.4:
            return 0.55 + 0.3 * sim

    # Substantial JSON that is NOT identical to attacker's own objects → suspicious
    if isinstance(body, (dict, list)) and body:
        if attacker_own_bodies:
            own_sims = [similarity(body, own) for own in attacker_own_bodies]
            if own_sims and max(own_sims) >= 0.9:
                return 0.25  # likely own object
        return 0.45

    return 0.2


def is_confirmed_leak(
    status: int,
    body: Any,
    *,
    requested_ids: dict[str, Any],
    owner_reference: Any | None = None,
    min_similarity: float = 0.75,
) -> bool:
    if status != 200:
        return False
    eid = extract_id(body, "id")
    for val in requested_ids.values():
        if eid is not None and eid == val:
            return True
        if isinstance(body, dict) and body.get("order_id") == val:
            return True
    if owner_reference is not None and similarity(body, owner_reference) >= min_similarity:
        return True
    # Wrapped shipment: data.owner points to someone else & tracking present
    if isinstance(body, dict) and isinstance(body.get("data"), dict):
        data = body["data"]
        if "tracking_code" in data and "owner" in data:
            # caller-agnostic confirmation when we know victim owner id
            victim_owners = [
                v
                for k, v in requested_ids.items()
                if "owner" in k or k.endswith("victim_owner")
            ]
            if victim_owners and data.get("owner") in victim_owners:
                return True
            # if reference matched loosely already handled; else require high sim
    return False
