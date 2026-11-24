"""Ownership discovery (AuthProbe-style ground truth from list endpoints)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .session import SessionManager


def _extract_ids(payload: Any, id_field: str = "id") -> list[Any]:
    if payload is None:
        return []
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict):
        # DRF pagination or wrapped list
        for key in ("results", "data", "items"):
            if isinstance(payload.get(key), list):
                rows = payload[key]
                break
        else:
            rows = [payload]
    else:
        return []

    ids: list[Any] = []
    for row in rows:
        if isinstance(row, dict) and id_field in row:
            ids.append(row[id_field])
        elif isinstance(row, (int, str)):
            ids.append(row)
    return ids


@dataclass
class OwnershipMap:
    """Per-identity owned object ids for one resource type."""

    resource: str
    list_path: str
    item_path_template: str  # e.g. /api/orders/{id}/
    id_field: str = "id"
    owned: dict[str, list[Any]] = field(default_factory=dict)
    references: dict[tuple[str, Any], Any] = field(default_factory=dict)

    def ids_for(self, identity: str) -> list[Any]:
        return list(self.owned.get(identity, []))

    def victim_only_ids(self, attacker: str, victim: str) -> list[Any]:
        a = set(self.ids_for(attacker))
        return [i for i in self.ids_for(victim) if i not in a]


def discover_ownership(
    sessions: SessionManager,
    *,
    resource: str,
    list_path: str,
    item_path_template: str,
    id_field: str = "id",
    fetch_references: bool = True,
) -> OwnershipMap:
    """Call each identity's list endpoint, then fetch owner ground-truth views."""
    om = OwnershipMap(
        resource=resource,
        list_path=list_path,
        item_path_template=item_path_template,
        id_field=id_field,
    )
    for name in sessions.names():
        resp = sessions.request(name, "GET", list_path)
        if resp.status != 200:
            om.owned[name] = []
            continue
        om.owned[name] = _extract_ids(resp.json(), id_field=id_field)

    if fetch_references:
        for name in sessions.names():
            for obj_id in om.ids_for(name):
                path = item_path_template.format(id=obj_id)
                resp = sessions.request(name, "GET", path)
                if resp.status == 200:
                    try:
                        om.references[(name, obj_id)] = resp.json()
                    except Exception:
                        om.references[(name, obj_id)] = resp.text()
    return om


def leak_predicate(response_json: Any, requested_id: Any, id_field: str = "id") -> bool:
    """AuthProbe-style: success body is an object whose id equals the requested id."""
    if not isinstance(response_json, dict):
        return False
    # unwrap common wrappers (scenario C later will need softer matching)
    body = response_json
    if "data" in response_json and isinstance(response_json["data"], dict):
        body = response_json["data"]
    return body.get(id_field) == requested_id
