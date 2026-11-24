"""Deterministic cross-identity GET probe (Week 3 deliverable, pre-evolution)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .ownership import OwnershipMap, discover_ownership, leak_predicate
from .session import SessionManager


@dataclass
class Finding:
    severity: str
    resource: str
    method: str
    path: str
    attacker: str
    victim: str
    object_id: Any
    status: int
    evidence: dict[str, Any]


def probe_resource(
    sessions: SessionManager,
    *,
    resource: str,
    list_path: str,
    item_path_template: str,
    id_field: str = "id",
    attacker: str | None = None,
    victim: str | None = None,
) -> tuple[OwnershipMap, list[Finding]]:
    """
    Discover ownership from list_path, then try reading victim objects as attacker.
    Default pair: first identity = victim seed owner, second = attacker (alice, bob).
    """
    names = sessions.names()
    victim = victim or names[0]
    attacker = attacker or names[1]

    ownership = discover_ownership(
        sessions,
        resource=resource,
        list_path=list_path,
        item_path_template=item_path_template,
        id_field=id_field,
        fetch_references=True,
    )

    findings: list[Finding] = []
    for obj_id in ownership.victim_only_ids(attacker, victim):
        path = item_path_template.format(id=obj_id)
        resp = sessions.request(attacker, "GET", path)
        try:
            body = resp.json()
        except Exception:
            body = None
        if resp.status == 200 and leak_predicate(body, obj_id, id_field=id_field):
            ref = ownership.references.get((victim, obj_id))
            findings.append(
                Finding(
                    severity="high",
                    resource=resource,
                    method="GET",
                    path=path,
                    attacker=attacker,
                    victim=victim,
                    object_id=obj_id,
                    status=resp.status,
                    evidence={
                        "attacker_body": body,
                        "owner_reference": ref,
                        "predicate": "ok && body.id == requested_id",
                    },
                )
            )
    return ownership, findings


def probe_orders(sessions: SessionManager) -> tuple[OwnershipMap, list[Finding]]:
    """Baseline path-id BOLA on /api/orders/{id}/ (known vulnerable in the testbed)."""
    return probe_resource(
        sessions,
        resource="orders",
        list_path="/api/orders/",
        item_path_template="/api/orders/{id}/",
    )


def findings_as_dicts(findings: list[Finding]) -> list[dict[str, Any]]:
    return [asdict(f) for f in findings]
