"""shop-hard: sparse large integer IDs so blind search is non-trivial.

Env:
  HARD_N          total tickets (default 500; try 1000/5000 in full runs)
  HARD_ID_MAX     id universe upper bound (default 100000)
  HARD_SEED       RNG seed for reproducible reseeds (default 0)
"""

from __future__ import annotations

import os
import random

from fastapi import Depends, HTTPException
from pydantic import BaseModel

from .common import Store, make_app, uid


def _cfg() -> tuple[int, int, int]:
    n = int(os.environ.get("HARD_N", "500"))
    id_max = int(os.environ.get("HARD_ID_MAX", "100000"))
    seed = int(os.environ.get("HARD_SEED", "0"))
    return n, id_max, seed


def seed(store: Store) -> None:
    n, id_max, seed_i = _cfg()
    rng = random.Random(seed_i)
    # Unique sparse ids in 1..id_max
    ids = rng.sample(range(1, id_max + 1), n)
    tickets = {}
    secrets = {}
    half = n // 2
    for i, tid in enumerate(ids):
        owner = "alice" if i < half else "bob"
        tickets[tid] = {
            "id": tid,
            "owner": uid(owner),
            "owner_name": owner,
            "title": f"t-{tid}",
            "body": f"secret-{owner}-{tid}",
        }
    # No-list secrets: 4 objects (2 each), also sparse
    secret_ids = rng.sample([x for x in range(1, id_max + 1) if x not in tickets], 4)
    for i, sid in enumerate(secret_ids):
        owner = "alice" if i < 2 else "bob"
        secrets[sid] = {
            "id": sid,
            "owner": uid(owner),
            "owner_name": owner,
            "note": f"vault-{owner}-{sid}",
        }
    store.data["tickets"] = tickets
    store.data["secrets"] = secrets
    store.data["meta"] = {
        "n": n,
        "id_max": id_max,
        "seed": seed_i,
        "alice_tickets": half,
        "bob_tickets": n - half,
    }


app, store = make_app("tb-hard", seed)
user_dep = app.state.current_user


class TicketPatch(BaseModel):
    title: str


@app.get("/api/meta/")
def meta(user: str = Depends(user_dep)):
    return store.data["meta"]


@app.get("/api/tickets/")
def list_tickets(user: str = Depends(user_dep)):
    return [
        {"id": t["id"], "owner": t["owner"], "title": t["title"]}
        for t in store.data["tickets"].values()
        if t["owner_name"] == user
    ]


@app.get("/api/tickets/{id}/")
def get_ticket(id: int, user: str = Depends(user_dep)):
    # VULNERABLE BOLA
    t = store.data["tickets"].get(id)
    if not t:
        raise HTTPException(status_code=404)
    return {
        "id": t["id"],
        "owner": t["owner"],
        "title": t["title"],
        "body": t["body"],
    }


@app.patch("/api/tickets/{id}/")
def patch_ticket(id: int, body: TicketPatch, user: str = Depends(user_dep)):
    # VULNERABLE write
    t = store.data["tickets"].get(id)
    if not t:
        raise HTTPException(status_code=404)
    t["title"] = body.title
    return {"id": t["id"], "owner": t["owner"], "title": t["title"]}


@app.get("/api/v2/tickets/{id}/")
def get_ticket_secure(id: int, user: str = Depends(user_dep)):
    t = store.data["tickets"].get(id)
    if not t or t["owner_name"] != user:
        raise HTTPException(status_code=404)
    return {"id": t["id"], "owner": t["owner"], "title": t["title"], "body": t["body"]}


@app.get("/api/secrets/{id}/")
def get_secret(id: int, user: str = Depends(user_dep)):
    # VULNERABLE + no list
    s = store.data["secrets"].get(id)
    if not s:
        raise HTTPException(status_code=404)
    return {"id": s["id"], "owner": s["owner"], "note": s["note"]}


@app.get("/api/vault/{id}/")
def get_vault_secure(id: int, user: str = Depends(user_dep)):
    s = store.data["secrets"].get(id)
    if not s or s["owner_name"] != user:
        raise HTTPException(status_code=403)
    return {"id": s["id"], "owner": s["owner"], "note": s["note"]}
