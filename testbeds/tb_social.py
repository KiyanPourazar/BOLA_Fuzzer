"""TB-social: wrapped DM messages without echoed id; list exists."""

from __future__ import annotations

from fastapi import Depends, HTTPException

from .common import Store, make_app


def seed(store: Store) -> None:
    store.data["dms"] = {
        1: {"id": 1, "owner": "alice", "owner_id": 1, "text": "alice dm 1", "peer": "bob"},
        2: {"id": 2, "owner": "alice", "owner_id": 1, "text": "alice dm 2", "peer": "bob"},
        3: {"id": 3, "owner": "bob", "owner_id": 2, "text": "bob dm 1", "peer": "alice"},
        4: {"id": 4, "owner": "bob", "owner_id": 2, "text": "bob dm 2", "peer": "alice"},
    }


app, store = make_app("tb-social", seed)
user_dep = app.state.current_user


@app.get("/api/dms/")
def list_dms(user: str = Depends(user_dep)):
    return [{"id": d["id"], "peer": d["peer"]} for d in store.data["dms"].values() if d["owner"] == user]


@app.get("/api/dms/{id}/")
def get_dm(id: int, user: str = Depends(user_dep)):
    # VULNERABLE wrapped body, no id field (AuthProbe-hard)
    d = store.data["dms"].get(id)
    if not d:
        raise HTTPException(status_code=404)
    return {
        "status": "ok",
        "data": {"text": d["text"], "peer": d["peer"], "owner": d["owner_id"]},
    }


@app.get("/api/v2/dms/{id}/")
def get_dm_secure(id: int, user: str = Depends(user_dep)):
    d = store.data["dms"].get(id)
    if not d or d["owner"] != user:
        raise HTTPException(status_code=404)
    return {"id": d["id"], "owner": d["owner_id"], "text": d["text"], "peer": d["peer"]}
