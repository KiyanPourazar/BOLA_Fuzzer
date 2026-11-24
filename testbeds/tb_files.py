"""TB-files: no list endpoint; sequential file ids (AuthProbe-hard)."""

from __future__ import annotations

from fastapi import Depends, HTTPException

from .common import Store, make_app


def seed(store: Store) -> None:
    store.data["files"] = {
        1: {"id": 1, "owner": "alice", "owner_id": 1, "name": "a-cv.pdf", "secret": "alice-cv"},
        2: {"id": 2, "owner": "alice", "owner_id": 1, "name": "a-pass.pdf", "secret": "alice-pass"},
        3: {"id": 3, "owner": "bob", "owner_id": 2, "name": "b-cv.pdf", "secret": "bob-cv"},
        4: {"id": 4, "owner": "bob", "owner_id": 2, "name": "b-tax.pdf", "secret": "bob-tax"},
    }


app, store = make_app("tb-files", seed)
user_dep = app.state.current_user


@app.get("/api/files/{id}/")
def get_file(id: int, user: str = Depends(user_dep)):
    # VULNERABLE + no collection endpoint
    f = store.data["files"].get(id)
    if not f:
        raise HTTPException(status_code=404)
    # expose numeric owner for black-box oracles
    return {
        "id": f["id"],
        "owner": f["owner_id"],
        "name": f["name"],
        "secret": f["secret"],
    }


@app.get("/api/vault/{id}/")
def get_vault_secure(id: int, user: str = Depends(user_dep)):
    f = store.data["files"].get(id)
    if not f or f["owner"] != user:
        raise HTTPException(status_code=403)
    return {"id": f["id"], "owner": f["owner_id"], "name": f["name"]}
