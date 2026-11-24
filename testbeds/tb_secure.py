"""TB-secure: negative-control API — all object access is ownership-checked."""

from __future__ import annotations

from fastapi import Depends, HTTPException

from .common import Store, make_app


def seed(store: Store) -> None:
    store.data["items"] = {
        1: {"id": 1, "owner": "alice", "owner_id": 1, "label": "a1"},
        2: {"id": 2, "owner": "alice", "owner_id": 1, "label": "a2"},
        3: {"id": 3, "owner": "bob", "owner_id": 2, "label": "b1"},
        4: {"id": 4, "owner": "bob", "owner_id": 2, "label": "b2"},
    }


app, store = make_app("tb-secure", seed)
user_dep = app.state.current_user


@app.get("/api/items/")
def list_items(user: str = Depends(user_dep)):
    return [i for i in store.data["items"].values() if i["owner"] == user]


@app.get("/api/items/{id}/")
def get_item(id: int, user: str = Depends(user_dep)):
    item = store.data["items"].get(id)
    if not item or item["owner"] != user:
        raise HTTPException(status_code=404)
    return item


@app.patch("/api/items/{id}/")
def patch_item(id: int, payload: dict, user: str = Depends(user_dep)):
    item = store.data["items"].get(id)
    if not item or item["owner"] != user:
        raise HTTPException(status_code=404)
    if "label" in payload:
        item["label"] = payload["label"]
    return item
