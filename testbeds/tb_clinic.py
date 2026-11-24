"""TB-clinic: medical records — mixed GET/PATCH BOLA + secure twin."""

from __future__ import annotations

from fastapi import Depends, HTTPException
from pydantic import BaseModel

from .common import Store, make_app


def seed(store: Store) -> None:
    store.data["records"] = {
        1: {"id": 1, "owner": "alice", "owner_id": 1, "diagnosis": "migraine", "note": "private-a1"},
        2: {"id": 2, "owner": "alice", "owner_id": 1, "diagnosis": "allergy", "note": "private-a2"},
        3: {"id": 3, "owner": "bob", "owner_id": 2, "diagnosis": "flu", "note": "private-b1"},
        4: {"id": 4, "owner": "bob", "owner_id": 2, "diagnosis": "sprain", "note": "private-b2"},
    }


app, store = make_app("tb-clinic", seed)
user_dep = app.state.current_user


class RecordPatch(BaseModel):
    note: str


@app.get("/api/records/")
def list_records(user: str = Depends(user_dep)):
    return [
        {"id": r["id"], "owner": r["owner_id"], "diagnosis": r["diagnosis"]}
        for r in store.data["records"].values()
        if r["owner"] == user
    ]


@app.get("/api/records/{id}/")
def get_record(id: int, user: str = Depends(user_dep)):
    r = store.data["records"].get(id)
    if not r:
        raise HTTPException(status_code=404)
    return {"id": r["id"], "owner": r["owner_id"], "diagnosis": r["diagnosis"], "note": r["note"]}


@app.patch("/api/records/{id}/")
def patch_record(id: int, body: RecordPatch, user: str = Depends(user_dep)):
    r = store.data["records"].get(id)
    if not r:
        raise HTTPException(status_code=404)
    r["note"] = body.note
    return {"id": r["id"], "owner": r["owner_id"], "note": r["note"]}


@app.get("/api/v2/records/{id}/")
def get_record_secure(id: int, user: str = Depends(user_dep)):
    r = store.data["records"].get(id)
    if not r or r["owner"] != user:
        raise HTTPException(status_code=404)
    return {
        "id": r["id"],
        "owner": r["owner_id"],
        "diagnosis": r["diagnosis"],
        "note": r["note"],
    }
