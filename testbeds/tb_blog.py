"""TB-blog: notes with missing ownership on item GET; secure list."""

from __future__ import annotations

from fastapi import Depends, HTTPException
from pydantic import BaseModel

from .common import Store, make_app, uid


def seed(store: Store) -> None:
    store.data["notes"] = {
        1: {"id": 1, "owner": "alice", "owner_id": 1, "title": "A1", "body": "alice secret 1"},
        2: {"id": 2, "owner": "alice", "owner_id": 1, "title": "A2", "body": "alice secret 2"},
        3: {"id": 3, "owner": "bob", "owner_id": 2, "title": "B1", "body": "bob secret 1"},
        4: {"id": 4, "owner": "bob", "owner_id": 2, "title": "B2", "body": "bob secret 2"},
    }


app, store = make_app("tb-blog", seed)
user_dep = app.state.current_user


class NoteIn(BaseModel):
    title: str
    body: str


@app.get("/api/notes/")
def list_notes(user: str = Depends(user_dep)):
    return [n for n in store.data["notes"].values() if n["owner"] == user]


@app.get("/api/notes/{id}/")
def get_note(id: int, user: str = Depends(user_dep)):
    # VULNERABLE: no ownership check
    note = store.data["notes"].get(id)
    if not note:
        raise HTTPException(status_code=404)
    return {
        "id": note["id"],
        "owner": note["owner_id"],
        "title": note["title"],
        "body": note["body"],
    }


@app.put("/api/notes/{id}/")
def put_note(id: int, body: NoteIn, user: str = Depends(user_dep)):
    # VULNERABLE write
    note = store.data["notes"].get(id)
    if not note:
        raise HTTPException(status_code=404)
    note["title"] = body.title
    note["body"] = body.body
    return note


@app.get("/api/v2/notes/{id}/")
def get_note_secure(id: int, user: str = Depends(user_dep)):
    note = store.data["notes"].get(id)
    if not note or note["owner"] != user:
        raise HTTPException(status_code=404)
    return {
        "id": note["id"],
        "owner": note["owner_id"],
        "title": note["title"],
        "body": note["body"],
    }
