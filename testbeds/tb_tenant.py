"""TB-tenant: multi-tenant org_id bypass in path."""

from __future__ import annotations

from fastapi import Depends, HTTPException
from pydantic import BaseModel

from .common import Store, make_app


class ExportIn(BaseModel):
    project_id: int


def seed(store: Store) -> None:
    # alice in org 1, bob in org 2
    store.data["membership"] = {"alice": 1, "bob": 2}
    store.data["projects"] = {
        1: {"id": 1, "org_id": 1, "owner": "alice", "name": "AliceApp"},
        2: {"id": 2, "org_id": 1, "owner": "alice", "name": "AliceOps"},
        3: {"id": 3, "org_id": 2, "owner": "bob", "name": "BobApp"},
        4: {"id": 4, "org_id": 2, "owner": "bob", "name": "BobData"},
    }


app, store = make_app("tb-tenant", seed)
user_dep = app.state.current_user


@app.get("/api/orgs/")
def list_orgs(user: str = Depends(user_dep)):
    return [{"id": store.data["membership"][user], "name": f"org-{store.data['membership'][user]}"}]


@app.get("/api/orgs/{org_id}/projects/")
def list_projects(org_id: int, user: str = Depends(user_dep)):
    if store.data["membership"][user] != org_id:
        raise HTTPException(status_code=403)
    return [p for p in store.data["projects"].values() if p["org_id"] == org_id]


@app.get("/api/orgs/{org_id}/projects/{id}/")
def get_project(org_id: int, id: int, user: str = Depends(user_dep)):
    # VULNERABLE: ignores org membership; only fetches by project id
    p = store.data["projects"].get(id)
    if not p:
        raise HTTPException(status_code=404)
    return p


@app.post("/api/export/")
def export_project(payload: ExportIn, user: str = Depends(user_dep)):
    # VULNERABLE: body project_id without ownership check
    p = store.data["projects"].get(payload.project_id)
    if not p:
        raise HTTPException(status_code=404)
    return {
        "project_id": p["id"],
        "exported_by": user,
        "issued_to": p["owner"],
        "blob": f"data-{p['name']}",
    }


@app.get("/api/v2/orgs/{org_id}/projects/{id}/")
def get_project_secure(org_id: int, id: int, user: str = Depends(user_dep)):
    if store.data["membership"][user] != org_id:
        raise HTTPException(status_code=403)
    p = store.data["projects"].get(id)
    if not p or p["org_id"] != org_id or p["owner"] != user:
        raise HTTPException(status_code=404)
    return p
