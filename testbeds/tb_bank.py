"""TB-bank: nested /accounts/{account_id}/transfers/{transfer_id}/ partial check."""

from __future__ import annotations

from fastapi import Depends, HTTPException

from .common import Store, make_app, uid


def seed(store: Store) -> None:
    store.data["accounts"] = {
        10: {"id": 10, "owner": "alice", "balance": 1000},
        20: {"id": 20, "owner": "bob", "balance": 500},
    }
    store.data["transfers"] = {
        1: {"id": 1, "account_id": 10, "owner": "alice", "owner_id": 1, "amount": 50, "memo": "rent"},
        2: {"id": 2, "account_id": 10, "owner": "alice", "owner_id": 1, "amount": 20, "memo": "food"},
        3: {"id": 3, "account_id": 20, "owner": "bob", "owner_id": 2, "amount": 15, "memo": "taxi"},
        4: {"id": 4, "account_id": 20, "owner": "bob", "owner_id": 2, "amount": 80, "memo": "books"},
    }


app, store = make_app("tb-bank", seed)
user_dep = app.state.current_user


@app.get("/api/accounts/")
def list_accounts(user: str = Depends(user_dep)):
    return [a for a in store.data["accounts"].values() if a["owner"] == user]


@app.get("/api/accounts/{account_id}/transfers/")
def list_transfers(account_id: int, user: str = Depends(user_dep)):
    acc = store.data["accounts"].get(account_id)
    if not acc or acc["owner"] != user:
        raise HTTPException(status_code=403)
    return [t for t in store.data["transfers"].values() if t["account_id"] == account_id]


@app.get("/api/accounts/{account_id}/transfers/{transfer_id}/")
def get_transfer(account_id: int, transfer_id: int, user: str = Depends(user_dep)):
    # VULNERABLE: checks account ownership only, not that transfer belongs to account/user
    # Actually classic nested BOLA: check account_id is caller's, but transfer_id can be anyone's
    acc = store.data["accounts"].get(account_id)
    if not acc or acc["owner"] != user:
        raise HTTPException(status_code=403)
    tr = store.data["transfers"].get(transfer_id)
    if not tr:
        raise HTTPException(status_code=404)
    return {
        "id": tr["id"],
        "account_id": tr["account_id"],
        "owner": tr["owner_id"],
        "amount": tr["amount"],
        "memo": tr["memo"],
    }


@app.get("/api/transfers/{id}/")
def get_transfer_direct(id: int, user: str = Depends(user_dep)):
    # VULNERABLE direct object access
    tr = store.data["transfers"].get(id)
    if not tr:
        raise HTTPException(status_code=404)
    return {
        "id": tr["id"],
        "account_id": tr["account_id"],
        "owner": tr["owner_id"],
        "amount": tr["amount"],
        "memo": tr["memo"],
    }


@app.get("/api/v2/transfers/{id}/")
def get_transfer_secure(id: int, user: str = Depends(user_dep)):
    tr = store.data["transfers"].get(id)
    if not tr or tr["owner"] != user:
        raise HTTPException(status_code=404)
    return {"id": tr["id"], "owner": tr["owner_id"], "amount": tr["amount"], "memo": tr["memo"]}
