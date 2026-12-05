#!/usr/bin/env python3
"""Generate the hand-written OpenAPI subset + ground truth for external targets.

Juice Shop does not publish an OpenAPI document for its REST API, so we write one
for the object-access endpoints. The SAME file is handed to every tool.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def op(summary, params=(), body=None, sec=True):
    o = {
        "summary": summary,
        "parameters": [
            {"name": n, "in": "path", "required": True, "schema": {"type": "integer"}}
            for n in (params or ())
        ],
        "responses": {"200": {"description": "ok"}},
    }
    if body:
        o["requestBody"] = {
            "content": {
                "application/json": {
                    "schema": {"type": "object", "properties": {k: {"type": t} for k, t in body.items()}}
                }
            }
        }
    if sec:
        o["security"] = [{"bearerAuth": []}]
    return o


def juice() -> None:
    paths = {
        "/rest/user/login": {
            "post": {
                "summary": "login",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"email": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/api/Users/{id}": {"get": op("get user", ["id"])},
        "/rest/basket/{id}": {"get": op("get basket", ["id"])},
        "/rest/basket/{id}/checkout": {"post": op("checkout basket", ["id"], {"couponData": "string"})},
        "/api/BasketItems": {
            "get": op("list basket items"),
            "post": op("add item", None, {"ProductId": "integer", "BasketId": "integer", "quantity": "integer"}),
        },
        "/api/BasketItems/{id}": {
            "get": op("get basket item", ["id"]),
            "put": op("update basket item", ["id"], {"quantity": "integer"}),
            "delete": op("delete basket item", ["id"]),
        },
        "/api/Cards": {
            "get": op("list cards"),
            "post": op(
                "add card",
                None,
                {"fullName": "string", "cardNum": "integer", "expMonth": "integer", "expYear": "integer"},
            ),
        },
        "/api/Cards/{id}": {"get": op("get card", ["id"]), "delete": op("delete card", ["id"])},
        "/api/Addresss": {
            "get": op("list addresses"),
            "post": op(
                "add address",
                None,
                {
                    "country": "string",
                    "fullName": "string",
                    "mobileNum": "integer",
                    "zipCode": "string",
                    "streetAddress": "string",
                    "city": "string",
                },
            ),
        },
        "/api/Addresss/{id}": {"get": op("get address", ["id"]), "delete": op("delete address", ["id"])},
        "/api/Products": {"get": {"summary": "list products", "responses": {"200": {"description": "ok"}}}},
        "/api/Products/{id}": {
            "get": {
                "summary": "get product (public)",
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/rest/order-history": {"get": op("order history")},
    }
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "OWASP Juice Shop (REST subset, hand-written)", "version": "1.0"},
        "servers": [{"url": "http://127.0.0.1:3001"}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": paths,
    }
    (HERE / "specs" / "juice_shop.openapi.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
    gt = {
        "description": "Juice Shop ground truth, verified manually (bob vs alice) on bkimminich/juice-shop:latest. "
        "DELETE operations are out of scope (destructive; all tools are run without them).",
        "endpoints": [
            {"method": "GET", "path": "/rest/basket/{id}", "vulnerable": True, "type": "path-id sequential"},
            {"method": "POST", "path": "/rest/basket/{id}/checkout", "vulnerable": True, "type": "nested action", "gap": "write verbs"},
            {"method": "GET", "path": "/api/Users/{id}", "vulnerable": True, "type": "path-id sequential"},
            {"method": "GET", "path": "/api/BasketItems/{id}", "vulnerable": True, "type": "path-id, global list"},
            {"method": "PUT", "path": "/api/BasketItems/{id}", "vulnerable": True, "type": "write verb", "gap": "write verbs"},
            {"method": "GET", "path": "/api/Cards/{id}", "vulnerable": False, "type": "secure (Malicious activity detected)"},
            {"method": "GET", "path": "/api/Addresss/{id}", "vulnerable": False, "type": "secure"},
            {"method": "GET", "path": "/api/Products/{id}", "vulnerable": False, "type": "public catalog"},
        ],
    }
    (HERE / "ground_truth" / "juice.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")


def vampi() -> None:
    gt = {
        "description": "VAmPI (vulnerable=1) ground truth from source review + manual verification.",
        "endpoints": [
            {"method": "GET", "path": "/books/v1/{book_title}", "vulnerable": True, "type": "path-id (string title)"},
            {"method": "PUT", "path": "/users/v1/{username}/password", "vulnerable": True, "type": "write verb, username path", "gap": "write verbs"},
            {"method": "PUT", "path": "/users/v1/{username}/email", "vulnerable": False, "type": "secure (uses token subject)"},
        ],
    }
    (HERE / "ground_truth" / "vampi.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")


def crapi() -> None:
    gt = {
        "description": "OWASP crAPI ground truth, verified manually (bob vs alice). The OpenAPI document is the "
        "upstream crapi-openapi-spec.json. Community posts are public by design.",
        "endpoints": [
            {"method": "GET", "path": "/identity/api/v2/vehicle/{vehicleId}/location", "vulnerable": True, "type": "uuid path id"},
            {"method": "GET", "path": "/workshop/api/shop/orders/{order_id}", "vulnerable": True, "type": "path-id sequential"},
            {"method": "GET", "path": "/workshop/api/mechanic/mechanic_report", "vulnerable": True, "type": "query-param id (report_id)"},
            {"method": "PUT", "path": "/workshop/api/shop/orders/{order_id}", "vulnerable": False, "type": "secure (403 for non-owner)"},
            {"method": "GET", "path": "/community/api/v2/community/posts/{postId}", "vulnerable": False, "type": "public by design"},
        ],
    }
    (HERE / "ground_truth" / "crapi.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")


if __name__ == "__main__":
    (HERE / "specs").mkdir(exist_ok=True)
    (HERE / "ground_truth").mkdir(exist_ok=True)
    juice()
    vampi()
    crapi()
    print("wrote specs + ground truth")
