"""OpenAPI parser unit tests (offline fixture)."""

from __future__ import annotations

import unittest

from fuzzer.openapi_parser import candidates_for_fuzzing, extract_operations


MINI_SPEC = {
    "paths": {
        "/api/orders/": {"get": {}},
        "/api/orders/{id}/": {
            "get": {},
            "put": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/Order"}
                        }
                    }
                }
            },
        },
        "/api/invoices/": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/InvoiceRequest"}
                        }
                    }
                }
            }
        },
    },
    "components": {
        "schemas": {
            "Order": {
                "properties": {
                    "item": {"type": "string"},
                    "amount": {"type": "string"},
                }
            },
            "InvoiceRequest": {"properties": {"order_id": {"type": "integer"}}},
        }
    },
}


class OpenApiTests(unittest.TestCase):
    def test_resolves_body_ref(self):
        ops = extract_operations(MINI_SPEC)
        inv = [o for o in ops if o.path == "/api/invoices/" and o.method == "POST"][0]
        self.assertIn("order_id", inv.id_like)
        self.assertIn("order_id", inv.body_params)

    def test_candidates_include_item(self):
        cands = candidates_for_fuzzing(extract_operations(MINI_SPEC))
        keys = {c.key for c in cands}
        self.assertIn("GET /api/orders/{id}/", keys)
        self.assertIn("POST /api/invoices/", keys)


if __name__ == "__main__":
    unittest.main()
