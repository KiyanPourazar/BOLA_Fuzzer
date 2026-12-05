"""Identity-marker swap must learn ownership without a hardcoded parameter name."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from fuzzer.client import HttpClient, Response
from fuzzer.engine import BolaFuzzer
from fuzzer.openapi_parser import Operation
from fuzzer.session import Identity, SessionManager


class IdentitySwapTests(unittest.TestCase):
    def _fuzzer(self) -> BolaFuzzer:
        client = HttpClient("http://127.0.0.1:9")
        sessions = SessionManager(
            client,
            [
                Identity(name="alice", username="alice-user", token="a"),
                Identity(name="bob", username="bob-user", token="b"),
            ],
        )
        return BolaFuzzer(client, sessions, profile="generic", probe_budget=50)

    def test_learns_owner_from_unnamed_query_param(self):
        fz = self._fuzzer()
        op = Operation(method="GET", path="/api/note", query_params=["account"])

        def fake(identity, method, path, json_body=None, **_kw):
            who = "alice-user" if "alice-user" in path else "bob-user"
            body = json.dumps({"note": f"secret-of-{who}"}).encode()
            return Response(status=200, headers={}, body=body, elapsed_ms=1.0)

        with patch.object(fz.sessions, "request", side_effect=fake):
            fz._probe_identity_swap([op])
        self.assertEqual(fz.owner_by_resource_id[("/api/note", "alice-user")], "alice")
        self.assertEqual(fz.owner_by_resource_id[("/api/note", "bob-user")], "bob")
        self.assertIn("account", op.id_like)

    def test_ignores_parameter_that_only_echoes_the_value(self):
        fz = self._fuzzer()
        op = Operation(method="GET", path="/api/search", query_params=["label"])

        def fake(identity, method, path, json_body=None, **_kw):
            q = path.split("label=", 1)[-1]
            body = json.dumps({"q": q, "hits": []}).encode()
            return Response(status=200, headers={}, body=body, elapsed_ms=1.0)

        with patch.object(fz.sessions, "request", side_effect=fake):
            fz._probe_identity_swap([op])
        self.assertEqual(fz.owner_by_resource_id, {})


if __name__ == "__main__":
    unittest.main()
