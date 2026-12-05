"""Unit tests that do not need the Django testbed running."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from fuzzer.client import HttpClient, Response
from fuzzer.config import identities_from_config, load_config
from fuzzer.ownership import leak_predicate
from fuzzer.session import Identity, SessionManager


class LeakPredicateTests(unittest.TestCase):
    def test_matches_id(self):
        self.assertTrue(leak_predicate({"id": 1, "item": "Laptop"}, 1))

    def test_rejects_wrong_id(self):
        self.assertFalse(leak_predicate({"id": 2, "item": "Phone"}, 1))

    def test_unwraps_data(self):
        self.assertTrue(leak_predicate({"status": "ok", "data": {"id": 3}}, 3))


class ConfigTests(unittest.TestCase):
    def test_load_example_yaml(self):
        path = Path(__file__).resolve().parents[1] / "config.example.yaml"
        cfg = load_config(path)
        self.assertEqual(cfg["target"]["base_url"], "http://127.0.0.1:8000")
        idents = identities_from_config(cfg)
        self.assertEqual([i.name for i in idents], ["alice", "bob"])
        self.assertEqual(idents[0].username, "alice")


class SessionManagerTests(unittest.TestCase):
    def test_headers_do_not_mix(self):
        client = HttpClient("http://127.0.0.1:8000")
        sm = SessionManager(
            client,
            [
                Identity(name="alice", token="aaa"),
                Identity(name="bob", token="bbb"),
            ],
        )
        self.assertEqual(sm.headers_for("alice")["Authorization"], "Token aaa")
        self.assertEqual(sm.headers_for("bob")["Authorization"], "Token bbb")

    def test_ensure_tokens_logs_in(self):
        client = HttpClient("http://127.0.0.1:8000")
        sm = SessionManager(
            client,
            [
                Identity(name="alice", username="alice", password="x"),
                Identity(name="bob", username="bob", password="y"),
            ],
        )

        def fake_request(
            method, path, identity=None, headers=None, json_body=None, form_body=None, policy_exempt=False
        ):
            token = "tok-" + (identity or "")
            body = json.dumps({"token": token}).encode()
            return Response(status=200, headers={}, body=body, elapsed_ms=1.0)

        with patch.object(client, "request", side_effect=fake_request):
            sm.ensure_tokens()
        self.assertEqual(sm.get("alice").token, "tok-alice")
        self.assertEqual(sm.get("bob").token, "tok-bob")

    def test_token_from_authorization_header(self):
        client = HttpClient("http://127.0.0.1:8000")
        sm = SessionManager(
            client,
            [
                Identity(name="alice", username="alice", password="x"),
                Identity(name="bob", username="bob", password="y"),
            ],
            token_header="Authorization",
        )

        def fake_request(
            method, path, identity=None, headers=None, json_body=None, form_body=None, policy_exempt=False
        ):
            body = json.dumps({"status": "success"}).encode()
            return Response(
                status=200,
                headers={"Authorization": "Bearer hdr-" + (identity or "")},
                body=body,
                elapsed_ms=1.0,
            )

        with patch.object(client, "request", side_effect=fake_request):
            sm.ensure_tokens()
        self.assertEqual(sm.get("alice").token, "hdr-alice")
        self.assertEqual(sm.get("bob").token, "hdr-bob")


if __name__ == "__main__":
    unittest.main()
