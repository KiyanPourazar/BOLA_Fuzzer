"""Live integration test against the local Django testbed (skip if down)."""

from __future__ import annotations

import unittest
from urllib.error import URLError
from urllib.request import urlopen

from fuzzer.client import HttpClient
from fuzzer.probe_cross_get import probe_orders
from fuzzer.session import Identity, SessionManager

BASE = "http://127.0.0.1:8000"


def _testbed_up() -> bool:
    try:
        with urlopen(BASE + "/api/docs/", timeout=1) as r:
            return r.status == 200
    except Exception:
        return False


@unittest.skipUnless(_testbed_up(), "testbed not running on 127.0.0.1:8000")
class CrossGetLiveTests(unittest.TestCase):
    def test_finds_order_bola(self):
        client = HttpClient(BASE, max_requests=100)
        sm = SessionManager(
            client,
            [
                Identity(name="alice", username="alice", password="alice-pass-123"),
                Identity(name="bob", username="bob", password="bob-pass-123"),
            ],
        )
        sm.ensure_tokens()
        ownership, findings = probe_orders(sm)
        self.assertGreaterEqual(len(ownership.ids_for("alice")), 1)
        self.assertGreaterEqual(len(findings), 1)
        self.assertTrue(all(f.attacker == "bob" for f in findings))
        self.assertIn(1, [f.object_id for f in findings])  # alice order id 1 on fresh seed
        self.assertGreater(client.request_count, 0)


if __name__ == "__main__":
    unittest.main()
