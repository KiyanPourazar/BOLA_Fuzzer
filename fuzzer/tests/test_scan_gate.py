"""The product scan refuses a non-local URL unless the caller confirms permission."""

from __future__ import annotations

import unittest

from fuzzer.scan import main


class ScanGateTests(unittest.TestCase):
    def test_remote_url_without_permission_stops(self):
        with self.assertRaises(SystemExit) as caught:
            main(
                [
                    "--url", "https://example.com",
                    "--spec", "https://example.com/openapi.json",
                    "--login", "/login",
                    "--user1", "a:b",
                    "--user2", "c:d",
                ]
            )
        self.assertIn("i-am-authorized", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
