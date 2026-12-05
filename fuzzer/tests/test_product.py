import unittest

from fuzzer.product import run_scan


class ProductPolicyTests(unittest.TestCase):
    def test_refuses_remote_host_without_authorization(self):
        with self.assertRaises(ValueError) as ctx:
            run_scan(
                {
                    "base_url": "https://example.com",
                    "spec": "https://example.com/openapi.json",
                    "users": [
                        {"username": "a", "password": "a"},
                        {"username": "b", "password": "b"},
                    ],
                    "authorized": False,
                }
            )
        self.assertIn("authorized", str(ctx.exception).lower())

    def test_requires_two_accounts(self):
        with self.assertRaises(ValueError):
            run_scan({"base_url": "http://127.0.0.1:9", "users": [{"username": "a", "password": "a"}]})


if __name__ == "__main__":
    unittest.main()
