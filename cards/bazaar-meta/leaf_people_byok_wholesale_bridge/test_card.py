"""Offline tests for `leaf_people_byok_wholesale_bridge`."""

from __future__ import annotations

import unittest

import handler


class TestLeafPeopleByokWholesaleBridge(unittest.TestCase):
    def test_zero_markup_byok_redaction_and_wholesale_strict_domain(self) -> None:
        def hjson(method: str, url: str, _payload: object, _hdrs: object, _t: float) -> tuple[int, dict[str, object]]:
            if "hunter.io" in url:
                return 200, {"data": {"email": "ada.lovelace@acme.io", "score": 94}}
            return 404, {}

        res = handler.handle(
            {
                "domain": "acme.io",
                "first_name": "Ada",
                "last_name": "Lovelace",
                "byok_keys": {"hunter": "super_secret_hunter_123"},
            },
            {"http_json": hjson},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["byok_markup_pct"], 0)
        self.assertTrue(res["keys_redacted"])
        self.assertNotIn("super_secret_hunter_123", str(res))
        self.assertEqual(res["candidates"][0]["email"], "ada.lovelace@acme.io")


if __name__ == "__main__":
    unittest.main()
