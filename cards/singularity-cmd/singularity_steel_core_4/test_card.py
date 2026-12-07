"""Isolated unit tests for singularity_steel_core_4."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("steel_core_4_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSteelCore4(unittest.TestCase):
    def test_blocks_ssrf_and_junk_with_unbilled_422(self) -> None:
        mod = _load()
        res_ssrf = mod.handle(
            {
                "action": "canonical_key",
                "capability": "web.fetch",
                "schema": [{"name": "url", "field_type": "url", "required": True}],
                "params": {"url": "http://127.0.0.1:8080/admin"},
            }
        )
        self.assertFalse(res_ssrf["ok"])
        self.assertEqual(res_ssrf["status_code"], 422)
        self.assertFalse(res_ssrf["billable"])

        res_junk = mod.handle(
            {
                "action": "canonical_key",
                "capability": "person.enrich",
                "schema": [{"name": "email", "field_type": "email", "required": True}],
                "params": {"email": "N/A"},
            }
        )
        self.assertFalse(res_junk["ok"])
        self.assertEqual(res_junk["status_code"], 422)

    def test_detects_fake_200_and_enforces_canonical_cache_key(self) -> None:
        mod = _load()
        fake = mod.handle(
            {
                "action": "inspect_response",
                "capability": "company.enrich",
                "params": {"domain": "Example.COM"},
                "response": {"status_code": 200, "body": "<html>cf-browser-verification</html>"},
                "required_fields": ["domain"],
            }
        )
        self.assertFalse(fake["ok"])
        self.assertFalse(fake["anti_fake_200_passed"])
        self.assertFalse(fake["billable"])

        k1 = mod.handle({"action": "canonical_key", "capability": "company.enrich", "params": {"domain": "EXAMPLE.COM", "empty": ""}})
        k2 = mod.handle({"action": "canonical_key", "capability": "company.enrich", "params": {"domain": "example.com"}})
        self.assertEqual(k1["cache_key_hash"], k2["cache_key_hash"])

    def test_two_source_consensus(self) -> None:
        mod = _load()
        res = mod.handle(
            {
                "action": "consensus",
                "confirm_field": "email",
                "candidates": [
                    {"source": "vendor_a", "email": "CEO@Acme.IO"},
                    {"source": "vendor_b", "email": "ceo@acme.io"},
                    {"source": "vendor_c", "email": "wrong@acme.io"},
                ],
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["consensus"]["agreement_count"], 2)
        self.assertEqual(res["consensus"]["agreed_value"], "ceo@acme.io")


if __name__ == "__main__":
    unittest.main()
