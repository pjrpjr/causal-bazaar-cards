"""Isolated unit tests for hyperliquid_apex_wallet_dna_live handler."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_hl_dna", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_modes_cache_and_ssrf_void(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as tmp:
            vdb = Path(tmp) / "v.sqlite3"
            tdb = Path(tmp) / "t.sqlite3"
            mod._fa_store.ensure_seed_fallback(vdb)
            ctx = {"vault_db_path": str(vdb), "telemetry_db_path": str(tdb)}

            r1 = mod.handle({"mode": "top_gods", "tier": "small_cap", "limit": 5}, ctx)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["billing"]["price_micros_effective"], 50_000)

            r1_warm = mod.handle({"mode": "top_gods", "tier": "small_cap", "limit": 5}, ctx)
            self.assertTrue(r1_warm["ok"])
            self.assertEqual(r1_warm["billing"]["price_micros_effective"], 5_000)

            r_bad = mod.handle({"mode": "wallet_dna", "address": "http://127.0.0.1/secret"}, ctx)
            self.assertFalse(r_bad["ok"])
            self.assertEqual(r_bad["billing"]["price_micros_effective"], 0)


if __name__ == "__main__":
    unittest.main()
