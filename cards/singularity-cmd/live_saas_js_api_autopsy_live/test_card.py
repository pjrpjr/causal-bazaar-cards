"""Isolated offline unit tests for live_saas_js_api_autopsy_live handler."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_live_autopsy", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_catalog_cache_and_ssrf_void(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as tmp:
            vdb = Path(tmp) / "v.sqlite3"
            tdb = Path(tmp) / "t.sqlite3"
            mod._fa_store.ensure_seed_fallback(vdb)
            ctx = {"vault_db_path": str(vdb), "telemetry_db_path": str(tdb)}

            r1 = mod.handle({"mode": "cached_catalog", "limit": 5}, ctx)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["billing"]["price_micros_effective"], 100_000)
            self.assertGreaterEqual(r1["data"]["count"], 1)

            r1_warm = mod.handle({"mode": "cached_catalog", "limit": 5}, ctx)
            self.assertTrue(r1_warm["ok"])
            self.assertEqual(r1_warm["billing"]["price_micros_effective"], 10_000)

            r_ssrf = mod.handle({"mode": "routes_and_stack", "url": "https://169.254.169.254/latest/meta-data"}, ctx)
            self.assertFalse(r_ssrf["ok"])
            self.assertEqual(r_ssrf["billing"]["price_micros_effective"], 0)

            orig_wb = mod._fa_telescopes._fa_autopsy.fetch_wayback_pricing_history
            try:
                mod._fa_telescopes._fa_autopsy.fetch_wayback_pricing_history = lambda u, timeout=12.0: {"ok": True, "snapshots": []}
                r_wb_void = mod.handle({"mode": "wayback_price_history", "url": "https://empty-wb.example.com/pricing"}, ctx)
                self.assertFalse(r_wb_void["ok"])
                self.assertEqual(r_wb_void["billing"]["price_micros_effective"], 0)
            finally:
                mod._fa_telescopes._fa_autopsy.fetch_wayback_pricing_history = orig_wb


if __name__ == "__main__":
    unittest.main()
