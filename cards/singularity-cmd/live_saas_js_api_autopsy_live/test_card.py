"""Isolated offline unit tests for live_saas_js_api_autopsy_live handler."""

from __future__ import annotations

import importlib.util
import json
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

            now = mod._fa_telescopes._fa_security.utc_now_iso()
            with mod._fa_store.VaultStore(vdb) as st:
                st.conn.execute(
                    """
                    INSERT OR REPLACE INTO autopsy_reports(
                        target_host, target_url, js_files_scanned, api_routes_json, feature_flags_json,
                        public_configs_json, outsourced_stack_json, unit_econ_constants_json,
                        wayback_pricing_json, clone_blueprint_json, updated_at, wasm_analysis_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        "hike.example.com",
                        "https://hike.example.com",
                        24,
                        '["/api/pricing"]',
                        "{}",
                        "[]",
                        '["stripe"]',
                        "{}",
                        json.dumps({
                            "ok": True,
                            "chosen_path": "https://hike.example.com/pricing",
                            "snapshot_count": 2,
                            "price_hike_detected": True,
                            "price_hike_pct": 50.0,
                            "oldest_archive_url": "https://web.archive.org/web/20250101id_/https://hike.example.com/pricing",
                            "newest_archive_url": "https://web.archive.org/web/20261101id_/https://hike.example.com/pricing",
                            "matched_tier_diffs": [
                                {"tier_name": "pro", "billing_period": "monthly", "old_price_usd": 20.0, "new_price_usd": 30.0, "pct_change": 50.0}
                            ],
                            "snapshots": [{"month": "2025-01"}, {"month": "2026-11"}],
                        }),
                        json.dumps({"tier1_72h_poach": "Poach Pro tier", "tier2_14d_devour": "Clone flow", "tier3_100x_transplant": "Expand"}),
                        now,
                        json.dumps([{"source_url": "https://hike.example.com/app.wasm", "exports": ["eval_price"]}]),
                    ),
                )
                st.conn.commit()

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

                r_wb_ok = mod.handle({"mode": "wayback_price_history", "url": "https://hike.example.com/pricing"}, ctx)
                self.assertTrue(r_wb_ok["ok"])
                self.assertEqual(r_wb_ok["data"]["matched_tier_diffs"][0]["tier_name"], "pro")
                self.assertIn("eval_price", r_wb_ok["data"]["wasm_exports"])
                self.assertIn("tier1_72h_poach", r_wb_ok["data"]["clone_blueprint"])
            finally:
                mod._fa_telescopes._fa_autopsy.fetch_wayback_pricing_history = orig_wb


if __name__ == "__main__":
    unittest.main()
