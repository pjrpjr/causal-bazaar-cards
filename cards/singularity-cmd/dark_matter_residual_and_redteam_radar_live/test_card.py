"""Isolated offline unit tests for dark_matter_residual_and_redteam_radar_live handler."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_darkmatter_radar", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_modes_cache_zero_pii_and_void(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as tmp:
            vdb = Path(tmp) / "v.sqlite3"
            tdb = Path(tmp) / "t.sqlite3"
            mod._fa_store.ensure_seed_fallback(vdb)
            ctx = {"vault_db_path": str(vdb), "telemetry_db_path": str(tdb)}

            r1 = mod.handle({"mode": "ieepa_clawback", "limit": 5}, ctx)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["billing"]["price_micros_effective"], 120_000)

            r1_warm = mod.handle({"mode": "ieepa_clawback", "limit": 5}, ctx)
            self.assertTrue(r1_warm["ok"])
            self.assertEqual(r1_warm["billing"]["price_micros_effective"], 12_000)

            with mod._fa_store.VaultStore(vdb) as st:
                now = mod._fa_telescopes._fa_security.utc_now_iso()
                st.conn.execute(
                    "INSERT OR REPLACE INTO gravity_anomalies VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("adv:test1", "form_adv_d_stealth", "MICRO FUND LP", "test1", "micro.example", 2e9, "aum_usd", 2, "sec_form_adv_item5a", 1e9, 0, 0, 1, 1, 1.0, None, 1e9, "{}", now),
                )
                st.conn.execute(
                    "INSERT OR REPLACE INTO supply_chain_links VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("lnk:sn1", "SharkNinja", "sharkninja", "SN", "Kingclean Electric", "kingclean", "China", "CN", "Suzhou", 2523, 54, 1e5, 90.0, '["8508.11"]', "VACUUM", "[]", "apify", now),
                )
                st.conn.execute(
                    """
                    INSERT OR REPLACE INTO polymarket_anomalies(
                        market_id, question, slug, volume_usd, liquidity_usd, yes_price, spread_bps, end_date, anomaly_kind, url, updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    ("pm_card_1", "Will tariff rule pass?", "tariff-rule", 1_200_000.0, 200_000.0, 0.45, 350.0, "2027-01-15", "wide_spread", "https://polymarket.com/event/tariff-rule", now),
                )
                st.conn.execute(
                    """
                    INSERT OR REPLACE INTO autopsy_reports(
                        target_host, target_url, js_files_scanned, api_routes_json, feature_flags_json,
                        public_configs_json, outsourced_stack_json, unit_econ_constants_json,
                        wayback_pricing_json, clone_blueprint_json, updated_at, wasm_analysis_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        "hike.card.example", "https://hike.card.example", 15, '["/api/pay"]', "{}", "[]", '["stripe"]', "{}",
                        json.dumps({
                            "ok": True, "chosen_path": "https://hike.card.example/pricing", "snapshot_count": 2,
                            "price_hike_detected": True, "price_hike_pct": 40.0,
                            "matched_tier_diffs": [
                                {"tier_name": "pro", "billing_period": "monthly", "old_price_usd": 25.0, "new_price_usd": 35.0, "pct_change": 40.0}
                            ],
                        }),
                        "{}", now, "[]",
                    ),
                )
                st.conn.commit()

            for m in ("item402_blowups", "japan_ma_undervalued", "pbm_industry_benchmarks", "gravity_anomalies", "supply_chain_oem", "polymarket_anomalies", "verified_price_hikes", "redteam_kill_log"):
                rm = mod.handle({"mode": m, "limit": 5}, ctx)
                self.assertTrue(rm["ok"], msg=m)
                if m == "pbm_industry_benchmarks":
                    dumped = json.dumps(rm["data"])
                    self.assertNotIn("SEED MANUFACTURING CORP", dumped)

            r_bad = mod.handle({"mode": "ieepa_clawback", "ticker": "http://127.0.0.1"}, ctx)
            self.assertFalse(r_bad["ok"])
            self.assertEqual(r_bad["billing"]["price_micros_effective"], 0)

            with mod._fa_store.VaultStore(vdb) as st:
                now = mod._fa_telescopes._fa_security.utc_now_iso()
                st.conn.execute(
                    "INSERT OR REPLACE INTO redteam_kills VALUES(?,?,?,?,?,?,?,?)",
                    ("k_capr", "CAPR", "fda_prv_residuals", "CAPRICOR", "K1_STALE_OR_DISPROVED", "SEC 8-K CRL", "SEC 8-K CAPR", now),
                )
                st.conn.commit()
            orig_disprove = mod._fa_telescopes._fa_redteam._default_sec_disprove_check
            orig_mcap = mod._fa_telescopes._fa_redteam._default_mcap_probe
            try:
                mod._fa_telescopes._fa_redteam._default_sec_disprove_check = lambda *a, **kw: {"disproved": False, "evidence": ""}
                mod._fa_telescopes._fa_redteam._default_mcap_probe = lambda t: 500_000_000.0
                r_capr = mod.handle({"mode": "redteam_verify", "ticker": "CAPR"}, ctx)
                self.assertTrue(r_capr["ok"])
                self.assertEqual(r_capr["data"]["status"], "EXECUTED_BY_REDTEAM")
            finally:
                mod._fa_telescopes._fa_redteam._default_sec_disprove_check = orig_disprove
                mod._fa_telescopes._fa_redteam._default_mcap_probe = orig_mcap


if __name__ == "__main__":
    unittest.main()
