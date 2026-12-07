#!/usr/bin/env python3
"""Isolated unit tests for z3_hts_tariff_drawback_inverter_live (v2.0 zero-fabrication)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestTariffInverterCard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        self.assertFalse(handler.handle({"hts_or_keyword": ""})["ok"])
        self.assertFalse(handler.handle({"mode": "bad_mode"})["ok"])
        self.assertFalse(handler.handle({"mode": "drawback", "imports": []})["ok"])
        self.assertEqual(handler.handle({"hts_or_keyword": "invalid"})["billing"]["charged_micros"], 0)

    def test_drawback_and_origin_invert_modes(self) -> None:
        db = handler.handle({
            "mode": "drawback",
            "imports": [{"lot_id": "I1", "hts_code": "8504.40.95", "import_date": "2025-01-01", "qty_units": 100, "mfn_duty_paid_usd": 200, "sec301_duty_paid_usd": 2500, "sec232_paid_usd": 500}],
            "exports": [{"lot_id": "E1", "hts_code": "8504.40.95", "export_date": "2026-06-01", "qty_units": 50, "hypothetical_import_duty_per_unit_usd": 25, "documented_possession_transfer_chain": True, "waiver_19cfr_190_82_signed": True}],
        })
        self.assertTrue(db["ok"])
        self.assertEqual(db["stage1_drawback"]["total_recoverable_refund_usd"], 1237.5)

        oi = handler.handle({
            "mode": "origin_invert",
            "finished_hts_code": "8504.40.95",
            "total_retail_or_b2b_price_usd": 350,
            "components": [{"part_id": "P1", "origin_iso2": "CN", "unit_cost_usd": 60, "sec301_rate": "25%"}],
            "post_import_intelligence_value_usd": 140,
        })
        self.assertTrue(oi["ok"])
        self.assertEqual(oi["stage2_origin_inversion"]["best_lawful_route"]["assembly_hub"], "MX")

    def test_live_xray_zero_fabrication_and_metamorphic_variance(self) -> None:
        usitc_batt = {
            "ok": True,
            "resolved_hts8": "85076000",
            "primary_row": {"htsno": "8507.60.00", "hts_digits": "85076000", "general_mfn_pct": 3.4, "special_fta_iso2": ["CA", "MX", "SG"]},
            "rows": [{"htsno": "8507.60.00", "hts_digits": "85076000", "general_mfn_pct": 3.4}],
            "ch99_rows": [],
            "max_observed_ch99_add_pct": 0.0,
            "raw_sha256": "a" * 64,
        }
        usitc_solar = {
            "ok": True,
            "resolved_hts8": "85414300",
            "primary_row": {"htsno": "8541.43.00", "hts_digits": "85414300", "general_mfn_pct": 0.0, "special_fta_iso2": []},
            "rows": [{"htsno": "8541.43.00", "hts_digits": "85414300", "general_mfn_pct": 0.0}],
            "ch99_rows": [{"htsno": "9903.45.40", "incremental_rate_pct": 15.0}],
            "max_observed_ch99_add_pct": 15.0,
            "raw_sha256": "b" * 64,
        }
        with patch.object(handler, "fetch_sec_filers", return_value={"ok": True, "filers": [{"cik": "0000751978", "display_name": "VICOR CORP"}]}):
            with patch.object(handler, "fetch_usitc", return_value=usitc_batt):
                out_a = handler.handle({"mode": "xray", "hts_or_keyword": "8507.60"})
            with patch.object(handler, "fetch_usitc", return_value=usitc_solar):
                out_b = handler.handle({"mode": "xray", "hts_or_keyword": "8541.43"})
        self.assertTrue(out_a["ok"] and out_b["ok"])
        self.assertIsNone(out_a["stage1_drawback"]["total_recoverable_refund_usd"])
        self.assertIsNone(out_b["stage1_drawback"]["total_recoverable_refund_usd"])
        self.assertIsNone(out_a["stage2_origin_inversion"]["baseline_cn_direct_duty_usd"])
        self.assertNotEqual(
            out_a["stage1_drawback"]["statutory_combined_drawback_recovery_bps_of_value"],
            out_b["stage1_drawback"]["statutory_combined_drawback_recovery_bps_of_value"],
        )

    def test_ch99_scope_sec232_jp_note5_bipartite_flow_and_per_hub_rvc(self) -> None:
        from _core_tariff import classify_ch99_entry, solve_hts_drawback_frontier, solve_hts_rate_frontier

        # 9903.41.20 (JP Note 5) must NOT inflate CN rate or drawback
        c_jp = classify_ch99_entry("9903.41.20", "Provided for in subheading 8471.50", "100%", "", "84715001")
        usitc_jp = {
            "resolved_hts8": "84715001",
            "primary_row": {"general_mfn_pct": 0.0, "special_fta_iso2": []},
            "ch99_rows": [c_jp],
            "max_observed_ch99_add_pct": 0.0,
            "drawback_eligible_ch99_pct": 0.0,
        }
        self.assertEqual(solve_hts_drawback_frontier(usitc_jp)["statutory_combined_drawback_recovery_bps_of_value"], 0.0)
        self.assertEqual(
            next(r for r in solve_hts_rate_frontier(usitc_jp)["all_routes"] if r["assembly_hub"] == "CN")["effective_rate_pct"],
            0.0,
        )

        # 9903.45.40/.41 Global Solar Safeguard applies to KR/PL/US_FTZ too (not 0%!)
        c_40 = classify_ch99_entry("9903.45.40", "Photovoltaic modules (8541.43.00)", "Subheading + 15%", "Subheading + 15%", "85414300")
        c_41 = classify_ch99_entry("9903.45.41", "Photovoltaic modules (8541.43.00), that are the product of South Korea or of a member nation of the European Union", "15%", "15%", "85414300")
        usitc_sol = {
            "resolved_hts8": "85414300",
            "primary_row": {"general_mfn_pct": 0.0, "special_fta_iso2": []},
            "ch99_rows": [c_40, c_41],
            "max_observed_ch99_add_pct": 15.0,
            "drawback_eligible_ch99_pct": 15.0,
        }
        by_hub = {r["assembly_hub"]: r for r in solve_hts_rate_frontier(usitc_sol)["all_routes"]}
        self.assertEqual(by_hub["KR"]["effective_rate_pct"], 15.0)
        self.assertEqual(by_hub["PL"]["effective_rate_pct"], 15.0)
        self.assertEqual(by_hub["US_FTZ"]["effective_rate_pct"], 15.0)

        # Exact min-cost max-flow bipartite drawback (optimal $1881, not greedy $990) & leading-zero HTS8 (0805.10.00)
        db = handler.handle({
            "mode": "drawback",
            "imports": [
                {"lot_id": "I2", "hts_code": "0805.10.00", "import_date": "2024-06-01", "qty_units": 100, "mfn_duty_paid_usd": 1000},
                {"lot_id": "I1", "hts_code": "0805.10.00", "import_date": "2020-06-01", "qty_units": 100, "mfn_duty_paid_usd": 1000},
            ],
            "exports": [
                {"lot_id": "E1", "hts_code": "0805.10.00", "export_date": "2025-01-01", "qty_units": 100, "hypothetical_import_duty_per_unit_usd": 10, "same_party_as_importer": True},
                {"lot_id": "E2", "hts_code": "0805.10.00", "export_date": "2025-08-01", "qty_units": 100, "hypothetical_import_duty_per_unit_usd": 9, "same_party_as_importer": True},
            ],
        })
        self.assertTrue(db["ok"])
        self.assertEqual(db["stage1_drawback"]["total_recoverable_refund_usd"], 1881.0)

        # German parts ($90 of $100) are non-originating under USMCA MX -> RVC=10% FAIL
        oi_de = handler.handle({
            "mode": "origin_invert",
            "finished_hts_code": "8507.60.00",
            "finished_mfn_rate": "3.4%",
            "total_retail_or_b2b_price_usd": 100,
            "components": [{"part_id": "DE1", "origin_iso2": "DE", "unit_cost_usd": 90}],
        })
        mx_rt = next(r for r in oi_de["stage2_origin_inversion"]["all_routes"] if r["assembly_hub"] == "MX")
        self.assertFalse(mx_rt["compliant"])


if __name__ == "__main__":
    unittest.main()
