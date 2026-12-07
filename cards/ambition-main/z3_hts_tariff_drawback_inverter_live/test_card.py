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


if __name__ == "__main__":
    unittest.main()
