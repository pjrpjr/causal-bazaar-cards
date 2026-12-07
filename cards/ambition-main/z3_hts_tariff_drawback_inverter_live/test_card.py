#!/usr/bin/env python3
"""Isolated unit tests for z3_hts_tariff_drawback_inverter_live."""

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

    def test_live_xray_shape_with_mocked_http(self) -> None:
        with patch.object(handler, "fetch_usitc", return_value={"ok": True, "rows": [{"htsno": "8504.40.95", "hts_digits": "85044095", "general_mfn_pct": 0.0}], "raw_sha256": "a" * 64}), \
             patch.object(handler, "fetch_sec_filers", return_value={"ok": True, "filers": [{"cik": "0000751978", "display_name": "VICOR CORP"}]}):
            out = handler.handle({"mode": "xray", "hts_or_keyword": "8504.40"})
        self.assertTrue(out["ok"])
        self.assertEqual(out["resolved_hts8"], "85044095")
        self.assertIn("proof_sha256", out)


if __name__ == "__main__":
    unittest.main()
