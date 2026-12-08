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

        # 9903.45.40/.41 Note 42 Sec.232 Polysilicon/Solar applies to KR/PL/US_FTZ & BARS 1313(j)(2) drawback!
        c_40 = classify_ch99_entry("9903.45.40", "Photovoltaic modules (8541.43.00), U.S. note 42", "Subheading + 15%", "Subheading + 15%", "85414300")
        c_41 = classify_ch99_entry("9903.45.41", "Photovoltaic modules (8541.43.00), that are the product of South Korea or of a member nation of the European Union, U.S. note 42", "15%", "15%", "85414300")
        self.assertEqual(c_40["program_class"], "SECTION_232_NATIONAL_SECURITY")
        self.assertFalse(c_40["drawback_eligible"])
        usitc_sol = {
            "resolved_hts8": "85414300",
            "primary_row": {"general_mfn_pct": 0.0, "special_fta_iso2": []},
            "ch99_rows": [c_40, c_41],
            "max_observed_ch99_add_pct": 15.0,
            "drawback_eligible_ch99_pct": 0.0,
        }
        self.assertEqual(solve_hts_drawback_frontier(usitc_sol)["statutory_combined_drawback_recovery_bps_of_value"], 0.0)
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

    def test_usitc_ch99_notes_multi_authority_stacking_exclusions_and_usmca(self) -> None:
        from datetime import date
        from _core_tariff import compute_ch99_rate_for_hub, compute_drawback_eligible_ch99_rate
        from _usitc_ch99_notes import build_ch99_notes_index, lookup_ch99_from_index
        from fractions import Fraction

        ref_day = date(2026, 12, 7)
        export_items = [
            {"htsno": "9903.88.03", "general": "The duty provided in the applicable subheading + 25%", "special": "", "description": "China List 3"},
            {"htsno": "9903.88.69", "general": "The duty provided in the applicable subheading", "special": "", "description": "Effective through January 9, 2027, U.S. note 20(vvv)"},
            {"htsno": "9903.91.02", "general": "The duty provided in the applicable subheading + 50%", "special": "", "description": "Effective on or after September 27, 2024, China, U.S. note 31(c)"},
            {"htsno": "9903.91.06", "general": "The duty provided in the applicable subheading + 25%", "special": "", "description": "Effective on or after January 1, 2026, China, U.S. note 31(g)"},
            {"htsno": "9903.45.40", "general": "The duty provided in the applicable subheading + 15%", "special": "The duty provided in the applicable subheading + 15%", "description": "Photovoltaic modules (provided for in subheading 8541.43.00)"},
            {"htsno": "9903.94.05", "general": "The duty provided in the applicable subheading + 25%", "special": "The duty provided in the applicable subheading + 25%", "description": "Automobile parts, subdivision (g) of U.S. note 33"},
            {"htsno": "9903.94.53", "general": "15%", "special": "15%", "description": "Parts of passenger vehicles that are products of the European Union, subdivision (o) of U.S. note 33"},
            {"htsno": "9903.05.31", "general": "The duty provided in the applicable subheading + 12.5%", "special": "The duty provided in the applicable subheading + 12.5%", "description": "Articles the product of China, U.S. note 52"},
            {"htsno": "9903.05.55", "general": "The duty provided in the applicable subheading + 10%", "special": "The duty provided in the applicable subheading + 10%", "description": "Articles the product of Mexico, U.S. note 52"},
        ]
        notes_text = """
20. (a) China Section 301.
(f) Heading 9903.88.03 applies to all products of China in the following 8-digit subheadings:
8504.40.95  8708.29.15
(vvv)(i) The U.S. Trade Representative determined that, as provided in heading 9903.88.69, additional duties shall not apply to:
(1) Inverters (described in statistical reporting number 8504.40.9580)
21. (a) End.
31. (a) Note 31.
(c) Heading 9903.91.02 applies to products of China, effective on or after September 27, 2024:
(1) 8541.43.00
(g) Heading 9903.91.06 applies to products of China, effective on or after January 1, 2026:
(1) 8507.60.00
32. Action Applicable
33. (a) Auto.
(g) Subject to Proclamation 10925, the rates of duty set forth in heading 9903.94.05 apply to parts:
8507.60  8708.29
(h) Heading 9903.94.06 applies under United States-Mexico-Canada Agreement (USMCA) or non-auto.
35. [Compiler's note]
52. (a) Multi-economy Section 301.
(b) As provided in heading 9903.05.86:
8471.50.01
(c) As provided in heading 9903.05.87:
(d) As provided in heading 9903.05.88:
(e) As provided in heading 9903.05.89:
(f) As provided in heading 9903.05.90, exempts Sec.232 & Note 42.
(g) As provided in heading 9903.05.93, United States-Mexico-Canada Agreement.
(h) As provided in heading 9903.05.94, United States-Mexico-Canada Agreement.
"""
        idx = build_ch99_notes_index(export_items, notes_text, release_name="2026HTSRev24", as_of=ref_day)

        # Solar 8541.43.00: 50% Sec.301 + 15% Note 42 Sec.232 = 65% CN (Note 52 exempt); DB 50% (Sec.232 barred!); MX 15%
        lk_sol = lookup_ch99_from_index(idx, "85414300")
        cn_sol, _ = compute_ch99_rate_for_hub(lk_sol["ch99_rows"], Fraction(0), "CN")
        mx_sol, _ = compute_ch99_rate_for_hub(lk_sol["ch99_rows"], Fraction(0), "MX")
        db_sol = compute_drawback_eligible_ch99_rate(lk_sol["ch99_rows"], Fraction(0))
        self.assertEqual(cn_sol, Fraction(65, 100))
        self.assertEqual(mx_sol, Fraction(15, 100))
        self.assertEqual(db_sol, Fraction(50, 100))

        # Auto body parts 8708.29.15: 25% Sec.301 + 25% Sec.232 = 50% CN Ch.99; MX USMCA 0%; PL 15% total cap; drawback 25% (Sec.232 barred)
        lk_auto = lookup_ch99_from_index(idx, "87082915")
        cn_a, _ = compute_ch99_rate_for_hub(lk_auto["ch99_rows"], Fraction(25, 1000), "CN")
        mx_a, _ = compute_ch99_rate_for_hub(lk_auto["ch99_rows"], Fraction(0), "MX")
        pl_a, _ = compute_ch99_rate_for_hub(lk_auto["ch99_rows"], Fraction(25, 1000), "PL")
        db_a = compute_drawback_eligible_ch99_rate(lk_auto["ch99_rows"], Fraction(25, 1000))
        self.assertEqual(cn_a, Fraction(50, 100))
        self.assertEqual(mx_a, Fraction(0))
        self.assertEqual(pl_a + Fraction(25, 1000), Fraction(15, 100))
        self.assertEqual(db_a, Fraction(25, 100))

        # Batteries 8507.60.00: 25% Note 31 + 12.5% Note 52 = 37.5% CN; MX USMCA 0%; Note 33 conditional notice
        lk_b = lookup_ch99_from_index(idx, "85076000")
        cn_b, _ = compute_ch99_rate_for_hub(lk_b["ch99_rows"], Fraction(34, 1000), "CN")
        mx_b, _ = compute_ch99_rate_for_hub(lk_b["ch99_rows"], Fraction(0), "MX")
        self.assertEqual(cn_b, Fraction(375, 1000))
        self.assertEqual(mx_b, Fraction(0))
        self.assertTrue(any("9903.94.05" in c for c in lk_b["conditional_notices"]))

        # Inverters 8504.40.95: active 9903.88.69 exclusion notice surfaced
        lk_inv = lookup_ch99_from_index(idx, "85044095")
        self.assertTrue(any("9903.88.69" in e and "8504409580" in e for e in lk_inv["exclusion_notices"]))

        # Adversarial /ObjStm with unsupported filter must degrade cleanly without ValueError crash
        from _usitc_ch99_notes import extract_subchapter_iii_us_notes_text

        bad_pdf = b"%PDF-1.6\n1 0 obj\n<< /Type /ObjStm /N 2 /First 10 /Filter /ASCII85Decode >>\nstream\n~bad!~>\nendstream\nendobj\n%%EOF"
        self.assertEqual(extract_subchapter_iii_us_notes_text(bad_pdf), "")


if __name__ == "__main__":
    unittest.main()
