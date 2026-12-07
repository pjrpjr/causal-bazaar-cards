#!/usr/bin/env python3
"""Isolated unit tests for crossborder_rfi_taa_arbitrage_fleet_live (v2.1.0 live USITC Ch.99 Notes + zero-fabrication)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import _core_tariff as core  # noqa: E402
import handler  # noqa: E402


class TestRFITAACard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        self.assertFalse(handler.handle({"query": ""})["ok"])
        self.assertFalse(handler.handle({"query": "sensor", "proposed_origin_iso2": "INVALID"})["ok"])
        self.assertEqual(handler.handle({"query": "invalid"})["billing"]["charged_micros"], 0)
        self.assertFalse(handler.handle({"query": "sensor", "incumbent_benchmark_unit_usd": -10})["ok"])

    def test_taa_verification_and_zero_synthetic_pricing_defaults(self) -> None:
        fake_live = {
            "ok": True,
            "opportunities": [
                {"notice_id": "N1", "source": "SAM_GOV", "notice_type": "Sources Sought", "title": "Router RFI", "deadline": "2026-12-20", "is_rfi_capture": True, "usaspending_historical_median_award_usd": 4200000.0, "url": "https://sam.gov/opp/N1/view"},
                {"notice_id": "N2", "source": "EU_TED", "notice_type": "EU Contract Notice", "title": "EU Sensor", "deadline": "2026-12-22", "is_rfi_capture": False, "published_value_native": 2500000.0, "published_currency": "EUR", "url": "https://ted.europa.eu"},
            ],
            "loper_bright_alerts": [{"document_number": "2026-1", "title": "Section 301 notice"}],
        }
        with patch.object(handler, "fetch_sam_and_ted", return_value=fake_live):
            mx = handler.handle({"query": "router", "proposed_origin_iso2": "MX"})
            mx_quoted = handler.handle({"query": "router", "proposed_origin_iso2": "MX", "incumbent_benchmark_unit_usd": 1000, "our_landed_taa_unit_usd": 500})
            cn = handler.handle({"query": "router", "proposed_origin_iso2": "CN"})
        self.assertTrue(mx["ok"])
        self.assertTrue(mx["taa_verified"])
        self.assertIsNone(mx["hts_ch99_duty_profile"])
        self.assertEqual(mx["rfi_spec_capture_count"], 1)
        # No fabricated 1000/520/820 prices when caller did not provide unit quotes
        self.assertIsNone(mx["ranked_opportunities"][0]["optimal_bid_usd"])
        self.assertEqual(mx["ranked_opportunities"][0]["pricing_status"], "requires_caller_bom_and_incumbent_quote")
        # Real bid cliff solved when caller supplies real quotes
        self.assertEqual(mx_quoted["ranked_opportunities"][0]["optimal_bid_usd"], 880.0)
        self.assertEqual(mx_quoted["ranked_opportunities"][0]["projected_unit_margin_usd"], 380.0)
        self.assertTrue(cn["ok"])
        self.assertFalse(cn["taa_verified"])
        self.assertIn("FAR_25_4_NON_TAA_DESIGNATED_ORIGIN", cn["taa_violations"])

    def test_optional_hts_code_attaches_live_ch99_notes_profile(self) -> None:
        fake_live = {
            "ok": True,
            "opportunities": [
                {"notice_id": "N9", "source": "SAM_GOV", "notice_type": "Sources Sought", "title": "Battery Pack RFI", "deadline": "2026-12-28", "is_rfi_capture": True, "url": "https://sam.gov/opp/N9/view"},
            ],
            "loper_bright_alerts": [],
        }
        fake_usitc = {
            "ok": True,
            "resolved_hts8": "85076000",
            "primary_row": {"htsno": "8507.60.00", "general_mfn_pct": 3.4, "special_fta_iso2": ["MX", "CA", "KR", "SG"], "sec301_footnote_detected": True},
            "ch99_rows": [
                core.classify_ch99_entry(
                    htsno="9903.91.06",
                    description="Batteries of China Note 31(g)",
                    general_raw="The duty provided in the applicable subheading + 25%",
                    primary_hts8="85076000",
                    note_ref="U.S. Note 31(g)",
                    matches_primary_override=True,
                ),
                core.classify_ch99_entry(
                    htsno="9903.05.31",
                    description="Products of China Note 52",
                    general_raw="The duty provided in the applicable subheading + 12.5%",
                    primary_hts8="85076000",
                    note_ref="U.S. Note 52(a)",
                    matches_primary_override=True,
                ),
            ],
            "ch99_notes_status": "ok:2026HTSRev24",
            "ch99_release_name": "2026HTSRev24",
            "ch99_release_date": "12/03/2026",
            "ch99_exclusion_notices": [],
            "ch99_conditional_notices": [],
        }
        with patch.object(handler, "fetch_sam_and_ted", return_value=fake_live):
            bad_hts = handler.handle({"query": "battery", "proposed_origin_iso2": "MX", "hts_code": "12"})
            with patch.object(handler, "fetch_usitc", return_value=fake_usitc):
                res = handler.handle({"query": "battery", "proposed_origin_iso2": "MX", "hts_code": "8507.60.00"})
        self.assertFalse(bad_hts["ok"])
        self.assertTrue(res["ok"])
        prof = res["hts_ch99_duty_profile"]
        self.assertIsNotNone(prof)
        self.assertEqual(prof["resolved_hts8"], "85076000")
        self.assertEqual(prof["ch99_release_name"], "2026HTSRev24")
        self.assertEqual(prof["observed_cn_baseline_effective_rate_pct"], 40.9)
        self.assertEqual(prof["proposed_origin_evaluation"]["effective_rate_pct"], 0.0)
        self.assertEqual(prof["rate_reduction_vs_observed_baseline_bps"], 4090.0)


if __name__ == "__main__":
    unittest.main()
