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

    def test_arbitrary_taa_origins_de_jp_gb_au_fallback_branch_and_candidate_hubs(self) -> None:
        fake_live = {
            "ok": True,
            "opportunities": [
                {"notice_id": "N12", "source": "SAM_GOV", "notice_type": "Sources Sought", "title": "Auto Parts RFI", "deadline": "2026-12-30", "is_rfi_capture": True, "url": "https://sam.gov/opp/N12/view"},
            ],
            "loper_bright_alerts": [],
        }
        auto_ch99 = [
            core.classify_ch99_entry("9903.88.03", "China List 3", "Subheading + 25%", "", "87082915", matches_primary_override=True),
            core.classify_ch99_entry("9903.94.05", "Auto parts Note 33(g)", "Subheading + 25%", "Subheading + 25%", "87082915", exempt_countries=("MX", "CA"), matches_primary_override=True),
            core.classify_ch99_entry("9903.94.32", "Parts of passenger vehicles of the United Kingdom", "10%", "10%", "87082915", matches_primary_override=True),
            core.classify_ch99_entry("9903.94.43", "Parts of passenger vehicles that are products of Japan", "15%", "15%", "87082915", matches_primary_override=True),
            core.classify_ch99_entry("9903.94.53", "Parts of passenger vehicles that are products of the European Union", "15%", "15%", "87082915", matches_primary_override=True),
        ]
        seen_hubs: list[tuple[str, ...]] = []

        def _fake_fetch(hts: str, *, candidate_hubs=None, **_kw):
            seen_hubs.append(tuple(candidate_hubs or ()))
            if hts.startswith("8708"):
                return {
                    "ok": True,
                    "resolved_hts8": "87082915",
                    "primary_row": {"htsno": "8708.29.15", "general_mfn_pct": 2.5, "special_fta_iso2": ["MX", "CA", "AU", "KR", "SG"]},
                    "ch99_rows": auto_ch99,
                    "ch99_notes_status": {"ok": True, "release_name": "2026HTSRev24"},
                    "ch99_release_name": "2026HTSRev24",
                    "ch99_release_date": "12/03/2026",
                    "ch99_exclusion_notices": [],
                    "ch99_conditional_notices": [],
                }
            # Battery 8507.60.00 with AU Note 52 +12.5% (only included because candidate_hubs includes AU!)
            return {
                "ok": True,
                "resolved_hts8": "85076000",
                "primary_row": {"htsno": "8507.60.00", "general_mfn_pct": 3.4, "special_fta_iso2": ["MX", "CA", "AU", "SG"]},
                "ch99_rows": [
                    core.classify_ch99_entry("9903.91.06", "China Note 31", "Subheading + 25%", "", "85076000", matches_primary_override=True),
                    core.classify_ch99_entry("9903.05.31", "Articles the product of China, U.S. note 52", "Subheading + 12.5%", "Subheading + 12.5%", "85076000", matches_primary_override=True),
                    core.classify_ch99_entry("9903.05.23", "Articles the product of Australia, U.S. note 52", "Subheading + 12.5%", "Subheading + 12.5%", "85076000", matches_primary_override=True),
                ],
                "ch99_notes_status": {"ok": True, "release_name": "2026HTSRev24"},
                "ch99_release_name": "2026HTSRev24",
                "ch99_release_date": "12/03/2026",
                "ch99_exclusion_notices": [],
                "ch99_conditional_notices": [],
            }

        with patch.object(handler, "fetch_sam_and_ted", return_value=fake_live), patch.object(handler, "fetch_usitc", side_effect=_fake_fetch):
            de = handler.handle({"query": "auto", "proposed_origin_iso2": "DE", "hts_code": "8708.29.15"})
            jp = handler.handle({"query": "auto", "proposed_origin_iso2": "JP", "hts_code": "8708.29.15"})
            gb = handler.handle({"query": "auto", "proposed_origin_iso2": "GB", "hts_code": "8708.29.15"})
            au = handler.handle({"query": "battery", "proposed_origin_iso2": "AU", "hts_code": "8507.60.00"})

        self.assertTrue(de["ok"] and jp["ok"] and gb["ok"] and au["ok"])
        # DE & JP hit 15% total cap (2.5% MFN + 12.5% Ch.99), GB hits 10% total cap (2.5% MFN + 7.5% Ch.99)
        self.assertEqual(de["hts_ch99_duty_profile"]["proposed_origin_evaluation"]["effective_rate_pct"], 15.0)
        self.assertEqual(jp["hts_ch99_duty_profile"]["proposed_origin_evaluation"]["effective_rate_pct"], 15.0)
        self.assertEqual(gb["hts_ch99_duty_profile"]["proposed_origin_evaluation"]["effective_rate_pct"], 10.0)
        # AU gets AUSFTA 0% MFN + 12.5% Note 52 = 12.5% (saving 2840 bps vs 40.9% CN), AND AU was passed in candidate_hubs!
        self.assertIn("AU", seen_hubs[-1])
        self.assertEqual(au["hts_ch99_duty_profile"]["proposed_origin_evaluation"]["program"], "AUSFTA")
        self.assertEqual(au["hts_ch99_duty_profile"]["proposed_origin_evaluation"]["effective_rate_pct"], 12.5)
        self.assertEqual(au["hts_ch99_duty_profile"]["rate_reduction_vs_observed_baseline_bps"], 2840.0)


if __name__ == "__main__":
    unittest.main()
