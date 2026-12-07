#!/usr/bin/env python3
"""Isolated unit tests for crossborder_rfi_taa_arbitrage_fleet_live."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestRFITAACard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        self.assertFalse(handler.handle({"query": ""})["ok"])
        self.assertFalse(handler.handle({"query": "sensor", "proposed_origin_iso2": "INVALID"})["ok"])
        self.assertEqual(handler.handle({"query": "invalid"})["billing"]["charged_micros"], 0)

    def test_taa_verification_and_rfi_ranking(self) -> None:
        fake_live = {
            "ok": True,
            "opportunities": [
                {"notice_id": "N1", "source": "SAM_GOV", "notice_type": "Sources Sought", "title": "Router RFI", "deadline": "2026-12-20", "is_rfi_capture": True, "url": "https://sam.gov/opp/N1/view"},
                {"notice_id": "N2", "source": "EU_TED", "notice_type": "EU Contract Notice", "title": "EU Sensor", "deadline": "2026-12-22", "is_rfi_capture": False, "url": "https://ted.europa.eu"},
            ],
            "loper_bright_alerts": [{"document_number": "2026-1", "title": "Section 301 notice"}],
        }
        with patch.object(handler, "fetch_sam_and_ted", return_value=fake_live):
            mx = handler.handle({"query": "router", "proposed_origin_iso2": "MX"})
            cn = handler.handle({"query": "router", "proposed_origin_iso2": "CN"})
        self.assertTrue(mx["ok"])
        self.assertTrue(mx["taa_verified"])
        self.assertEqual(mx["rfi_spec_capture_count"], 1)
        self.assertTrue(cn["ok"])
        self.assertFalse(cn["taa_verified"])
        self.assertIn("FAR_25_4_NON_TAA_DESIGNATED_ORIGIN", cn["taa_violations"])


if __name__ == "__main__":
    unittest.main()
