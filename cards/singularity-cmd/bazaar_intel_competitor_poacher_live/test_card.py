"""Isolated unit tests for bazaar_intel_competitor_poacher_live."""

from __future__ import annotations

import csv
import io
from pathlib import Path
import tempfile
import unittest

import handler


class TestL2PoacherCard(unittest.TestCase):
    def test_card_yaml_dependencies_and_tier(self) -> None:
        raw = (Path(__file__).resolve().parent / "card.yaml").read_text(encoding="utf-8")
        self.assertIn('card_id: "bazaar_intel_competitor_poacher_live"', raw)
        self.assertIn('layer: "L2_sovereign_organism"', raw)
        self.assertIn("us_zero_ram_web_markdown_fetch_live", raw)
        self.assertIn("barbarian_virtual_mcp_policy_auditor_live", raw)

    def test_poach_generation_cogs_csvs_and_zero_spam(self) -> None:
        def fake_subcards(cid: str, _in: dict, _mp: int, _ik: str) -> dict:
            if cid == "us_zero_ram_web_markdown_fetch_live":
                return {"ok": True, "hand_id": "h_us_zero_ram_fetch_live_v1", "billed_micros": 20000}
            return {"ok": True, "hand_id": "h_barbarian_vmcp_audit_v1", "billed_micros": 30000}

        with tempfile.TemporaryDirectory() as tmp:
            res = handler.handle(
                {
                    "competitor": "treg",
                    "monthly_spend_usd": 1400,
                    "team_seats": 8,
                    "allow_live": False,
                    "preloaded_signals": [{"source": "github", "title": "Price hike on per-call API", "points_or_comments": 64}],
                },
                ctx={"cache_db_path": str(Path(tmp) / "l2.sqlite3"), "subcard_invoker": fake_subcards},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["card_id"], "bazaar_intel_competitor_poacher_live")
            self.assertEqual(res["billed_micros"], 150000)
            self.assertEqual(res["economics"]["subcard_cogs_micros"], 50000)
            self.assertTrue(res["policy_preflight"]["passed"])
            rows = list(csv.reader(io.StringIO(res["counter_creatives"]["meta_ads_csv"])))
            self.assertGreaterEqual(len(rows), 3)

        bad_spam = handler.handle({"competitor": "datadog", "bulk_send": True, "allow_live": False})
        self.assertFalse(bad_spam["ok"])
        self.assertEqual(bad_spam["billed_micros"], 0)


if __name__ == "__main__":
    unittest.main()
