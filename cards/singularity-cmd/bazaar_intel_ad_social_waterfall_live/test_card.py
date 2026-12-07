"""Isolated unit tests for bazaar_intel_ad_social_waterfall_live."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import handler


class TestL1WaterfallCard(unittest.TestCase):
    def test_card_yaml_metadata(self) -> None:
        raw = (Path(__file__).resolve().parent / "card.yaml").read_text(encoding="utf-8")
        self.assertIn('card_id: "bazaar_intel_ad_social_waterfall_live"', raw)
        self.assertIn('layer: "L1_meta_routed"', raw)
        self.assertIn('tier: "curated"', raw)

    def test_offline_fake200_void_and_preloaded_signals(self) -> None:
        voided = handler.handle(
            {
                "competitor": "treg",
                "allow_live": False,
                "upstream_response": {"status_code": 200, "body": '{"code":40101,"msg":"no permission"}', "content_type": "application/json"},
            }
        )
        self.assertTrue(voided["ok"])
        self.assertEqual(voided["billed_micros"], 0)
        self.assertEqual(voided["billing"]["charge_status"], "zero_charge_voided")

        with tempfile.TemporaryDirectory() as tmp:
            res = handler.handle(
                {
                    "competitor": "datadog",
                    "domain": "datadoghq.com",
                    "allow_live": False,
                    "preloaded_signals": [
                        {
                            "source": "hackernews",
                            "title": "Custom metrics invoice spike on team-ops.io",
                            "excerpt": "Moving off due to 3x billing shock",
                            "points_or_comments": 95,
                        }
                    ],
                },
                ctx={"cache_db_path": str(Path(tmp) / "arc.sqlite3")},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["card_id"], "bazaar_intel_ad_social_waterfall_live")
            self.assertEqual(res["signals_count"], 1)
            self.assertEqual(res["billed_micros"], 25000)

    def test_ssrf_blocked_charges_zero(self) -> None:
        bad = handler.handle({"competitor": "bad", "target_url": "http://127.0.0.1/admin", "allow_live": False})
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["billed_micros"], 0)


if __name__ == "__main__":
    unittest.main()
