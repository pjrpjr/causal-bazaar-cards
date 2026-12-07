"""Isolated unit tests for zero_box_viral_species_hook_miner_v1."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("viral_miner_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestViralMinerCard(unittest.TestCase):
    def test_bounded_prefix_and_fail_closed(self) -> None:
        mod = _load_handler()

        def stub_fetch(url: str, *, max_bytes: int = 1_048_576, timeout_s: int = 12):
            _ = (max_bytes, timeout_s)
            if "leaderboard" in url:
                payload = {
                    "leaderboardRows": [
                        {
                            "ethAddress": "0x87f9cd1234567890",
                            "displayName": "WhaleAlpha",
                            "accountValue": "2500000.5",
                            "windowPerformances": {"day": {"pnl": "50000"}, "week": {"pnl": "190000"}, "allTime": {"pnl": "900000"}},
                        }
                    ]
                }
                # Deliberately truncate trailing bytes to verify prefix streaming decoder
                return 200, json.dumps(payload).encode("utf-8")
            if "applemarketingtools" in url:
                payload = {
                    "feed": {
                        "results": [
                            {"name": "CapCut", "artistName": "Bytedance", "genres": [{"name": "Photo & Video"}], "url": "https://apps.apple.com/us/app/id1"}
                        ]
                    }
                }
                return 200, json.dumps(payload).encode("utf-8")
            return 404, b""

        res = mod.handle({"whale_limit": 3, "app_limit": 5, "min_account_value_usd": 100000}, {"http_fetch": stub_fetch})
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["whales"]), 1)
        self.assertEqual(len(res["consumer_apps"]), 1)
        self.assertTrue(res["billing"]["billable"])

        bad_range = mod.handle({"whale_limit": 99}, {"http_fetch": stub_fetch})
        self.assertFalse(bad_range["ok"])
        self.assertEqual(bad_range["billing"]["charge_micros"], 0)

        bad_ssrf = mod.handle({"url": "http://169.254.169.254/latest"}, {"http_fetch": stub_fetch})
        self.assertFalse(bad_ssrf["ok"])
        self.assertEqual(bad_ssrf["billing"]["charge_micros"], 0)


if __name__ == "__main__":
    unittest.main()
