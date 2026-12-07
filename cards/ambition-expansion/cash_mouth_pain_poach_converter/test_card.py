"""Unit tests for cash_mouth_pain_poach_converter."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("cm_poach_handler", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_poach_packet_offline_with_mocked_signals(self) -> None:
        mod = _load()
        fake_hits = [{"source": "hackernews", "url": "https://news.ycombinator.com/item?id=1", "title": "Arcade pricing too high"}]
        with patch.object(mod, "fetch_hn_pain_hits", return_value=fake_hits), patch.object(mod, "fetch_github_pain_issues", return_value=[]):
            res = mod.handle({"incumbent": "Arcade.dev"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["signals_count"], 1)
        pkt = res["counter_offer_packet"]
        self.assertTrue(pkt["myerson_menu"]["ok"])
        for t in pkt["myerson_menu"]["tiers"]:
            self.assertNotIn("/ch_", t["checkout_rail"]["creem_url"])

    def test_fail_closed_when_zero_signals(self) -> None:
        mod = _load()
        with patch.object(mod, "fetch_hn_pain_hits", return_value=[]), patch.object(mod, "fetch_github_pain_issues", return_value=[]):
            res = mod.handle({"incumbent": "UnknownIncumbentXYZ"})
        self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
