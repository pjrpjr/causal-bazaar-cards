"""Isolated unit tests for apex_platform_genome_radar_live handler."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_apex_platform_genome_radar_live", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_five_modes_and_ssrf_void(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test_genome.sqlite3"
            mod.seed_only_bootstrap(db, Path(__file__).resolve().parent / "data" / "apex_platforms_seed.json")
            ctx = {"genome_db_path": str(db)}

            r_lead = mod.handle({"mode": "leaderboard", "limit": 5}, ctx)
            self.assertTrue(r_lead["ok"])
            self.assertEqual(r_lead["card_id"], "apex_platform_genome_radar_live")
            self.assertEqual(len(r_lead["data"]["platforms"]), 5)

            r_launch = mod.handle({"mode": "launches", "min_tier": "S", "limit": 5}, ctx)
            self.assertTrue(r_launch["ok"])
            self.assertGreaterEqual(len(r_launch["data"]["launches"]), 3)
            self.assertTrue(all(x["ambition_tier"] == "S" for x in r_launch["data"]["launches"]))

            r_diff = mod.handle({"mode": "diff_feed", "since_cursor": 0, "limit": 5}, ctx)
            self.assertTrue(r_diff["ok"])
            self.assertEqual(len(r_diff["data"]["events"]), 5)

            r_bad = mod.handle({"mode": "dissect", "target": "https://127.0.0.1/secret"}, ctx)
            self.assertFalse(r_bad["ok"])
            self.assertEqual(r_bad["billing"]["price_micros_effective"], 0)


if __name__ == "__main__":
    unittest.main()
