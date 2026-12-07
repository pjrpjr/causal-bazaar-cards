#!/usr/bin/env python3
"""Unit tests for subsidiary Bazaar byproduct card `blood_ev_metamorphic_verifier_v1`."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import handler  # type: ignore


class TestByproductHand(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        handler.CACHE_DB_PATH = Path(self._td.name) / "cache.sqlite"

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_grim_cold_and_archive_cache_repeat(self) -> None:
        r1 = handler.handle({"mode": "grim_audit", "reported_mean": "3.45", "sample_size": 12})
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["verdict"], "IMPOSSIBLE_UNDER_INTEGER_SCALE")
        self.assertFalse(r1["cache_hit"])
        self.assertEqual(r1["paid_micros"], 100_000)

        r2 = handler.handle({"mode": "grim_audit", "reported_mean": "3.45", "sample_size": 12})
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["cache_hit"])
        self.assertEqual(r2["archive_cache_discount_pct"], 90)
        self.assertEqual(r2["paid_micros"], 10_000)

    def test_roofline_and_eval_twin_and_fail_closed(self) -> None:
        r_rf = handler.handle({
            "mode": "roofline_check",
            "model_active_params_billions": 70.0,
            "bytes_per_param": 2.0,
            "gpu_hbm_bandwidth_gb_s": 3350.0,
            "num_gpus": 1,
            "claimed_decode_tokens_per_sec": 120.0,
        })
        self.assertTrue(r_rf["ok"])
        self.assertEqual(r_rf["verdict"], "VIOLATES_ROOFLINE_PHYSICS")

        r_tw = handler.handle({
            "mode": "eval_twin_check",
            "source_code": "def f(x, y):\n    return x + y\n",
            "orig_pass_twin_fail": 20,
            "orig_fail_twin_pass": 0,
        })
        self.assertTrue(r_tw["ok"])
        self.assertEqual(r_tw["verdict"], "STATISTICALLY_FALSIFIED_P_LT_1E4")

        bad = handler.handle({"mode": "unknown_mode"})
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["paid_micros"], 0)


if __name__ == "__main__":
    unittest.main()
