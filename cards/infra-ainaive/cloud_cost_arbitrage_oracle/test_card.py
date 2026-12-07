"""Isolated unit tests for cloud_cost_arbitrage_oracle."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("cloud_cost_arb_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCloudCostArbCard(unittest.TestCase):
    def test_stateless_routes_to_racknerd_runner(self) -> None:
        mod = _load()
        res = mod.handle({"workload_type": "stateless_hand", "ram_mb": 48, "duration_sec": 10})
        self.assertTrue(res["ok"])
        self.assertEqual(res["recommended_tier"], "racknerd_bazaar_hand_runner")
        self.assertEqual(res["idle_ram_mb"], 0.0)
        self.assertGreater(res["savings_pct"], 90.0)

    def test_untrusted_routes_to_daytona_airgap(self) -> None:
        mod = _load()
        res = mod.handle({"ram_mb": 256, "needs_untrusted_isolation": True})
        self.assertEqual(res["recommended_tier"], "daytona_airgap_lite")
        self.assertEqual(res["execution_class"], "offload_daytona")

    def test_heavy_browser_routes_to_codespace(self) -> None:
        mod = _load()
        res = mod.handle({"needs_browser": True, "ram_mb": 2048})
        self.assertEqual(res["recommended_tier"], "codespace_16g_burst")
        self.assertEqual(res["estimated_cost_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
