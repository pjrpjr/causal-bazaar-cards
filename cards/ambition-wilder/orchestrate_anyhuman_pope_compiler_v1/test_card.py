import importlib.util
from pathlib import Path
import sys
import unittest

_SPEC = importlib.util.spec_from_file_location("ironhand_pope_handler", Path(__file__).resolve().parent / "handler.py")
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)
handle = _MOD.handle


class TestOrchestrateAnyHumanPoPE(unittest.TestCase):
    def test_valid_pope_and_arbitrage_dag(self) -> None:
        out = handle({
            "action": "full_settlement_bundle",
            "challenge": {"nonce": "n1", "target_lat": 37.7749, "target_lon": -122.4194, "radius_meters": 500},
            "submission": {
                "nonce": "n1",
                "lat": 37.7751,
                "lon": -122.4192,
                "observed_at_utc": "2026-12-08T00:05:00Z",
                "gs1_gtin": "4006381333931",
                "receipt": {"subtotal_usd": "100.00", "tax_usd": "8.25", "tip_usd": "5.00", "total_usd": "113.25", "merchant_name": "Bay Supply"},
            },
            "arbitrage": {"asset_name": "H100 Spot Block", "buy_cost_usd": 1200.0, "sell_proceeds_usd": 4800.0, "physical_gates": ["kyc", "rack", "escrow"], "human_budget_bps_cap": 2400},
            "include_tsa": False,
        })
        self.assertTrue(out["ok"])
        self.assertTrue(out["pope_verification"]["passed"])
        self.assertGreaterEqual(out["arbitrage_dag"]["ai_share_bps"], 7000)

    def test_spoofed_gs1_fails_closed(self) -> None:
        out = handle({
            "action": "verify_pope",
            "challenge": {"nonce": "n1", "target_lat": 37.7749, "target_lon": -122.4194, "radius_meters": 500},
            "submission": {"nonce": "n1", "lat": 37.7751, "lon": -122.4192, "gs1_gtin": "4006381333939"},
        })
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "pope_verification_failed")


if __name__ == "__main__":
    unittest.main()
