"""Isolated unit tests for zero_box_agent_royalty_float_bank_v1."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("royalty_bank_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRoyaltyFloatBankCard(unittest.TestCase):
    def test_conservation_aave_decode_and_fail_closed(self) -> None:
        mod = _load_handler()
        rate_ray = int(0.0318 * (10**27))
        fake_res = "0x" + ("0" * 64) + ("0" * 64) + hex(rate_ray)[2:].rjust(64, "0")

        def stub_rpc(rpc_url: str, payload: dict, timeout_s: int = 10):
            _ = (rpc_url, payload, timeout_s)
            return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": fake_res}).encode("utf-8")

        res = mod.handle(
            {
                "gross_revenue_usd": "10000",
                "outstanding_advance_usd": "2500",
                "is_funded": True,
                "receivable_face_usd": "100000",
                "discount_pct": "48",
                "recovery_days": 45,
            },
            {"rpc_call": stub_rpc},
        )
        self.assertTrue(res["ok"])
        wf = res["waterfall_settlement"]
        self.assertTrue(wf["exact_conservation_holds"])
        self.assertEqual(wf["principal_repaid_usd"], 2500.0)
        self.assertEqual(wf["bank_royalty_usd"], 3750.0)
        self.assertEqual(wf["creator_payout_usd"], 3750.0)
        self.assertGreater(res["aave_v3_base_usdc"]["supply_apy_pct"], 3.0)
        self.assertEqual(res["factoring_buyout"]["buyout_price_usd"], 48000.0)

        bad_neg = mod.handle({"gross_revenue_usd": "-100"}, {"rpc_call": stub_rpc})
        self.assertFalse(bad_neg["ok"])
        self.assertEqual(bad_neg["billing"]["charge_micros"], 0)

        bad_ssrf = mod.handle({"rpc_url": "http://127.0.0.1:8545"}, {"rpc_call": stub_rpc})
        self.assertFalse(bad_ssrf["ok"])
        self.assertEqual(bad_ssrf["billing"]["charge_micros"], 0)


if __name__ == "__main__":
    unittest.main()
