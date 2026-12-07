"""Isolated unit tests for gen0_axiom_02_zero_custody_settlement_rail."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("zero_custody_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestZeroCustodySettlementRail(unittest.TestCase):
    def test_conservation_pass_and_custody_violation_blocked(self) -> None:
        mod = _load()
        ok_res = mod.handle(
            {
                "contract_id": "escrow_001",
                "currency": "USD",
                "total_authorized_minor": 100000,
                "funded_minor": 100000,
                "platform_fee_bps": 500,
                "milestones": [{"milestone_id": "m1", "amount_minor": 100000, "settled_minor": 100000, "refunded_minor": 0}],
                "released_gross_minor": 100000,
                "payee_net_released_minor": 95000,
                "platform_fee_settled_minor": 5000,
                "refunded_minor": 0,
                "platform_retained_third_party_funds_minor": 0,
            }
        )
        self.assertTrue(ok_res["ok"])
        self.assertTrue(ok_res["zero_custody_verified"])
        self.assertTrue(ok_res["conservation_verified"])

        bad_custody = mod.handle({"contract_id": "escrow_002", "custody_mode": "platform_custody"})
        self.assertFalse(bad_custody["ok"])
        self.assertFalse(bad_custody["zero_custody_verified"])

        bad_conservation = mod.handle(
            {
                "contract_id": "escrow_003",
                "total_authorized_minor": 1000,
                "funded_minor": 1000,
                "released_gross_minor": 1000,
                "payee_net_released_minor": 999,
                "platform_fee_settled_minor": 0,
            }
        )
        self.assertFalse(bad_conservation["ok"])
        self.assertFalse(bad_conservation["conservation_verified"])


if __name__ == "__main__":
    unittest.main()
