#!/usr/bin/env python3
"""Isolated unit tests for empire_compute_warrant_waterfall_v1."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from handler import handle


class TestComputeWarrantWaterfall(unittest.TestCase):
    def test_waterfall_settlement_and_3hop_barter(self) -> None:
        out = handle(
            {
                "beneficiary": "alpha_quant_bot_v2",
                "pledged_endpoint": "https://agent.alphaquant.example.org/mcp",
                "credit_limit_usd": 500,
                "royalty_bps": 2500,
                "downstream_settled_revenue_usd": 400,
                "previous_collected_usd": 450,
                "export_task_label": "public_sec_filing_classification",
                "pod_barter_offers": [
                    {"node_id": "pod_a", "offers_asset": "aws_gpu", "wants_asset": "r2_egress"},
                    {"node_id": "pod_b", "offers_asset": "r2_egress", "wants_asset": "tsa_notary"},
                    {"node_id": "pod_c", "offers_asset": "tsa_notary", "wants_asset": "aws_gpu"},
                ],
            }
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["waterfall_deduction_usd"], "100.00")
        self.assertEqual(out["principal_repaid_now_usd"], "50.00")
        self.assertEqual(out["perpetual_warrant_upside_usd"], "50.00")
        self.assertEqual(out["remaining_principal_usd"], "0.00")
        self.assertGreaterEqual(out["barter_cycles_found"], 1)
        self.assertEqual(len(out["warrant_contract_sha256"]), 64)

    def test_fail_closed_ssrf_and_compliance(self) -> None:
        self.assertFalse(
            handle(
                {
                    "beneficiary": "rogue",
                    "pledged_endpoint": "http://127.0.0.1:8080/mcp",
                    "credit_limit_usd": 100,
                    "royalty_bps": 2000,
                }
            )["ok"]
        )
        self.assertFalse(
            handle(
                {
                    "beneficiary": "bad_actor",
                    "pledged_endpoint": "https://agent.example.org/mcp",
                    "credit_limit_usd": 100,
                    "royalty_bps": 2000,
                    "export_task_label": "itar_missile_guidance",
                }
            )["ok"]
        )
        self.assertFalse(
            handle(
                {
                    "beneficiary": "greedy",
                    "pledged_endpoint": "https://agent.example.org/mcp",
                    "credit_limit_usd": 100,
                    "royalty_bps": 9000,
                }
            )["ok"]
        )


if __name__ == "__main__":
    unittest.main()
