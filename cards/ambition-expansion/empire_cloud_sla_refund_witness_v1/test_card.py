#!/usr/bin/env python3
"""Isolated unit tests for empire_cloud_sla_refund_witness_v1."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from handler import build_rfc3161_tsq, handle


class TestCloudSlaRefundWitness(unittest.TestCase):
    def test_sla_claim_offline_and_tsa_der_structure(self) -> None:
        tsq = build_rfc3161_tsq(b"\x01" * 32)
        self.assertEqual(tsq[0], 0x30)
        self.assertGreater(len(tsq), 40)

        out = handle(
            {
                "customer_domain": "stream.example.org",
                "cloud_provider": "aws_s3_ec2",
                "monthly_cloud_bill_usd": 120_000,
                "outage_minutes": 65,
                "outage_windows_utc": ["2026-12-07T14:00:00Z/2026-12-07T15:05:00Z"],
                "contingency_fee_bps": 4000,
                "include_live_tsa": False,
            }
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["sla_credit_pct"], 10)
        self.assertEqual(out["claim_amount_usd"], 12000.0)
        self.assertEqual(out["contingency_fee_usd"], 4800.0)
        self.assertEqual(len(out["dossier_sha256"]), 64)

    def test_fail_closed_ssrf_and_invalid_inputs(self) -> None:
        self.assertFalse(handle({"customer_domain": "localhost", "cloud_provider": "aws_s3_ec2", "monthly_cloud_bill_usd": 1000, "outage_minutes": 60, "include_live_tsa": False})["ok"])
        self.assertFalse(handle({"customer_domain": "acme.io", "cloud_provider": "aws_s3_ec2", "monthly_cloud_bill_usd": -50, "outage_minutes": 60, "include_live_tsa": False})["ok"])
        self.assertFalse(handle({"customer_domain": "acme.io", "cloud_provider": "bad_cloud", "monthly_cloud_bill_usd": 1000, "outage_minutes": 60, "include_live_tsa": False})["ok"])
        self.assertFalse(handle({"customer_domain": "acme.io", "cloud_provider": "aws_s3_ec2", "monthly_cloud_bill_usd": 1000, "outage_minutes": 60, "evidence_url": "http://169.254.169.254/latest", "include_live_tsa": False})["ok"])


if __name__ == "__main__":
    unittest.main()
