#!/usr/bin/env python3
"""Isolated unit tests for empire_zero_egress_terraform_surgeon_v1."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from handler import handle


class TestZeroEgressTerraformSurgeon(unittest.TestCase):
    def test_happy_aws_to_r2(self) -> None:
        out = handle(
            {
                "source_cloud": "aws_s3_cloudfront",
                "target_rail": "cloudflare_r2",
                "monthly_egress_gb": 100_000,
                "monthly_cross_az_gb": 25_000,
                "monthly_nat_gb": 20_000,
                "storage_gb": 40_000,
                "bucket_or_domain": "media.acme.io",
            }
        )
        self.assertTrue(out["ok"])
        self.assertGreater(out["egress_collapse_pct"], 85.0)
        self.assertEqual(out["monthly_savings_usd"], "10220.00")
        self.assertEqual(out["annual_savings_usd"], "122640.00")
        self.assertIn("cloudflare_r2_bucket", out["patches"]["terraform_hcl"])
        self.assertIn("rclone sync", out["patches"]["rclone_migration_cmd"])
        self.assertEqual(len(out["savings_proof_sha256"]), 64)

    def test_fail_closed_invalid_and_ssrf(self) -> None:
        self.assertFalse(handle({"monthly_egress_gb": 0, "bucket_or_domain": "ok.io"})["ok"])
        self.assertFalse(handle({"monthly_egress_gb": -10, "bucket_or_domain": "ok.io"})["ok"])
        self.assertFalse(handle({"source_cloud": "unknown_cloud", "monthly_egress_gb": 100, "bucket_or_domain": "ok.io"})["ok"])
        for bad_url in (
            "http://127.0.0.1:8080/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/internal",
            "ftp://example.com/x",
        ):
            res = handle({"monthly_egress_gb": 1000, "bucket_or_domain": "ok.io", "webhook_url": bad_url})
            self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
