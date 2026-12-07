#!/usr/bin/env python3
"""Isolated unit tests for empire_prepaid_compileout_gateway_v1."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from handler import handle


class TestPrepaidCompileoutGateway(unittest.TestCase):
    def test_compile_out_dfa_and_margins(self) -> None:
        out = handle(
            {
                "mode": "compile_out_dfa",
                "upstream_model": "claude-sonnet-4-5",
                "monthly_calls": 250_000,
                "avg_input_tokens": 1800,
                "avg_output_tokens": 450,
                "prompt_or_spec": "Extract email, invoice_usd, and order_id strictly.",
                "cache_hit_ratio": 0.72,
            }
        )
        self.assertTrue(out["ok"])
        self.assertGreaterEqual(out["track_a_gross_margin_pct"], 75.0)
        self.assertGreaterEqual(out["track_b_pack_margin_pct"], 95.0)
        self.assertIn("def dfa_compile_out_extract", out["dfa_extractor_code"])
        self.assertIn("email", out["dfa_fields"])
        self.assertEqual(len(out["clearing_digest_sha256"]), 64)

    def test_fail_closed_invalid_and_ssrf(self) -> None:
        self.assertFalse(handle({"upstream_model": "gpt-4o", "monthly_calls": 100, "avg_input_tokens": 10, "avg_output_tokens": 10, "prompt_or_spec": ""})["ok"])
        self.assertFalse(handle({"upstream_model": "unknown-model", "monthly_calls": 100, "avg_input_tokens": 10, "avg_output_tokens": 10, "prompt_or_spec": "hi"})["ok"])
        self.assertFalse(handle({"upstream_model": "gpt-4o", "monthly_calls": -1, "avg_input_tokens": 10, "avg_output_tokens": 10, "prompt_or_spec": "hi"})["ok"])
        self.assertFalse(
            handle(
                {
                    "upstream_model": "gpt-4o",
                    "monthly_calls": 100,
                    "avg_input_tokens": 10,
                    "avg_output_tokens": 10,
                    "prompt_or_spec": "hi",
                    "target_webhook_url": "http://127.0.0.1:9000/cb",
                }
            )["ok"]
        )


if __name__ == "__main__":
    unittest.main()
