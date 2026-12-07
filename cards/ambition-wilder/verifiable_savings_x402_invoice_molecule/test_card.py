"""Unit tests for verifiable_savings_x402_invoice_molecule Causal Hand (SPEC-004)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))


def _load_handler():
    spec = importlib.util.spec_from_file_location("cb_pd005_handler", CARD_DIR / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPD005Card(unittest.TestCase):
    def test_llm_token_exact_fraction_and_dual_key_cosign(self) -> None:
        mod = _load_handler()
        res = mod.handle(
            {
                "baseline_model": "anthropic/claude-sonnet-4.6",
                "routed_model": "deepseek/deepseek-chat",
                "prompt_tokens": 200_000,
                "completion_tokens": 50_000,
                "baseline_usd_per_1m": "0.1",
                "routed_usd_per_1m": "0.03",
                "clearing_fee_bps": 1000,
                "include_tsa": False,
            }
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["baseline_usd"], 0.025)
        self.assertEqual(res["routed_usd"], 0.0075)
        self.assertEqual(res["verified_saved_usd"], 0.0175)
        self.assertEqual(res["clearing_fee_usd"], 0.00175)
        self.assertEqual(res["x402_settlement"]["network"], "eip155:8453")
        self.assertEqual(res["x402_settlement"]["settlement_amount_usdc_micros"], 1750)
        self.assertTrue(res["ed25519_sig"]["distinct_keys_verified"])
        self.assertNotEqual(
            res["ed25519_sig"]["primary_key_fingerprint"],
            res["ed25519_sig"]["counterparty_key_fingerprint"],
        )

    def test_generic_dd2vm_and_fail_closed(self) -> None:
        mod = _load_handler()
        dd = mod.handle(
            {
                "baseline_vendor": "Datadog",
                "routed_vendor": "VictoriaMetrics",
                "baseline_amount_usd": 480000,
                "routed_amount_usd": 48000,
                "include_tsa": False,
            }
        )
        self.assertTrue(dd["ok"])
        self.assertEqual(dd["verified_saved_usd"], 432000.0)
        self.assertEqual(dd["clearing_fee_usd"], 43200.0)

        for bad in (
            {},
            {"baseline_model": "a", "routed_model": "b", "prompt_tokens": -5, "completion_tokens": 10, "baseline_usd_per_1m": 3, "routed_usd_per_1m": 1},
            {"baseline_model": "a", "routed_model": "b", "prompt_tokens": 100, "completion_tokens": 10, "baseline_usd_per_1m": -3, "routed_usd_per_1m": 1},
            {"baseline_model": "a", "routed_model": "b", "prompt_tokens": 100, "completion_tokens": 10, "baseline_usd_per_1m": 1, "routed_usd_per_1m": 2},
        ):
            r = mod.handle(bad)
            self.assertFalse(r["ok"])
            self.assertEqual(r["paid_micros"], 0)


if __name__ == "__main__":
    unittest.main()
