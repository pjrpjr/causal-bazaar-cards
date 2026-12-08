#!/usr/bin/env python3
"""Unit tests for veritas_zk_groebner_circom_auditor_pro."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestVeritasZkGroebnerCard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        r1 = handler.handle({})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["billing"]["charged_micros"], 0)

        r2 = handler.handle({"circom_source": "no templates here", "include_tsa": False})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["billing"]["charged_micros"], 0)

        r3 = handler.handle({"github_raw_url": "http://169.254.169.254/latest/meta-data", "include_tsa": False})
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["billing"]["charged_micros"], 0)

        r4 = handler.handle({"circom_source": "template T(){}", "prime": 100, "include_tsa": False})
        self.assertFalse(r4["ok"])

    def test_detects_underconstrained_hint_assert_and_twin_witness(self) -> None:
        buggy = """
        template BadSqrt() {
            signal input x;
            signal output y;
            y <-- x;
            assert(y * y == x);
        }
        """
        res = handler.handle({"circom_source": buggy, "prime": 17, "include_tsa": False})
        self.assertTrue(res["ok"])
        self.assertEqual(res["templates_audited"], 1)
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("unconstrained_witness_hint", cats)
        self.assertIn("witness_only_signal_assert", cats)
        self.assertIn("gfp_twin_witness_underconstrained", cats)
        self.assertEqual(res["summary"]["twin_witness_underconstrained"], 1)
        self.assertEqual(res["billing"]["charged_micros"], 1_000_000)

    def test_proves_deterministic_r1cs_unique_and_catches_quadratic_twin(self) -> None:
        deterministic = """
        template AffineAdd() {
            signal input x;
            signal output y;
            y <== 3 * x + 5;
        }
        template QuadraticTwin() {
            signal input x;
            signal output y;
            y * y === x;
        }
        """
        res = handler.handle({"circom_source": deterministic, "prime": 17, "include_tsa": False})
        self.assertTrue(res["ok"])
        by_name = {v["template"]: v for v in res["twin_witness_verdicts"]}
        self.assertEqual(by_name["AffineAdd"]["status"], "UNIQUE_VERIFIED_ON_GF_P")
        self.assertEqual(by_name["QuadraticTwin"]["status"], "UNDERCONSTRAINED_TWIN_WITNESS_FOUND")
        self.assertEqual(by_name["QuadraticTwin"]["residual_mod_p_w1"], [0])
        self.assertEqual(by_name["QuadraticTwin"]["residual_mod_p_w2"], [0])
        self.assertNotEqual(
            by_name["QuadraticTwin"]["witness_1"]["y"],
            by_name["QuadraticTwin"]["witness_2"]["y"],
        )

    def test_github_raw_fetch_and_unsafe_comparator_warning(self) -> None:
        sample = """
        template UnsafeBound() {
            signal input a;
            signal output out;
            component lt = LessEqThan(252);
            lt.in[0] <== a;
            lt.in[1] <== 100;
            out <== lt.out;
        }
        """
        with patch.object(handler, "_http_get_text", return_value=(200, sample)):
            res = handler.handle({
                "github_raw_url": "https://github.com/privacy-scaling-explorations/zk-kit.circom/blob/main/packages/utils/src/float.circom",
                "include_tsa": False,
            })
        self.assertTrue(res["ok"])
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("missing_range_check_comparator", cats)


if __name__ == "__main__":
    unittest.main()
