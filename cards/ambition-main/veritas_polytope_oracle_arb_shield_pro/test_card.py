#!/usr/bin/env python3
"""Unit tests for veritas_polytope_oracle_arb_shield_pro."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestVeritasPolytopeShieldCard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        self.assertFalse(handler.handle({"mode": "bad"})["ok"])
        self.assertEqual(handler.handle({"mode": "bad"})["billing"]["charged_micros"], 0)
        self.assertFalse(handler.handle({"mode": "polytope_farkas", "valid_vertices": []})["ok"])
        self.assertFalse(handler.handle({"mode": "zk_twin_witness", "prime_p": 999})["ok"])

    def test_polytope_farkas_and_clause_shield_and_zk(self) -> None:
        p = handler.handle({
            "mode": "polytope_farkas",
            "valid_vertices": [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]],
            "ask_prices": [0.30, 0.30, 0.30, 0.30],
            "bid_prices": [0.29, 0.29, 0.29, 0.29],
            "taker_fee_bps": 20,
            "max_gross_notional": 100,
        })
        self.assertTrue(p["ok"])
        self.assertTrue(p["verdict"]["has_positive_arb"])
        self.assertEqual(p["verdict"]["worlds_verified_positive"], 4)

        cs = handler.handle({
            "mode": "clause_shield",
            "question": "Will X happen before midnight ET?",
            "description": "Resolves via consensus of credible reporting; 50-50 if cancelled.",
            "yes_price": 0.52,
            "venue_a_yes_ask": 0.42,
            "venue_b_yes_bid": 0.55,
            "divergence_clauses": ["UMA midnight ET vs Kalshi official CFTC release"],
        })
        self.assertTrue(cs["ok"])
        self.assertEqual(cs["verdict"]["unambiguous_clearance_grade"], "FAIL_AMBIGUOUS")
        self.assertTrue(cs["verdict"]["cross_venue_audit"]["clause_basis_trap_detected"])

        zk = handler.handle({
            "mode": "zk_twin_witness",
            "prime_p": 257,
            "public_vars": ["val"],
            "private_vars": ["b0", "b1"],
            "public_inputs": {"val": 2},
            "constraints": [["b0 + 2 * b1", "val"]],
        })
        self.assertTrue(zk["ok"])
        self.assertTrue(zk["verdict"]["underconstrained"])
        self.assertNotEqual(zk["verdict"]["twin_witness"]["witness_1"], zk["verdict"]["twin_witness"]["witness_2"])


if __name__ == "__main__":
    unittest.main()
