#!/usr/bin/env python3
"""Unit tests for veritas_sec_gaap_smt_falsifier_pro."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestVeritasSecCard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        r1 = handler.handle({"ticker": ""})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["billing"]["charged_micros"], 0)
        r2 = handler.handle({"mode": "bad_mode"})
        self.assertFalse(r2["ok"])
        r3 = handler.handle({"cik": "not_a_cik"})
        self.assertFalse(r3["ok"])

    def test_verify_facts_exact_conservation_and_violation(self) -> None:
        ok_res = handler.handle({
            "mode": "verify_facts",
            "ticker": "TEST",
            "facts": {"assets": 1000, "liabilities": 600, "equity": 400, "net_income": 50, "operating_cash_flow": 45},
        })
        self.assertTrue(ok_res["ok"])
        self.assertTrue(ok_res["smt_conservation_audit"]["conserved"])

        bad_res = handler.handle({
            "mode": "verify_facts",
            "ticker": "TRAP",
            "facts": {
                "assets": 1000,
                "liabilities": 600,
                "equity": 400,
                "net_income": 300,
                "operating_cash_flow": 10,
                "restricted_debt_basket_cap": 100,
                "unrestricted_sub_transfers": 250,
            },
        })
        self.assertTrue(bad_res["ok"])
        self.assertFalse(bad_res["smt_conservation_audit"]["conserved"])
        ax = {v["axiom_id"] for v in bad_res["smt_conservation_audit"]["violated_axioms"]}
        self.assertIn("axiom_sloan_accrual_conservation_12pct", ax)
        self.assertIn("axiom_bond_covenant_basket_conservation", ax)

    def test_live_edgar_shape_with_mocked_http(self) -> None:
        fake_cf = {
            "entityName": "Test Corp",
            "facts": {
                "us-gaap": {
                    "Assets": {"units": {"USD": [{"form": "10-Q", "end": "2026-09-30", "accn": "0001-26-01", "val": 1000}]}},
                    "Liabilities": {"units": {"USD": [{"form": "10-Q", "end": "2026-09-30", "accn": "0001-26-01", "val": 600}]}},
                    "StockholdersEquity": {"units": {"USD": [{"form": "10-Q", "end": "2026-09-30", "accn": "0001-26-01", "val": 400}]}},
                }
            },
        }
        fake_subs = {"name": "Test Corp", "filings": {"recent": {"form": ["8-K"], "items": ["4.02"], "filingDate": ["2026-10-01"], "accessionNumber": ["0001-26-02"]}}}
        with patch.object(handler, "_http_get", side_effect=[(200, b'{"facts": ' + __import__("json").dumps(fake_cf["facts"]).encode() + b',"entityName":"Test Corp"}', "a" * 64), (200, __import__("json").dumps(fake_subs).encode(), "b" * 64)]):
            out = handler.handle({"cik": "0001375365"})
        self.assertTrue(out["ok"])
        self.assertTrue(out["smt_conservation_audit"]["conserved"])
        self.assertEqual(len(out["high_risk_8k_filings"]), 1)


if __name__ == "__main__":
    unittest.main()
