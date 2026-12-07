"""Isolated unit tests for zero_box_precog_multi_registry_v1."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("precog_card_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPrecogCard(unittest.TestCase):
    def test_valid_live_shape_and_fail_closed(self) -> None:
        mod = _load_handler()

        def stub_fetch(url: str, *, method: str = "GET", payload=None, timeout_s: int = 10):
            _ = (method, payload, timeout_s)
            if "api.hyperliquid.xyz" in url:
                body = [
                    {"universe": [{"name": "BTC"}, {"name": "SOL"}]},
                    [
                        {"funding": "0.0001", "markPx": "95000", "openInterest": "200"},
                        {"funding": "0.00001", "markPx": "190", "openInterest": "1000"},
                    ],
                ]
                return 200, json.dumps(body).encode("utf-8")
            if "gamma-api.polymarket.com" in url:
                body = [
                    {
                        "slug": "fed-cut-test",
                        "question": "Will Fed cut 25bps?",
                        "outcomePrices": ["0.48", "0.50"],
                        "liquidityNum": 12000,
                    }
                ]
                return 200, json.dumps(body).encode("utf-8")
            if "clinicaltrials.gov" in url:
                body = {
                    "studies": [
                        {
                            "protocolSection": {
                                "identificationModule": {"nctId": "NCT00000001"},
                                "statusModule": {"overallStatus": "TERMINATED"},
                                "conditionsModule": {"conditions": ["Oncology"]},
                                "sponsorCollaboratorsModule": {"leadSponsor": {"name": "BioTest", "class": "INDUSTRY"}},
                            }
                        }
                    ]
                }
                return 200, json.dumps(body).encode("utf-8")
            if "api.fda.gov" in url:
                return 200, json.dumps({"results": [{"recall_number": "D-001", "recalling_firm": "PharmaX"}]}).encode("utf-8")
            return 404, b""

        res = mod.handle({"min_hl_apr_pct": 25.0, "polymarket_limit": 10, "min_edge_bps": 100}, {"http_fetch": stub_fetch})
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["hl_dislocations"]), 1)
        self.assertEqual(res["hl_dislocations"][0]["coin"], "BTC")
        self.assertEqual(len(res["polymarket_polytopes"]), 1)
        self.assertEqual(res["polymarket_polytopes"][0]["edge_bps"], 200)
        self.assertEqual(len(res["clinical_fda_catalysts"]["trials"]), 1)
        self.assertTrue(res["billing"]["billable"])

        bad_ssrf = mod.handle({"target_url": "http://127.0.0.1:8080/admin"}, {"http_fetch": stub_fetch})
        self.assertFalse(bad_ssrf["ok"])
        self.assertEqual(bad_ssrf["billing"]["charge_micros"], 0)

        bad_range = mod.handle({"min_hl_apr_pct": -5.0}, {"http_fetch": stub_fetch})
        self.assertFalse(bad_range["ok"])
        self.assertEqual(bad_range["billing"]["charge_micros"], 0)


if __name__ == "__main__":
    unittest.main()
