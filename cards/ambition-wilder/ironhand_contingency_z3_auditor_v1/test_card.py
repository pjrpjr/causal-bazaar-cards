import importlib.util
from pathlib import Path
import sys
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "ironhand_contingency_auditor_handler",
    Path(__file__).resolve().parent / "handler.py",
)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)
handle = _MOD.handle


class TestIronHandContingencyAuditor(unittest.TestCase):
    def test_fail_closed_invalid_keyword_and_out_of_range_bps(self) -> None:
        r_kw = handle({"keyword": "!!!", "include_tsa": False})
        self.assertFalse(r_kw["ok"])
        self.assertEqual(r_kw["error"], "invalid_keyword")

        r_banned = handle({"keyword": "invalid", "include_tsa": False})
        self.assertFalse(r_banned["ok"])
        self.assertEqual(r_banned["error"], "invalid_keyword")

        r_low_bps = handle({"keyword": "observability", "contingency_bps": 1000, "include_tsa": False})
        self.assertFalse(r_low_bps["ok"])
        self.assertIn("contingency_bps_out_of_range", r_low_bps["error"])

        r_high_bps = handle({"keyword": "observability", "contingency_bps": 5000, "include_tsa": False})
        self.assertFalse(r_high_bps["ok"])
        self.assertIn("contingency_bps_out_of_range", r_high_bps["error"])

        r_ic = handle({"keyword": "observability", "contingency_bps": 2500, "human_closer_bps": 2200, "include_tsa": False})
        self.assertFalse(r_ic["ok"])
        self.assertIn("human_closer_bps", r_ic["error"])

    def test_fail_closed_zero_live_prey(self) -> None:
        res = handle(
            {"keyword": "observability", "include_tsa": False},
            usaspending_fetcher=lambda kw, lim: [],
            hn_fetcher=lambda kw, lim: [],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "zero_live_prey_observed")

    def test_exact_fraction_ir_ic_conservation_and_distinct_targets(self) -> None:
        sample_a = [
            {
                "source": "api.usaspending.gov",
                "award_id": "AWD_BIG_01",
                "recipient_name": "Federal Cloud Corp",
                "agency": "Department of Defense",
                "award_amount_usd": 1_000_000.0,
                "description": "Observability platform renewal",
            },
            {
                "source": "api.usaspending.gov",
                "award_id": "AWD_TINY_02",
                "recipient_name": "Tiny Vendor LLC",
                "agency": "GSA",
                "award_amount_usd": 500.0,
                "description": "Small maintenance ticket",
            },
        ]
        sample_b = [
            {
                "source": "api.usaspending.gov",
                "award_id": "AWD_CYBER_99",
                "recipient_name": "Cyber Defense Inc",
                "agency": "DHS",
                "award_amount_usd": 4_250_000.0,
                "description": "SIEM license audit",
            }
        ]
        hn_sample = [
            {
                "source": "hn.algolia.com",
                "story_id": "hn_12345",
                "title": "Datadog renewal shock",
                "url": "https://news.ycombinator.com/item?id=12345",
                "points": 140,
                "num_comments": 95,
                "award_amount_usd": None,
            }
        ]
        res_a = handle(
            {"keyword": "observability", "contingency_bps": 3000, "human_closer_bps": 1500, "include_tsa": False},
            usaspending_fetcher=lambda kw, lim: sample_a,
            hn_fetcher=lambda kw, lim: hn_sample,
        )
        res_b = handle(
            {"keyword": "cybersecurity", "contingency_bps": 3500, "human_closer_bps": 1500, "include_tsa": False},
            usaspending_fetcher=lambda kw, lim: sample_b,
            hn_fetcher=lambda kw, lim: hn_sample,
        )
        self.assertTrue(res_a["ok"])
        self.assertTrue(res_b["ok"])
        self.assertTrue(res_a["portfolio_totals"]["exact_conservation_verified"])
        self.assertEqual(res_a["portfolio_totals"]["active_deals_count"], 1)
        self.assertEqual(res_a["portfolio_totals"]["infeasible_deals_count"], 1)
        self.assertEqual(res_a["portfolio_totals"]["total_recoverable_gross_usd"], 120000.0)
        self.assertEqual(res_a["portfolio_totals"]["total_client_retained_usd"], 84000.0)
        self.assertEqual(res_a["portfolio_totals"]["total_human_closer_usd"], 18000.0)
        self.assertEqual(res_a["portfolio_totals"]["total_ai_net_usd"], 18000.0)
        self.assertNotEqual(
            res_a["portfolio_totals"]["total_ai_net_usd"],
            res_b["portfolio_totals"]["total_ai_net_usd"],
        )


if __name__ == "__main__":
    unittest.main()
