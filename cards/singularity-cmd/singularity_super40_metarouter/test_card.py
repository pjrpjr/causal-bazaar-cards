"""Isolated unit tests for singularity_super40_metarouter."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("super40_metarouter_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSuper40MetaRouter(unittest.TestCase):
    def test_waterfall_tiers_and_margin_breaker(self) -> None:
        mod = _load()
        # Missing required input -> 422 unbilled
        r422 = mod.handle({"job_id": "verify.domain", "required_inputs": ["domain"], "inputs": {}, "price_micros": 10000})
        self.assertFalse(r422["ok"])
        self.assertEqual(r422["status_code"], 422)
        self.assertEqual(r422["charged_micros"], 0)

        # Cache hit -> 10% repeat price, 100% margin
        rcache = mod.handle(
            {"job_id": "verify.domain", "required_inputs": ["domain"], "inputs": {"domain": "fastmesh.dev"}, "price_micros": 20000, "cache_hit": True}
        )
        self.assertTrue(rcache["ok"])
        self.assertEqual(rcache["selected_tier"], "ARCHIVE_CACHE")
        self.assertEqual(rcache["charged_micros"], 2000)
        self.assertEqual(rcache["margin_pct"], 100.0)

        # Margin breaker trips if wholesale COGS > 70% of price
        rbreak = mod.handle(
            {
                "job_id": "verify.domain",
                "required_inputs": ["domain"],
                "inputs": {"domain": "fastmesh.dev"},
                "price_micros": 10000,
                "free_tier_available": False,
                "wholesale_id": "monid:whois",
                "wholesale_cost_micros": 8500,
            }
        )
        self.assertFalse(rbreak["ok"])
        self.assertEqual(rbreak["error"], "MARGIN_CIRCUIT_BREAKER_TRIPPED")
        self.assertEqual(rbreak["charged_micros"], 0)


if __name__ == "__main__":
    unittest.main()
