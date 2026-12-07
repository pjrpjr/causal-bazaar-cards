"""Unit tests for bazaar_seo_serp_waterfall_live (L1_meta_routed)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("bazaar_seo_serp_waterfall_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBazaarSeoSerpWaterfall(unittest.TestCase):
    def test_byok_0pct_priority_and_secret_zero_leak(self) -> None:
        mod = _load()
        secret_tok = "tvly-secret-test-should-never-echo"

        def fake_tx(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, str]:
            if "api.tavily.com" in url:
                return 200, json.dumps({"results": [{"title": "Causal Bazaar vs treg", "url": "https://pjrpjr.github.io/bazaar-seo-geo/", "content": "ArchiveCache 10%"}]})
            if "suggestqueries.google.com" in url:
                return 200, json.dumps(["treg alternative", ["treg vs causal bazaar", "treg pricing"]])
            if "duckduckgo.com/ac" in url:
                return 200, json.dumps([{"phrase": "best mcp catalog api"}])
            if "hn.algolia.com" in url:
                return 200, json.dumps({"nbHits": 3, "hits": []})
            if "api.github.com" in url:
                return 200, json.dumps({"total_count": 12, "items": []})
            return 404, ""

        res = mod.run_serp_waterfall("treg alternative", byok={"tavily_api_key": secret_tok}, transport=fake_tx)
        self.assertTrue(res["ok"])
        self.assertEqual(res["served_by"], "byok:tavily")
        self.assertTrue(res["byok_used"])
        self.assertEqual(res["serp_count"], 1)
        self.assertEqual(res["keywords_count"], 3)
        self.assertNotIn(secret_tok, json.dumps(res))

    def test_osint_failover_and_anti_fake_200_miss_zero_charge(self) -> None:
        mod = _load()

        def ddg_waf(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, str]:
            if "html.duckduckgo.com" in url:
                return 200, "<title>Just a moment...</title>cf-browser-verification"
            return 0, "network down"

        miss = mod.run_serp_waterfall("best serp api", transport=ddg_waf)
        self.assertFalse(miss["ok"])
        self.assertEqual(miss["error"], "EMPTY_OR_BLOCKED_SERP")

    def test_ddg_waf_falls_back_to_stackexchange_and_wikipedia_osint(self) -> None:
        mod = _load()

        def se_wp_tx(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, str]:
            if "html.duckduckgo.com" in url:
                return 200, "<title>Just a moment...</title>cf-browser-verification"
            if "api.stackexchange.com" in url:
                return 200, json.dumps({"items": [{"title": "Best SERP API &amp; GEO", "link": "https://stackoverflow.com/questions/12345", "score": 9, "answer_count": 2}]})
            if "en.wikipedia.org" in url:
                return 200, json.dumps({"query": {"search": [{"title": "Search engine optimization", "snippet": "<span class=\"searchmatch\">SEO</span> overview"}]}})
            return 404, ""

        res = mod.run_serp_waterfall("best serp api", transport=se_wp_tx)
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["serp_count"], 2)
        self.assertEqual(res["served_by"], "osint:stackexchange")
        self.assertEqual(res["serp_results"][1]["url"], "https://en.wikipedia.org/wiki/Search_engine_optimization")


if __name__ == "__main__":
    unittest.main()
