"""Unit tests for leaf_seo_suggest_intent (L0_leaf)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("leaf_seo_suggest_intent_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLeafSeoSuggestIntent(unittest.TestCase):
    def test_expand_intent_merges_and_scores(self) -> None:
        mod = _load()

        def fake_get(url: str, timeout: float) -> tuple[int, str]:
            if "suggestqueries.google.com" in url:
                return 200, json.dumps(["best serp api", ["best serp api", "serpapi vs dataforseo", "serpapi pricing"]])
            if "duckduckgo.com" in url:
                return 200, json.dumps([{"phrase": "serpapi alternative"}, {"phrase": "serpapi pricing"}])
            if "hn.algolia.com" in url:
                return 200, json.dumps({"nbHits": 42, "hits": [{"title": "Show HN: Fast SERP API", "objectID": "123", "points": 99}]})
            if "api.github.com" in url:
                return 200, json.dumps({"total_count": 18, "items": [{"full_name": "pjrpjr/bazaar-seo-geo", "stargazers_count": 5, "html_url": "https://github.com/pjrpjr/bazaar-seo-geo"}]})
            return 404, ""

        res = mod.expand_intent_leaf("best serp api", transport=fake_get)
        self.assertTrue(res["ok"])
        self.assertEqual(res["keywords_count"], 4)
        self.assertEqual(res["keywords"][0]["intent_bucket"], "comparison_high_intent")
        self.assertEqual(res["dev_signals"]["hn_hits"], 42)
        self.assertEqual(res["dev_signals"]["github_repos"], 18)
        self.assertEqual(len(res["evidence_sha256"]), 64)

    def test_fail_closed_on_empty_query_or_upstream_outage(self) -> None:
        mod = _load()
        self.assertFalse(mod.handle({"query": "   "})["ok"])
        self.assertFalse(mod.expand_intent_leaf("serp", transport=lambda u, t: (0, "timeout"))["ok"])


if __name__ == "__main__":
    unittest.main()
