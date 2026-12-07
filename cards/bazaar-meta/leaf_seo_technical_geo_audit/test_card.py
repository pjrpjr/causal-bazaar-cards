"""Unit tests for leaf_seo_technical_geo_audit (L0_leaf)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import socket
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("leaf_seo_tech_geo_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _public_dns(host: str, port: int) -> list:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class TestLeafSeoTechGeo(unittest.TestCase):
    def test_geo_audit_extracts_signals(self) -> None:
        mod = _load()

        def fake_get(url: str, timeout: float) -> tuple[int, str]:
            if url.endswith("/"):
                return 200, (
                    '<html><head><title>Acme Tool</title><meta name="description" content="Desc">'
                    '<link rel="canonical" href="https://acme.dev/">'
                    '<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Acme"}</script>'
                    '</head><body><h1>Acme</h1></body></html>'
                )
            if url.endswith("/llms.txt"):
                return 200, "# Acme\n- [Docs](https://acme.dev/docs): guide\n"
            if url.endswith("/robots.txt"):
                return 200, "User-agent: ClaudeBot\nDisallow: /\nUser-agent: GPTBot\nAllow: /\n"
            if url.endswith("/sitemap.xml"):
                return 200, "<urlset><url><loc>https://acme.dev/</loc></url></urlset>"
            if "tranco-list.eu" in url:
                return 200, json.dumps({"ranks": [{"date": "2026-12-06", "rank": 12345}]})
            return 404, ""

        res = mod.audit_domain_geo("acme.dev", transport=fake_get, dns_resolver=_public_dns)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ai_crawler_policy"]["ClaudeBot"], "blocked")
        self.assertEqual(res["ai_crawler_policy"]["GPTBot"], "allowed")
        self.assertTrue(res["llms_txt"]["live"])
        self.assertEqual(res["jsonld_types"], ["SoftwareApplication"])
        self.assertEqual(res["tranco_rank"], 12345)
        self.assertFalse(res["sitemap"]["has_compare_pages"])
        self.assertGreaterEqual(res["geo_readiness_score"], 80)

    def test_ssrf_and_waf_fail_closed(self) -> None:
        mod = _load()
        self.assertFalse(mod.audit_domain_geo("127.0.0.1")["ok"])
        self.assertFalse(mod.audit_domain_geo("localhost")["ok"])
        waf = mod.audit_domain_geo(
            "blocked.example",
            transport=lambda u, t: (200, "<title>Just a moment...</title>cf-browser-verification"),
            dns_resolver=_public_dns,
        )
        self.assertFalse(waf["ok"])
        self.assertEqual(waf["error"], "WAF_OR_UNREACHABLE")


if __name__ == "__main__":
    unittest.main()
