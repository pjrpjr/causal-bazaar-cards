"""Comprehensive Unit & Adversarial Red-Team Test Suite for PD-014 AI Visibility Molecule.

Run with strict resource hygiene:
    python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import handler
try:
    import pd014_runner
except ImportError:  # Standalone SPEC-004 card dir without EdgeHandBridge runner
    pd014_runner = None  # type: ignore[assignment]


_SAMPLE_HOME_HTML = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AcmeCloud -- AI-Native Infrastructure &amp; Billing API</title>
  <meta name="description" content="Programmable cloud payments and agent billing infrastructure." />
  <link rel="canonical" href="https://acmecloud.io/" />
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Organization",
        "name": "AcmeCloud",
        "url": "https://acmecloud.io",
        "sameAs": ["https://github.com/acmecloud", "https://en.wikipedia.org/wiki/AcmeCloud"]
      },
      {
        "@type": "WebSite",
        "name": "AcmeCloud"
      },
      {
        "@type": ["SoftwareApplication", "Product"],
        "name": "AcmeCloud API"
      },
      {
        "@type": "FAQPage",
        "mainEntity": []
      }
    ]
  }
  </script>
</head>
<body>
  <main>
    <h1>Programmable AI Billing &amp; Cloud Infrastructure</h1>
    <p>AcmeCloud gives autonomous agents deterministic metering, cryptographic receipts, and zero-latency routing across global regions.</p>
    <h2>Why Engineering Teams Switch</h2>
    <p>Compare unit economics, developer SDK latency, and verifiable audit trails with instant OpenAPI documentation and structured markdown feeds.</p>
    <ul>
      <li><a href="/docs">Developer Documentation</a></li>
      <li><a href="/pricing">Transparent Pricing</a></li>
    </ul>
  </main>
</body>
</html>"""

_SAMPLE_ROBOTS = b"""# AcmeCloud robots.txt
User-agent: *
Allow: /
Disallow: /private/

User-agent: GPTBot
Disallow: /

User-agent: OAI-SearchBot
Allow: /
Crawl-delay: 2

User-agent: ClaudeBot
Disallow: /
Allow: /$

User-agent: PerplexityBot
Disallow: /admin

Sitemap: https://acmecloud.io/sitemap.xml
"""

_SAMPLE_LLMS = b"""# AcmeCloud

> Programmable AI billing, cryptographic metering, and zero-latency developer infrastructure.

## Docs
- [API Reference](https://acmecloud.io/docs/api)
- [Quickstart](https://acmecloud.io/docs/quickstart)
- [Pricing](https://acmecloud.io/pricing)
"""

_SAMPLE_LLMS_FULL = b"""# AcmeCloud Full Reference\n\n""" + (b"Detailed technical documentation for LLM ingestion and grounding. " * 20)

_SAMPLE_BING_RSS_Q1 = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
  <title>Bing: acmecloud documentation</title>
  <item><title>AcmeCloud Docs</title><link>https://docs.acmecloud.io/api</link><description>Official API reference for acmecloud.io</description></item>
  <item><title>RivalPay API</title><link>https://rivalpay.io/docs</link><description>Payments API by rivalpay.io</description></item>
</channel></rss>"""

_SAMPLE_BING_RSS_Q2 = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
  <title>Bing: acmecloud vs rivalpay</title>
  <item><title>RivalPay Comparison</title><link>https://rivalpay.io/compare</link><description>Why RivalPay wins enterprise billing</description></item>
</channel></rss>"""


def _make_stub_fetcher(
    *,
    home_status: int = 200,
    home_bytes: bytes = _SAMPLE_HOME_HTML,
    home_headers: dict[str, str] | None = None,
    robots_bytes: bytes = _SAMPLE_ROBOTS,
    llms_bytes: bytes = _SAMPLE_LLMS,
    llms_ct: str = "text/plain; charset=utf-8",
    llms_full_bytes: bytes = _SAMPLE_LLMS_FULL,
):
    call_log: list[str] = []

    def _fetcher(url: str, *, timeout: float = 10.0, max_bytes: int = 1_500_000, headers=None):
        _ = (timeout, max_bytes, headers)
        call_log.append(url)
        if url.endswith("/robots.txt"):
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "text/plain"}, "content_type": "text/plain", "raw_bytes": robots_bytes}
        if url.endswith("/llms.txt"):
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": llms_ct}, "content_type": llms_ct, "raw_bytes": llms_bytes}
        if url.endswith("/llms-full.txt"):
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "text/plain"}, "content_type": "text/plain", "raw_bytes": llms_full_bytes}
        if "bing.com/search" in url:
            body = _SAMPLE_BING_RSS_Q2 if "vs" in url else _SAMPLE_BING_RSS_Q1
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/xml"}, "content_type": "application/xml", "raw_bytes": body}
        if "hn.algolia.com" in url:
            hits = 120 if "acmecloud" in url else 40
            raw = json.dumps({"nbHits": hits, "hits": [{"title": "Show HN", "url": "https://acmecloud.io", "points": 99, "objectID": "1"}]}).encode()
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/json"}, "content_type": "application/json", "raw_bytes": raw}
        if "en.wikipedia.org" in url:
            hits = 25 if "acmecloud" in url else 10
            raw = json.dumps({"query": {"searchinfo": {"totalhits": hits}}}).encode()
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/json"}, "content_type": "application/json", "raw_bytes": raw}
        if "wikidata.org" in url:
            raw = json.dumps({"search": [{"id": "Q123456", "label": "AcmeCloud"}]}).encode()
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/json"}, "content_type": "application/json", "raw_bytes": raw}
        if "api.stackexchange.com" in url:
            raw = json.dumps({"items": [{"question_id": 1}, {"question_id": 2}], "total": 18}).encode()
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/json"}, "content_type": "application/json", "raw_bytes": raw}
        if "api.github.com" in url:
            raw = json.dumps({"total_count": 42 if "acmecloud" in url else 15}).encode()
            return {"ok": True, "status": 200, "final_url": url, "headers": {"content-type": "application/json"}, "content_type": "application/json", "raw_bytes": raw}
        # Default homepage
        hdrs = {"content-type": "text/html; charset=utf-8"}
        if home_headers:
            hdrs.update(home_headers)
        return {
            "ok": 200 <= home_status < 400,
            "status": home_status,
            "final_url": url,
            "headers": hdrs,
            "content_type": hdrs["content-type"],
            "raw_bytes": home_bytes,
        }

    return _fetcher, call_log


class TestPD014RobotsAndLlms(unittest.TestCase):
    def test_rfc9309_robots_precedence(self) -> None:
        parsed = handler.parse_robots_txt(_SAMPLE_ROBOTS.decode())
        m = parsed["matrix"]
        self.assertFalse(m["GPTBot"]["allowed"])
        self.assertEqual(m["GPTBot"]["rule_source"], "specific_agent")
        self.assertTrue(m["OAI-SearchBot"]["allowed"])
        self.assertEqual(m["OAI-SearchBot"]["crawl_delay"], 2.0)
        # Longest-match Allow: /$ beats Disallow: / on root "/"
        self.assertTrue(m["ClaudeBot"]["allowed"])
        self.assertEqual(m["ClaudeBot"]["matched_rule"], "Allow: /$")
        # PerplexityBot only disallows /admin, so / is allowed
        self.assertTrue(m["PerplexityBot"]["allowed"])
        # Google-Extended falls back to wildcard * Allow: /
        self.assertTrue(m["Google-Extended"]["allowed"])
        self.assertEqual(m["Google-Extended"]["rule_source"], "wildcard")
        self.assertEqual(parsed["sitemaps"], ["https://acmecloud.io/sitemap.xml"])

    def test_llms_txt_rejects_html_soft_404(self) -> None:
        html_fake = {
            "status": 200,
            "final_url": "https://spa.io/llms.txt",
            "content_type": "text/html; charset=utf-8",
            "raw_bytes": b"<!doctype html><html><body><div>Not found</div></body></html>",
        }
        missing = {"status": 404, "final_url": "https://spa.io/llms-full.txt", "content_type": "text/plain", "raw_bytes": b""}
        res = handler.evaluate_llms_txt(html_fake, missing)
        self.assertFalse(res["llms_txt_exists"])
        self.assertTrue(res["llms_txt_soft_404"])
        self.assertEqual(res["quality_score"], 0)


class TestPD014CoreProbeAndGuards(unittest.TestCase):
    def test_full_probe_sibling_compose_and_archive_cache_100_to_10_pct(self) -> None:
        fetcher, call_log = _make_stub_fetcher()

        def _fake_runner(url: str, timeout: float):
            _ = timeout
            return {
                "source": "bazaar_hand_runner:us_zero_ram_web_markdown_fetch_live",
                "card_id": "us_zero_ram_web_markdown_fetch_live",
                "runner_cache_hit": False,
                "markdown": "# Programmable AI Billing & Cloud Infrastructure\n\nAcmeCloud gives autonomous agents deterministic metering, cryptographic receipts, and zero-latency routing across global regions.\n\n## Why Engineering Teams Switch\n\nCompare unit economics, developer SDK latency, and verifiable audit trails with instant OpenAPI documentation and structured markdown feeds.",
                "title": "AcmeCloud",
                "word_count": 46,
                "capture_sha256": "a" * 64,
                "browser_ram_mb": 0,
            }

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            inp = {
                "domain": "https://www.acmecloud.io/docs",
                "queries": ["acmecloud documentation", "acmecloud vs rivalpay"],
                "competitors": ["rivalpay.io"],
            }
            res1 = handler.probe_ai_visibility(inp, http_fetcher=fetcher, runner_invoker=_fake_runner, cache_db_path=db)
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["domain"], "acmecloud.io")
            self.assertEqual(set(handler.PRIMARY_AI_BOTS) - set(res1["ai_crawler_matrix"].keys()), set())
            self.assertTrue(res1["llms_txt_status"]["llms_txt_exists"])
            self.assertTrue(res1["llms_txt_status"]["llms_full_txt_exists"])
            self.assertEqual(res1["llms_txt_status"]["quality_score"], 100)
            self.assertIn("Organization", res1["jsonld_types"])
            self.assertIn("FAQPage", res1["jsonld_types"])
            self.assertIn("SoftwareApplication", res1["jsonld_types"])
            self.assertTrue(res1["markdown_parity"]["sibling_node_invoked"])
            self.assertEqual(res1["markdown_parity"]["browser_ram_mb"], 0)
            self.assertEqual(res1["composed_nodes"], ["us_zero_ram_web_markdown_fetch_live"])
            self.assertGreater(res1["citation_share_pct"], 0.0)
            self.assertEqual(len(res1["citation_gaps"]), 1)
            self.assertEqual(res1["citation_gaps"][0]["query"], "acmecloud vs rivalpay")
            self.assertGreater(res1["readiness_score"], 75.0)
            self.assertEqual(len(res1["evidence_sha256"]), 64)
            # First call = 100% pricing ($0.008)
            self.assertFalse(res1["archive_cache"]["cache_hit"])
            self.assertEqual(res1["archive_cache"]["discount_pct"], 0)
            self.assertEqual(res1["archive_cache"]["effective_price_micros"], 8000)
            self.assertEqual(res1["paid_micros"], 8000)
            calls_after_first = len(call_log)
            self.assertGreater(calls_after_first, 5)

            # Second identical call = ArchiveCache HIT -> 0 network fetches, 10% repeat pricing ($0.0008), same original_capture_sha256!
            res2 = handler.probe_ai_visibility(inp, http_fetcher=fetcher, runner_invoker=_fake_runner, cache_db_path=db)
            self.assertTrue(res2["ok"])
            self.assertEqual(len(call_log), calls_after_first)
            self.assertTrue(res2["archive_cache"]["cache_hit"])
            self.assertEqual(res2["archive_cache"]["discount_pct"], 90)
            self.assertEqual(res2["archive_cache"]["effective_price_micros"], 800)
            self.assertEqual(res2["paid_micros"], 800)
            self.assertEqual(res2["archive_cache"]["original_capture_sha256"], res1["evidence_sha256"])
            self.assertEqual(res2["evidence_sha256"], res1["evidence_sha256"])

            # force_live=True bypasses cache -> 100% live again
            inp_live = dict(inp, force_live=True)
            res3 = handler.probe_ai_visibility(inp_live, http_fetcher=fetcher, runner_invoker=_fake_runner, cache_db_path=db)
            self.assertFalse(res3["archive_cache"]["cache_hit"])
            self.assertEqual(res3["paid_micros"], 8000)
            self.assertGreater(len(call_log), calls_after_first)

    def test_verified_only_fail_closed_cloudflare_403_and_fake_200_never_cached(self) -> None:
        cf_html = b"<!doctype html><html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue <script src='/cdn-cgi/challenge-platform/h/b/orchestrate'></script></body></html>"
        for status_code, hdrs in [
            (403, {"server": "cloudflare", "cf-mitigated": "challenge"}),
            (200, {"server": "cloudflare"}),  # Fake-200 JS challenge shell!
        ]:
            fetcher, _ = _make_stub_fetcher(home_status=status_code, home_bytes=cf_html, home_headers=hdrs)
            with tempfile.TemporaryDirectory() as td:
                db = Path(td) / "cache.sqlite3"
                res = handler.probe_ai_visibility({"domain": "walled-site.io"}, http_fetcher=fetcher, cache_db_path=db)
                self.assertFalse(res["ok"])
                self.assertEqual(res["outcome"], "fail")
                self.assertFalse(res["billable"])
                self.assertEqual(res["charged_micros"], 0)
                self.assertEqual(res["paid_micros"], 0)
                self.assertEqual(res["error"], "WAF_OR_BOT_CHALLENGE_BLOCKED")
                self.assertTrue(res["waf_signals"])
                # Must NEVER cache failures
                self.assertFalse(db.exists())

    def test_verified_only_fail_closed_empty_js_shell(self) -> None:
        empty_spa = b"<!doctype html><html><head><title>App</title></head><body><div id='root'></div><script>window.__BOOT__=1;</script></body></html>"
        fetcher, _ = _make_stub_fetcher(home_status=200, home_bytes=empty_spa)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            res = handler.probe_ai_visibility(
                {"domain": "blank-spa.io", "use_runner_markdown": False},
                http_fetcher=fetcher,
                cache_db_path=db,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["paid_micros"], 0)
            self.assertEqual(res["error"], "EMPTY_OR_JS_SHELL_BODY")
            self.assertFalse(db.exists())

    def test_ssrf_and_invalid_inputs_rejected_at_zero_cost(self) -> None:
        bad_inputs = [
            "not-a-dict",
            {"domain": ""},
            {"domain": "localhost"},
            {"domain": "127.0.0.1"},
            {"domain": "169.254.169.254"},
            {"domain": "metadata.google.internal"},
            {"domain": "stripe.com", "rogue_key": 1},
            {"domain": "stripe.com", "competitors": ["127.0.0.1"]},
        ]
        for bad in bad_inputs:
            res = handler.probe_ai_visibility(bad)  # type: ignore[arg-type]
            self.assertFalse(res["ok"])
            self.assertEqual(res["paid_micros"], 0)

        # Private DNS resolution blocked
        fake_dns = lambda h, p: [(2, 1, 6, "", ("10.0.0.1", p))]
        with self.assertRaises(ValueError):
            handler.validate_public_url("https://rebind-attack.io/", dns_resolver=fake_dns)


@unittest.skipIf(pd014_runner is None, "pd014_runner not co-located in standalone card dir")
class TestPD014RunnerIsolationAndBilling(unittest.TestCase):
    def test_adapter_maps_100pct_10pct_and_fail_closed_zero_billing(self) -> None:
        fetcher, _ = _make_stub_fetcher()
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            adapter = pd014_runner.PD014MoleculeAdapter(
                fn=lambda inp: handler.probe_ai_visibility(inp, http_fetcher=fetcher, cache_db_path=db),
                extra_secrets=("dummy_secret_value_" + "9" * 12,),
            )
            try:
                # 1. Fresh run -> outcome=ok, paid_micros=8000
                r1 = adapter.execute({"domain": "acmecloud.io", "use_runner_markdown": False}, {})
                self.assertEqual(r1.outcome, "ok")
                self.assertEqual(r1.paid_micros, 8000)

                # 2. Repeat run -> ArchiveCache hit -> outcome=ok, paid_micros=800
                r2 = adapter.execute({"domain": "acmecloud.io", "use_runner_markdown": False}, {})
                self.assertEqual(r2.outcome, "ok")
                self.assertEqual(r2.paid_micros, 800)

                # 3. Non-dict input -> fail closed $0
                r3 = adapter.execute(["bad"], {})
                self.assertEqual(r3.outcome, "fail")
                self.assertEqual(r3.paid_micros, 0)
            finally:
                adapter.close()

    def test_scar_2026_founder_poll_steal_hard_block(self) -> None:
        hands = pd014_runner.build_pd014_spec_and_adapter()
        try:
            bridge = pd014_runner.PD014MoleculeBridge(
                store_url="https://store-v2.206.189.67.53.sslip.io",
                token="dummy_test_token_" + "1" * 12,
                hands=hands,
            )
            bridge.whoami_info = {"owner_id": "founder", "kind": "external", "allow_ops": ["card", "hand"]}
            with self.assertRaises(pd014_runner.BridgeError) as ctx:
                bridge.register_hand_and_card()
            self.assertIn("SCAR-2026-FOUNDER-POLL-STEAL", str(ctx.exception))
        finally:
            for _, ad in hands:
                if isinstance(ad, pd014_runner.PD014MoleculeAdapter):
                    ad.close()


if __name__ == "__main__":
    unittest.main()
