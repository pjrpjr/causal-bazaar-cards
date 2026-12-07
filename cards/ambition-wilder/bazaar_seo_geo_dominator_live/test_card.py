"""Unit tests for bazaar_seo_geo_dominator_live (L2_sovereign_organism)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import unittest
import xml.etree.ElementTree as ET


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("bazaar_seo_geo_dominator_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _public_dns(host: str, port: int) -> list:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class TestBazaarSeoGeoDominator(unittest.TestCase):
    def test_end_to_end_scan_compile_tg008_and_merkle(self) -> None:
        mod = _load()

        def fake_get(url: str, timeout: float) -> tuple[int, str]:
            if url.endswith("/"):
                return 200, "<html><head><title>Competitor</title></head><body><h1>Hi</h1></body></html>"
            if url.endswith("/llms.txt"):
                return 404, ""
            if url.endswith("/robots.txt"):
                return 200, "User-agent: GPTBot\nDisallow: /\n"
            if url.endswith("/sitemap.xml"):
                return 200, "<urlset><url><loc>https://peer.example/</loc></url></urlset>"
            if "tranco-list.eu" in url:
                return 200, json.dumps({"ranks": [{"rank": 54321}]})
            if "hn.algolia.com" in url:
                return 200, json.dumps({"nbHits": 11})
            return 404, ""

        res = mod.run_geo_dominator(
            brand_name="Causal Bazaar",
            peers=[{"name": "PeerX", "domain": "peer.example"}],
            transport=fake_get,
            dns_resolver=_public_dns,
            sibling_invoker=lambda cid, inp: {"ok": True, "tranco_rank": 123, "readiness_score": 88.5, "evidence_sha256": "abc"},
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["tg008_compliant"])
        self.assertIn("commoncrawl_tranco_authority_quark", res["recursive_nodes"])
        self.assertIn("ai_visibility_citation_gap_molecule", res["recursive_nodes"])
        self.assertEqual(res["sibling_telemetry"]["ai_visibility_citation_gap_molecule"]["summary"]["readiness_score"], 88.5)
        self.assertEqual(len(res["merkle_root"]), 64)
        self.assertEqual(len(res["dossier_sha256"]), 64)
        self.assertIn("missing_llms_txt", res["gaps_detected"]["peer.example"])
        self.assertIn("blocks_ai_bots:GPTBot", res["gaps_detected"]["peer.example"])

        art = res["artifacts"]
        self.assertLess(len(art["index_html"].encode("utf-8")), 50_000)
        self.assertIn("#FBFBF8", art["index_html"])
        self.assertIn("#118453", art["index_html"])
        self.assertNotRegex(art["index_html"], re.compile(r"<script[^>]+src=", re.I))
        self.assertIn("compare/peerx-vs-causal-bazaar.html", art["compare_pages"])
        ET.fromstring(art["sitemap_xml"])

    def test_rejects_ssrf_all_peers_fail_closed(self) -> None:
        mod = _load()
        res = mod.run_geo_dominator(peers=[{"name": "Local", "domain": "127.0.0.1"}])
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "ALL_PEERS_FAILED")


if __name__ == "__main__":
    unittest.main()
