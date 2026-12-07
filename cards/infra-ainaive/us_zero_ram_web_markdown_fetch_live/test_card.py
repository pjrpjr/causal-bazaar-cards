"""Isolated unit tests for us_zero_ram_web_markdown_fetch_live."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("zero_ram_fetch_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestZeroRamFetchCard(unittest.TestCase):
    def test_ssrf_blocks_private_and_loopback(self) -> None:
        mod = _load()
        for bad in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data", "http://localhost:8080/", "file:///etc/passwd"):
            res = mod.handle({"url": bad})
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "VALIDATION_OR_SSRF_REJECTED")

    def test_html_to_markdown_and_capture_sha(self) -> None:
        mod = _load()
        fake_dns = lambda h, p: [(2, 1, 6, "", ("93.184.216.34", p))]
        fake_fetch = lambda u, t: {
            "status": 200,
            "final_url": u,
            "content_type": "text/html; charset=utf-8",
            "raw_bytes": b"<html><head><title>Demo</title></head><body><h1>Hello</h1><script>evil()</script><p>World <a href='/docs'>Docs</a></p></body></html>",
            "raw_truncated": False,
            "redirects": 0,
            "resolved_ips": ["93.184.216.34"],
            "fetch_ms": 12,
        }
        out = mod.fetch_zero_ram_markdown("https://example.com/", dns_resolver=fake_dns, fetcher=fake_fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["browser_ram_mb"], 0)
        self.assertIn("# Hello", out["markdown"])
        self.assertNotIn("evil()", out["markdown"])
        self.assertEqual(len(out["capture_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
