"""Isolated unit tests for saas_pricing_cliff_extractor_quark (SPEC-004)."""
from __future__ import annotations

import os
import socket
import tempfile
import unittest
from pathlib import Path

from handler import (
    CACHE_HIT_PRICE_MICROS,
    CARD_ID,
    LIST_PRICE_MICROS,
    extract_saas_pricing_cliff,
    handle,
)


class TestSaaSPricingCliffCard(unittest.TestCase):
    def test_decoy_stripping_fx_and_exact_fraction(self) -> None:
        html_doc = """
        <html>
          <head><title>Acme Pricing</title></head>
          <body>
            <h3>Pro</h3>
            <del>€99/user/month</del>
            <s>£79 per user/month</s>
            <div>€49 per user / month</div>
          </body>
        </html>
        """
        res = extract_saas_pricing_cliff({"pricing_html": html_doc, "seat_count": 50, "force_live": True})
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["billing_unit"], "per_seat")
        self.assertEqual(res["stripped_decoys_count"], 2)
        self.assertEqual(res["annual_incumbent_usd"], 31752.0)
        self.assertEqual(res["selfhost_annual_usd"], 72.0)
        self.assertEqual(res["exact_fractions"]["idiot_index"]["fraction"], "441/1")
        self.assertEqual(len(res["pricing_sha256"]), 64)

    def test_ssrf_and_fail_closed_zero_billing(self) -> None:
        bad = handle({"pricing_url": "http://169.254.169.254/latest/meta-data"})
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["paid_micros"], 0)
        self.assertEqual(bad["error"], "SSRF_OR_INVALID_URL")

        priv = extract_saas_pricing_cliff(
            {"pricing_url": "https://rebind.example.com/pricing"},
            dns_resolver=lambda h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", p))],
        )
        self.assertFalse(priv["ok"])
        self.assertEqual(priv["paid_micros"], 0)

        empty = handle({"pricing_html": "<p>Free $0</p>"})
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["paid_micros"], 0)

    def test_archive_cache_10pct_and_handle_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cb_pd008_") as td:
            old = os.environ.get("PD008_ARCHIVE_CACHE_DB")
            os.environ["PD008_ARCHIVE_CACHE_DB"] = str(Path(td) / "cache.sqlite3")
            try:
                first = handle({"pricing_markdown": "### Business\n~~$25/user/mo~~ $16 per user/month\nBilled yearly\n", "seat_count": 50})
                self.assertTrue(first["ok"], first)
                self.assertEqual(first["card_id"], CARD_ID)
                self.assertEqual(first["paid_micros"], LIST_PRICE_MICROS)
                self.assertEqual(first["annual_incumbent_usd"], 9600.0)
                self.assertEqual(first["exact_fractions"]["idiot_index"]["fraction"], "400/3")

                second = handle({"pricing_markdown": "### Business\n~~$25/user/mo~~ $16 per user/month\nBilled yearly\n", "seat_count": 50})
                self.assertTrue(second["ok"])
                self.assertTrue(second["archive_cache"]["cache_hit"])
                self.assertEqual(second["paid_micros"], CACHE_HIT_PRICE_MICROS)
                self.assertEqual(second["pricing_sha256"], first["pricing_sha256"])
            finally:
                if old is None:
                    os.environ.pop("PD008_ARCHIVE_CACHE_DB", None)
                else:
                    os.environ["PD008_ARCHIVE_CACHE_DB"] = old


if __name__ == "__main__":
    unittest.main()
