"""Unit tests for commoncrawl_tranco_authority_quark (PD-013)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_commoncrawl_tranco_authority_quark", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _public_dns(_host: str, _port: int):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.22.10", 443))]


class TestCommonCrawlTrancoAuthorityQuark(unittest.TestCase):
    def test_domain_normalization_and_ssrf_blocks(self) -> None:
        mod = _load_handler()
        self.assertEqual(mod.normalize_domain("https://www.Stripe.COM/pricing?x=1", dns_resolver=_public_dns), "stripe.com")
        self.assertEqual(mod.normalize_domain("www.docs.github.com.", dns_resolver=_public_dns), "docs.github.com")

        bad_inputs = [
            "",
            "http://127.0.0.1/admin",
            "169.254.169.254",
            "[::1]",
            "localhost",
            "internal-service.local",
            "db.prod.internal",
            "0x7f000001",
            "2130706433",
            "user:pass@stripe.com",
            "stripe.com;rm -rf /",
            "ftp://stripe.com/file",
            "stripe.com:8080",
        ]
        for raw in bad_inputs:
            res = mod.handle({"domain": raw}, dns_resolver=_public_dns)
            self.assertFalse(res["ok"], f"expected failure for {raw!r}")
            self.assertEqual(res["paid_micros"], 0)

        def _private_dns(_host: str, _port: int):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.1.5", 443))]

        ssrf_res = mod.handle({"domain": "internal-alias.example.com"}, dns_resolver=_private_dns)
        self.assertFalse(ssrf_res["ok"])
        self.assertEqual(ssrf_res["paid_micros"], 0)

    def test_live_aggregation_archive_cache_and_ttl_expiry(self) -> None:
        mod = _load_handler()
        calls: list[str] = []

        def fake_tx(url: str, _headers: dict[str, str], _timeout: float):
            calls.append(url)
            if "tranco-list.eu/api/ranks/domain/stripe.com" in url:
                return 200, {}, json.dumps(
                    {
                        "ranks": [
                            {"date": "2026-12-06", "rank": 225},
                            {"date": "2026-11-10", "rank": 260},
                        ]
                    }
                )
            if "index.commoncrawl.org/collinfo.json" in url:
                return 200, {}, json.dumps(
                    [
                        {"id": "CC-MAIN-2026-47", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index"},
                        {"id": "CC-MAIN-2026-43", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-43-index"},
                    ]
                )
            if "CC-MAIN-2026-47-index" in url:
                rows = [
                    json.dumps({"url": "https://stripe.com/", "timestamp": "20261110120000", "status": "200"}),
                    json.dumps({"url": "https://stripe.com/docs", "timestamp": "20261111120000", "status": "200"}),
                ]
                return 200, {}, "\n".join(rows)
            if "web.archive.org/cdx/search/cdx" in url:
                return 200, {}, json.dumps(
                    [["timestamp", "statuscode"], ["19961218234205", "200"], ["20261206035952", "200"]]
                )
            if "hn.algolia.com/api/v1/search" in url:
                return 200, {}, json.dumps({"nbHits": 1450, "hits": [{"title": "Stripe API", "points": 320, "objectID": "1"}]})
            if "api.github.com/search/repositories" in url:
                return 200, {"x-ratelimit-remaining": "9"}, json.dumps(
                    {"total_count": 2214, "items": [{"full_name": "stripe/stripe-python", "stargazers_count": 4100}]}
                )
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            ctx = {"cache_db_path": str(db_path)}

            cold = mod.handle({"domain": "https://www.stripe.com/docs", "cache_ttl_days": 14}, ctx=ctx, transport=fake_tx, dns_resolver=_public_dns)
            self.assertTrue(cold["ok"])
            self.assertEqual(cold["domain"], "stripe.com")
            self.assertEqual(cold["tranco_rank"], 225)
            self.assertEqual(cold["tranco_trend_30d"]["rank_delta_30d"], 35)
            self.assertEqual(cold["tranco_trend_30d"]["direction"], "improving")
            self.assertEqual(cold["cc_latest_index"], "CC-MAIN-2026-47")
            self.assertEqual(cold["cc_sample_count"], 2)
            self.assertEqual(cold["wayback_first_seen"], "1996-12-18T23:42:05Z")
            self.assertEqual(cold["wayback_snapshots"], 2)
            self.assertEqual(cold["hn_mentions"], 1450)
            self.assertEqual(cold["github_repo_mentions"], 2214)
            self.assertFalse(cold["cache_hit"])
            self.assertEqual(cold["archive_cache_ttl_days"], 14)
            self.assertEqual(cold["archive_cache_discount_pct"], 0)
            self.assertEqual(cold["paid_micros"], 10000)
            self.assertEqual(len(cold["evidence_sha256"]), 64)

            calls_before_warm = len(calls)
            warm = mod.handle({"domain": "stripe.com", "cache_ttl_days": 7}, ctx=ctx, transport=fake_tx, dns_resolver=_public_dns)
            self.assertEqual(len(calls), calls_before_warm)
            self.assertTrue(warm["ok"])
            self.assertTrue(warm["cache_hit"])
            self.assertEqual(warm["archive_cache_discount_pct"], 90)
            self.assertEqual(warm["paid_micros"], 1000)
            self.assertEqual(warm["cached_at_utc"], cold["cached_at_utc"])
            self.assertEqual(warm["evidence_sha256"], cold["evidence_sha256"])

            # Expire cache manually beyond 7d and verify collinfo cache stays warm while domain refreshes
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("UPDATE domain_authority_cache SET cached_at_epoch = ?", (time.time() - 8 * 86_400,))
                conn.commit()
            finally:
                conn.close()

            refreshed = mod.handle({"domain": "stripe.com", "cache_ttl_days": 7}, ctx=ctx, transport=fake_tx, dns_resolver=_public_dns)
            self.assertTrue(refreshed["ok"])
            self.assertFalse(refreshed["cache_hit"])
            new_calls = calls[calls_before_warm:]
            self.assertFalse(any("collinfo.json" in u for u in new_calls))

    def test_single_source_degradation_and_verified_only_empty_miss_gate(self) -> None:
        mod = _load_handler()

        def degraded_tx(url: str, _headers: dict[str, str], _timeout: float):
            if "tranco-list.eu" in url:
                return 200, {}, json.dumps({"ranks": [{"date": "2026-12-06", "rank": 5000}]})
            if "collinfo.json" in url:
                return 200, {}, json.dumps([{"id": "CC-MAIN-2026-47", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index"}])
            if "CC-MAIN-2026-47-index" in url:
                return 504, {}, "Gateway Timeout"
            if "web.archive.org" in url:
                return 200, {}, json.dumps([["timestamp", "statuscode"], ["20200101000000", "200"]])
            if "hn.algolia.com" in url:
                return 200, {}, json.dumps({"nbHits": 4, "hits": []})
            if "api.github.com" in url:
                return 429, {"x-ratelimit-remaining": "0"}, "rate limited"
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "degraded.sqlite3"
            res = mod.handle({"domain": "example.org"}, ctx={"cache_db_path": str(db_path)}, transport=degraded_tx, dns_resolver=_public_dns)
            self.assertTrue(res["ok"])
            self.assertEqual(res["tranco_rank"], 5000)
            self.assertEqual(res["cc_latest_index"], "CC-MAIN-2026-47")
            self.assertIsNone(res["cc_sample_count"])
            self.assertIsNone(res["github_repo_mentions"])
            self.assertEqual(res["paid_micros"], 10000)

        def empty_tx(url: str, _headers: dict[str, str], _timeout: float):
            if "tranco-list.eu" in url:
                return 404, {}, "Not Found"
            if "collinfo.json" in url:
                return 200, {}, json.dumps([{"id": "CC-MAIN-2026-47", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index"}])
            if "CC-MAIN-2026-47-index" in url:
                return 200, {}, ""
            if "web.archive.org" in url:
                return 200, {}, "[]"
            if "hn.algolia.com" in url:
                return 200, {}, json.dumps({"nbHits": 0, "hits": []})
            if "api.github.com" in url:
                return 200, {}, json.dumps({"total_count": 0, "items": []})
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "empty.sqlite3"
            empty_res = mod.handle({"domain": "ghost-no-signal.org"}, ctx={"cache_db_path": str(db_path)}, transport=empty_tx, dns_resolver=_public_dns)
            self.assertFalse(empty_res["ok"])
            self.assertEqual(empty_res["paid_micros"], 0)
            self.assertIsNone(mod._cache_get_domain(db_path, "ghost-no-signal.org", 14))

    def test_ed25519_witness_signing_if_openssl_present(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "keys"
            kdir.mkdir()
            priv = kdir / "wish90_ed25519.pem"
            pub = kdir / "wish90_ed25519_pub.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
            sig = mod._sign_ed25519("a" * 64, kdir)
            self.assertTrue(sig["signed"])
            self.assertTrue(sig["self_verified"])
            self.assertEqual(sig["algorithm"], "Ed25519")

    def test_permission_error_on_unreadable_root_paths(self) -> None:
        mod = _load_handler()

        class DeniedPath:
            def __init__(self, *_a, **_kw) -> None:
                pass

            def __truediv__(self, _other: str):
                return self

            def is_file(self) -> bool:
                raise PermissionError(13, "Permission denied")

            def is_dir(self) -> bool:
                raise PermissionError(13, "Permission denied")

        sig = mod._sign_ed25519("a" * 64, DeniedPath())  # type: ignore[arg-type]
        self.assertFalse(sig["signed"])
        self.assertEqual(sig["reason"], "ed25519_key_unavailable")

        orig_state_dir = mod.DEFAULT_RACKNERD_STATE_DIR
        try:
            mod.DEFAULT_RACKNERD_STATE_DIR = DeniedPath()  # type: ignore[assignment]
            resolved = mod._resolve_cache_db_path(None)
            self.assertTrue(str(resolved).endswith("commoncrawl_tranco_archive_cache.sqlite3"))
        finally:
            mod.DEFAULT_RACKNERD_STATE_DIR = orig_state_dir


if __name__ == "__main__":
    unittest.main()
