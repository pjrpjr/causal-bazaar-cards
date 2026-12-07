"""Isolated offline & adversarial tests for `bazaar_people_routed_v1`."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
import unittest

import handler


def _fake_doh(domain: str, rrtype: str, _timeout: float) -> list[str]:
    if domain == "nullmx.example" and rrtype == "MX":
        return ["0 ."]
    if rrtype == "MX":
        return ["1 aspmx.l.google.com."]
    if rrtype == "TXT":
        if domain.startswith("_dmarc."):
            return ['"v=DMARC1; p=reject; rua=mailto:dmarc@' + domain.replace("_dmarc.", "") + '"']
        return ['"v=spf1 include:_spf.google.com ~all"']
    return []


def _fake_http_get(url: str, _hdrs: dict[str, str] | None, _timeout: float) -> tuple[int, str, dict[str, str]]:
    if url.endswith("/team") and "acme-robotics.com" in url:
        html = (
            '<html><head><title>Team - Acme Robotics</title>'
            '<script type="application/ld+json">'
            '{"@type":"Person","name":"Ada Lovelace","jobTitle":"Chief Technology Officer","email":"ada.lovelace@acme-robotics.com"}'
            "</script></head><body>Contact ada.lovelace@acme-robotics.com</body></html>"
        )
        return 200, html, {}
    if url.endswith("/.well-known/security.txt") and "catchall-co.com" in url:
        return 200, "Contact: mailto:security@catchall-co.com\n", {}
    return 404, "", {}


def _fake_smtp_non_catchall(mx_host: str, _canary: str, target: str, _timeout: float) -> dict[str, object]:
    valid = target in {"ada.lovelace@acme-robotics.com", "alice@acme-robotics.com"}
    return {
        "mx_host": mx_host,
        "smtp_reachable": True,
        "canary_code": 550,
        "canary_msg": "5.1.1 No such user",
        "catch_all": False,
        "target_code": 250 if valid else 550,
        "target_msg": "2.1.5 OK" if valid else "5.1.1 Mailbox does not exist",
    }


def _fake_smtp_catchall(mx_host: str, _canary: str, _target: str, _timeout: float) -> dict[str, object]:
    return {
        "mx_host": mx_host,
        "smtp_reachable": True,
        "canary_code": 250,
        "canary_msg": "2.1.5 OK",
        "catch_all": True,
        "target_code": 250,
        "target_msg": "2.1.5 OK",
    }


class TestBazaarPeopleRoutedV1(unittest.TestCase):
    def test_first_hit_archive_cache_10pct_and_byok_key_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "people_cache.sqlite3")
            ctx_a = {
                "cache_db_path": db,
                "doh_query": _fake_doh,
                "http_get": _fake_http_get,
                "smtp_fn": _fake_smtp_non_catchall,
                "dns_resolver": lambda h, p: [],
            }
            r1 = handler.handle(
                {
                    "action": "find_email",
                    "domain": "acme-robotics.com",
                    "first_name": "Ada",
                    "last_name": "Lovelace",
                    "byok_keys": {"hunter": "secret_tenant_a_hunter_key"},
                    "_trace_id": "trace_tenant_a",
                },
                ctx_a,
            )
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["primary_email"], "ada.lovelace@acme-robotics.com")
            self.assertEqual(r1["billing"]["paid_micros"], 25000)
            self.assertFalse(r1["billing"]["cache_hit"])

            # Cross-tenant second call with DIFFERENT BYOK key & trace_id must hit 10% ArchiveCache (2500 micros)
            r2 = handler.handle(
                {
                    "action": "find_email",
                    "domain": "acme-robotics.com",
                    "first_name": "Ada",
                    "last_name": "Lovelace",
                    "byok_keys": {"apollo": "secret_tenant_b_apollo_key"},
                    "_trace_id": "trace_tenant_b",
                },
                ctx_a,
            )
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["billing"]["cache_hit"])
            self.assertEqual(r2["billing"]["paid_micros"], 2500)
            self.assertEqual(r2["billing"]["discount_pct"], 90)
            self.assertNotIn("secret_tenant_a_hunter_key", str(r2))

            # Verify archive_entries is append-only (UPDATE raises ABORT)
            conn = sqlite3.connect(db)
            try:
                with self.assertRaises(sqlite3.DatabaseError):
                    conn.execute("UPDATE archive_entries SET verified = 0")
            finally:
                conn.close()

    def test_dead_email_null_mx_off_domain_and_uncorroborated_catchall_waived_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "people_cache.sqlite3")
            ctx = {
                "cache_db_path": db,
                "doh_query": _fake_doh,
                "http_get": _fake_http_get,
                "smtp_fn": _fake_smtp_non_catchall,
                "dns_resolver": lambda h, p: [],
            }
            # Dead email -> 550 -> $0
            dead = handler.handle({"action": "verify_email", "email": "ghost@acme-robotics.com"}, ctx)
            self.assertFalse(dead["ok"])
            self.assertEqual(dead["outcome"], "fail")
            self.assertEqual(dead["billing"]["paid_micros"], 0)

            # Anti-treg off-domain former employer -> $0
            off = handler.handle({"action": "verify_email", "email": "alice@oldcompany.com", "domain": "acme-robotics.com"}, ctx)
            self.assertFalse(off["ok"])
            self.assertEqual(off["billing"]["paid_micros"], 0)
            self.assertEqual(off["verification"]["verification_status"], "off_domain_rejected")

            # RFC 7505 Null-MX -> $0
            nmx = handler.handle({"action": "discover_company", "domain": "nullmx.example"}, ctx)
            self.assertFalse(nmx["ok"])
            self.assertEqual(nmx["error"], "DOMAIN_NULL_MX_OR_NO_MX")
            self.assertEqual(nmx["billing"]["paid_micros"], 0)

            # Uncorroborated catch-all guess -> $0
            ca_ctx = dict(ctx, smtp_fn=_fake_smtp_catchall)
            ca_guess = handler.handle({"action": "verify_email", "email": "random.guess@catchall-co.com"}, ca_ctx)
            self.assertFalse(ca_guess["ok"])
            self.assertEqual(ca_guess["billing"]["paid_micros"], 0)

            # Corroborated published catch-all contact (`security.txt`) -> verified & billed
            ca_real = handler.handle({"action": "discover_company", "domain": "catchall-co.com"}, ca_ctx)
            self.assertTrue(ca_real["ok"])
            self.assertEqual(ca_real["primary_email"], "security@catchall-co.com")
            self.assertEqual(ca_real["billing"]["paid_micros"], 25000)

    def test_ssrf_private_ip_rejected_zero_charge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = handler.handle(
                {"action": "discover_company", "domain": "169.254.169.254"},
                {"cache_db_path": str(Path(td) / "c.sqlite3")},
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["billing"]["paid_micros"], 0)

    def test_table_batch_bills_only_verified_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "batch.sqlite3"),
                "doh_query": _fake_doh,
                "http_get": _fake_http_get,
                "smtp_fn": _fake_smtp_non_catchall,
                "dns_resolver": lambda h, p: [],
            }
            tbl = handler.handle(
                {
                    "action": "table",
                    "rows": [
                        {"action": "find_email", "domain": "acme-robotics.com", "first_name": "Ada", "last_name": "Lovelace"},
                        {"action": "verify_email", "email": "ghost@acme-robotics.com"},
                    ],
                },
                ctx,
            )
            self.assertTrue(tbl["ok"])
            self.assertEqual(tbl["rows_requested"], 2)
            self.assertEqual(tbl["rows_verified"], 1)
            self.assertEqual(tbl["rows_waived_zero_cost"], 1)
            self.assertEqual(tbl["billing"]["paid_micros"], 25000)


if __name__ == "__main__":
    unittest.main()
