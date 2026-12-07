"""Isolated unit & red-team tests for sec_form_d_funding_and_ats_trigger_quark (PD-015)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


def _public_dns_resolver(host: str, port: int) -> list[tuple[int, int, int, str, tuple[str, int]]]:
    _ = (host, port)
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


class TestSecFormDFundingAtsTriggerQuark(unittest.TestCase):
    def test_invalid_domains_and_ssrf_fail_closed_zero_charge(self) -> None:
        bad_inputs = [
            {"domain": ""},
            {"domain": "localhost"},
            {"domain": "127.0.0.1"},
            {"domain": "http://169.254.169.254/latest/meta-data"},
            {"domain": "internal.corp.local"},
            {"domain": "bad..domain.com"},
            {"domain": "file:///etc/passwd"},
            {"domain": "user:pass@stripe.com"},
            {"domain": "stripe.com:8080"},
        ]
        for payload in bad_inputs:
            res = handler.probe_company_triggers(payload, dns_resolver=_public_dns_resolver)
            self.assertFalse(res["ok"], f"Expected fail-closed for {payload}")
            self.assertEqual(res["outcome"], "fail")
            self.assertEqual(res["paid_micros"], 0)
            self.assertTrue(res["billing"]["waived"])

    def test_dns_resolving_to_private_ip_is_blocked(self) -> None:
        def _private_dns(_h: str, _p: int):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]

        res = handler.probe_company_triggers({"domain": "rebind.example.com"}, dns_resolver=_private_dns)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "INVALID_OR_BLOCKED_DOMAIN")
        self.assertEqual(res["paid_micros"], 0)

    def test_three_source_fusion_archive_cache_and_rfc3161(self) -> None:
        form_d_xml = (
            b'<?xml version="1.0"?>'
            b"<edgarSubmission>"
            b"<primaryIssuer><cik>0001691342</cik><entityName>Stripe, Inc.</entityName></primaryIssuer>"
            b"<industryGroup><industryGroupType>Other Technology</industryGroupType></industryGroup>"
            b"<relatedPersonsList><relatedPersonInfo>"
            b"<relatedPersonName><firstName>Patrick</firstName><lastName>Collison</lastName></relatedPersonName>"
            b"<relatedPersonRelationshipList><relationship>Executive Officer</relationship></relatedPersonRelationshipList>"
            b"</relatedPersonInfo></relatedPersonsList>"
            b"<typeOfFiling><dateOfFirstSale><value>2024-04-08</value></dateOfFirstSale></typeOfFiling>"
            b"<offeringSalesAmounts><totalOfferingAmount>694159778</totalOfferingAmount>"
            b"<totalAmountSold>694159778</totalAmountSold></offeringSalesAmounts>"
            b"</edgarSubmission>"
        )
        fake_tsr = b"\x30\x82\x01\x00\x30\x03\x02\x01\x00" + (b"\xaa" * 160)
        calls: list[str] = []

        def _mock_fetch(method: str, url: str, _hdrs: dict[str, str], _body: bytes | None, _to: float):
            calls.append(f"{method} {url}")
            if "keysTyped=" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {"hits": {"hits": [{"_id": "1691342", "_source": {"entity": "Stripe, Inc.", "rank": 12021}}]}}
                    ).encode(),
                )
            if "CIK0001691342.json" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {
                            "name": "Stripe, Inc.",
                            "filings": {
                                "recent": {
                                    "form": ["D", "8-K"],
                                    "filingDate": ["2024-04-12", "2024-02-01"],
                                    "accessionNumber": ["0001691342-24-000001", "0001691342-24-000000"],
                                    "primaryDocument": ["xslFormDX01/primary_doc.xml", "s8k.htm"],
                                    "items": ["06b", "5.02,1.01"],
                                }
                            },
                        }
                    ).encode(),
                )
            if url.endswith("/primary_doc.xml"):
                return 200, url, form_d_xml
            if "boards-api.greenhouse.io/v1/boards/stripe/departments" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {
                            "departments": [
                                {
                                    "name": "Security",
                                    "jobs": [
                                        {
                                            "id": 101,
                                            "title": "Staff Security Compliance Engineer",
                                            "company_name": "Stripe",
                                            "absolute_url": "https://stripe.com/jobs/search?gh_jid=101",
                                            "updated_at": "2026-12-01T12:00:00Z",
                                            "metadata": [],
                                        }
                                    ],
                                },
                                {
                                    "name": "Sales",
                                    "jobs": [
                                        {
                                            "id": 102,
                                            "title": "Enterprise Account Executive",
                                            "company_name": "Stripe",
                                            "absolute_url": "https://stripe.com/jobs/search?gh_jid=102",
                                            "updated_at": "2026-12-02T12:00:00Z",
                                            "metadata": [],
                                        }
                                    ],
                                },
                            ]
                        }
                    ).encode(),
                )
            if "hn.algolia.com" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {
                            "hits": [
                                {
                                    "objectID": "50765725",
                                    "title": "Stripe launches B2B CLI payments",
                                    "url": "https://stripe.com/blog/cli-pay",
                                    "points": 142,
                                    "num_comments": 31,
                                    "created_at": "2026-12-04T19:34:48Z",
                                }
                            ]
                        }
                    ).encode(),
                )
            if "timestamp.digicert.com" in url:
                return 200, url, fake_tsr
            return 404, url, b""

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cold = handler.probe_company_triggers(
                {"domain": "www.stripe.com"},
                dns_resolver=_public_dns_resolver,
                fetcher=_mock_fetch,
                tsa_fetcher=_mock_fetch,
                cache_db_path=db_path,
            )
            self.assertTrue(cold["ok"])
            self.assertEqual(cold["domain"], "stripe.com")
            self.assertEqual(cold["ats_provider"], "greenhouse")
            self.assertEqual(cold["ats_open_roles"], 2)
            self.assertFalse(cold["cache_hit"])
            self.assertEqual(cold["archive_cache_discount_pct"], 0)
            self.assertEqual(cold["paid_micros"], 12000)
            self.assertTrue(cold["rfc3161_tsa"]["ok"])
            self.assertEqual(cold["rfc3161_tsa"]["provider"], "digicert.com")
            self.assertEqual(cold["rfc3161_tsa"]["tsr_sha256"], hashlib.sha256(fake_tsr).hexdigest())
            self.assertTrue(any(f["form"] == "D" and f.get("amount_sold_usd") == 694159778 for f in cold["edgar_filings"]))
            self.assertTrue(any(t["trigger_type"] == "sec_form_d_financing" for t in cold["triggers"]))
            self.assertTrue(any(t["trigger_type"] == "ats_security_compliance_hiring" for t in cold["triggers"]))

            calls_after_cold = len(calls)
            warm = handler.probe_company_triggers(
                {"domain": "stripe.com"},
                dns_resolver=_public_dns_resolver,
                fetcher=_mock_fetch,
                tsa_fetcher=_mock_fetch,
                cache_db_path=db_path,
            )
            self.assertTrue(warm["ok"])
            self.assertTrue(warm["cache_hit"])
            self.assertEqual(warm["archive_cache_discount_pct"], 90)
            self.assertEqual(warm["paid_micros"], 1200)
            self.assertEqual(warm["witness_sha256"], cold["witness_sha256"])
            self.assertEqual(len(calls), calls_after_cold, "Warm ArchiveCache hit must perform zero upstream fetches")

    def test_zero_verifiable_signals_fail_closed_zero_charge(self) -> None:
        def _empty_fetch(_m: str, url: str, _h: dict[str, str], _b: bytes | None, _t: float):
            if "keysTyped=" in url or "hn.algolia.com" in url:
                return 200, url, json.dumps({"hits": {"hits": []} if "keysTyped=" in url else []}).encode()
            return 404, url, b""

        with tempfile.TemporaryDirectory() as td:
            res = handler.probe_company_triggers(
                {"domain": "quietcompany.example.com"},
                dns_resolver=_public_dns_resolver,
                fetcher=_empty_fetch,
                cache_db_path=Path(td) / "empty.sqlite3",
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "NO_VERIFIABLE_SIGNALS")
            self.assertEqual(res["paid_micros"], 0)
            self.assertTrue(res["billing"]["waived"])

    def test_sec_entity_filter_rejects_spv_and_prefix_false_positives(self) -> None:
        self.assertLess(
            handler._score_sec_entity_match(
                "Resendez Edward", ["resend"], allow_fund_vehicles=False, rank_val=42410
            ),
            0.0,
        )
        self.assertLess(
            handler._score_sec_entity_match(
                "Linear B Master Fund LP", ["linear"], allow_fund_vehicles=False, rank_val=1000
            ),
            0.0,
        )
        self.assertLess(
            handler._score_sec_entity_match(
                "LinearB, Inc.", ["linear"], allow_fund_vehicles=False, rank_val=3048
            ),
            0.0,
        )
        self.assertGreater(
            handler._score_sec_entity_match(
                "Vercel Inc.", ["vercel"], allow_fund_vehicles=False, rank_val=588
            ),
            90.0,
        )

    def test_empty_sec_filings_do_not_override_company_name(self) -> None:
        def _mock_fetch(_m: str, url: str, _h: dict[str, str], _b: bytes | None, _t: float):
            if "keysTyped=" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {"hits": {"hits": [{"_id": "1302995", "_source": {"entity": "Linear LLC", "rank": 8425416}}]}}
                    ).encode(),
                )
            if "CIK0001302995.json" in url:
                return 200, url, json.dumps({"name": "Linear LLC", "filings": {"recent": {"form": []}}}).encode()
            if "api.ashbyhq.com/posting-api/job-board/linear" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        {
                            "jobs": [
                                {
                                    "title": "Staff Engineer",
                                    "department": "Engineering",
                                    "team": "Product",
                                    "jobUrl": "https://jobs.ashbyhq.com/linear/1",
                                    "publishedAt": "2026-12-01T00:00:00Z",
                                }
                            ]
                        }
                    ).encode(),
                )
            return 404, url, b""

        with tempfile.TemporaryDirectory() as td:
            res = handler.probe_company_triggers(
                {"domain": "linear.app", "include_tsa": False},
                dns_resolver=_public_dns_resolver,
                fetcher=_mock_fetch,
                cache_db_path=Path(td) / "linear.sqlite3",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["company"], "Linear")
            self.assertEqual(res["edgar_filings"], [])

    def test_lever_ats_and_hn_ugc_spam_filter(self) -> None:
        self.assertFalse(
            handler._hn_hit_matches_target(
                {"url": "https://open.spotify.com/episode/123", "title": "SlimPeak Review", "points": 1},
                "spotify.com",
                ["spotify"],
            )
        )
        self.assertTrue(
            handler._hn_hit_matches_target(
                {"url": "https://engineering.atspotify.com/2026/01/post", "title": "Spotify ML infra", "points": 45},
                "spotify.com",
                ["spotify"],
            )
        )

        def _mock_lever(_m: str, url: str, _h: dict[str, str], _b: bytes | None, _t: float):
            if "api.lever.co/v0/postings/spotify" in url:
                return (
                    200,
                    url,
                    json.dumps(
                        [
                            {
                                "text": "VP of Security Engineering",
                                "hostedUrl": "https://jobs.lever.co/spotify/abc",
                                "createdAt": 1796072328947,
                                "categories": {"department": "Security", "team": "Infosec"},
                            }
                        ]
                    ).encode(),
                )
            return 404, url, b""

        with tempfile.TemporaryDirectory() as td:
            res = handler.probe_company_triggers(
                {"domain": "spotify.com", "include_tsa": False},
                dns_resolver=_public_dns_resolver,
                fetcher=_mock_lever,
                cache_db_path=Path(td) / "spotify.sqlite3",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["ats_provider"], "lever")
            self.assertEqual(res["ats_open_roles"], 1)
            self.assertTrue(any(t["trigger_type"] == "ats_security_compliance_hiring" for t in res["triggers"]))


if __name__ == "__main__":
    unittest.main()
