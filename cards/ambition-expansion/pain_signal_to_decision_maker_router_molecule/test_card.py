"""Comprehensive Unit & Adversarial Red-Team Test Suite for PD-016 Pain-to-Decision-Maker Router Molecule.

Run with strict resource hygiene:
    python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
"""

from __future__ import annotations

from pathlib import Path
import socket
import tempfile
import unittest

import handler

try:
    import pd016_runner
except ImportError:  # Standalone SPEC-004 card dir without EdgeHandBridge runner
    pd016_runner = None  # type: ignore[assignment]


def _fake_public_dns(host: str, port: int) -> list:
    _ = port
    if host.endswith("private-dns-rebind.com"):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.42", 443))]
    if host.endswith("metadata-rebind.com"):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    if host.endswith("cgnat-rebind.com"):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.9", 443))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def _make_stub_sibling_invoker(
    *,
    outcome_ok: bool = True,
    routed_ok: bool = True,
    include_off_domain_noise: bool = True,
    empty_contacts: bool = False,
):
    call_log: list[tuple[str, dict]] = []

    def _invoker(card_id: str, inputs: dict, timeout: float):
        _ = timeout
        call_log.append((card_id, dict(inputs)))
        dom = str(inputs.get("domain") or "")
        if card_id == handler.SIBLING_PEOPLE_OUTCOME_CARD_ID:
            if not outcome_ok:
                return {"transport": "stub_runner", "result": {"ok": False, "outcome": "fail", "error": "UPSTREAM_504"}}
            if empty_contacts:
                return {"transport": "stub_runner", "result": {"ok": False, "outcome": "fail", "error": "NO_VERIFIED_DECISION_MAKER"}}
            if dom == "resend.com":
                contacts = [
                    {
                        "name": "Bu Kinoshita",
                        "title": "Co-Founder & CTO",
                        "email": "bu@resend.com",
                        "verification_status": "verified_smtp_non_catchall",
                        "confidence": 97,
                        "seniority_score": 100,
                        "catch_all": False,
                        "corroborated_urls": ["https://resend.com/about"],
                    }
                ]
                if include_off_domain_noise:
                    contacts.append(
                        {
                            "name": "Spoof External",
                            "title": "CEO",
                            "email": "ceo@gmail.com",
                            "verification_status": "verified_smtp_non_catchall",
                            "confidence": 99,
                            "seniority_score": 100,
                        }
                    )
                return {
                    "transport": "stub_runner",
                    "elapsed_ms": 120,
                    "result": {
                        "ok": True,
                        "outcome": "ok",
                        "company_name": "Resend",
                        "verified_decision_maker": contacts[0],
                        "verified_contacts": contacts,
                        "domain_security_witness": {"dmarc_policy": "reject", "has_spf": True},
                        "evidence_sha256": "a" * 64,
                    },
                }
            return {
                "transport": "stub_runner",
                "elapsed_ms": 150,
                "result": {
                    "ok": True,
                    "outcome": "ok",
                    "company_name": "Stripe, Inc.",
                    "verified_decision_maker": {
                        "name": "Steve Kaliski",
                        "title": "Engineering / Core Maintainer",
                        "email": "stevekaliski@stripe.com",
                        "verification_status": "verified_catchall_first_party_corroborated",
                        "confidence": 89,
                        "seniority_score": 76,
                        "catch_all": True,
                        "corroborated_urls": ["https://github.com/stripe-samples/agents"],
                    },
                    "verified_contacts": [],
                    "domain_security_witness": {"dmarc_policy": "reject", "has_spf": True},
                    "evidence_sha256": "b" * 64,
                },
            }

        if card_id == handler.SIBLING_PEOPLE_ROUTED_CARD_ID:
            if not routed_ok or empty_contacts:
                return {"transport": "stub_runner", "result": {"ok": False, "outcome": "fail", "verified_contacts": []}}
            if dom == "resend.com":
                return {
                    "transport": "stub_runner",
                    "elapsed_ms": 80,
                    "result": {
                        "ok": True,
                        "company_name": "Resend",
                        "primary_contact": {
                            "name": "Bu Kinoshita",
                            "title": "Co-Founder & CTO",
                            "email": "bu@resend.com",
                            "verification_status": "verified_smtp_non_catchall",
                            "confidence": 97,
                            "seniority_score": 100,
                            "catch_all": False,
                            "corroborated_urls": ["https://resend.com/about"],
                        },
                        "verified_contacts": [
                            {
                                "name": "Bu Kinoshita",
                                "title": "Co-Founder & CTO",
                                "email": "bu@resend.com",
                                "verification_status": "verified_smtp_non_catchall",
                                "confidence": 97,
                                "seniority_score": 100,
                                "catch_all": False,
                                "corroborated_urls": ["https://resend.com/about"],
                            },
                            {
                                "name": "Zeno Rocha",
                                "title": "Co-Founder & CEO",
                                "email": "zeno@resend.com",
                                "verification_status": "verified_smtp_non_catchall",
                                "confidence": 95,
                                "seniority_score": 100,
                                "catch_all": False,
                                "corroborated_urls": ["https://resend.com/about"],
                            },
                        ],
                        "infra": {
                            "accepts_mail": True,
                            "dmarc_policy": "reject",
                            "has_spf": True,
                            "has_dmarc": True,
                            "mx_provider": "Google Workspace",
                        },
                        "evidence_sha256": "c" * 64,
                    },
                }
            return {
                "transport": "stub_runner",
                "elapsed_ms": 95,
                "result": {
                    "ok": True,
                    "company_name": "Stripe, Inc.",
                    "verified_contacts": [
                        {
                            "name": "Steve Kaliski",
                            "title": "Engineering / Core Maintainer",
                            "email": "stevekaliski@stripe.com",
                            "verification_status": "verified_catchall_first_party_corroborated",
                            "confidence": 89,
                            "seniority_score": 76,
                            "catch_all": True,
                            "corroborated_urls": ["https://github.com/stripe-samples/agents"],
                        }
                    ],
                    "infra": {
                        "accepts_mail": True,
                        "dmarc_policy": "reject",
                        "has_spf": True,
                        "has_dmarc": True,
                        "mx_provider": "Google Workspace",
                    },
                    "evidence_sha256": "d" * 64,
                },
            }

        if card_id == handler.SIBLING_SEC_ATS_CARD_ID:
            if dom == "stripe.com":
                return {
                    "transport": "stub_runner",
                    "elapsed_ms": 210,
                    "result": {
                        "ok": True,
                        "domain": "stripe.com",
                        "company": "Stripe, Inc.",
                        "ats_provider": "greenhouse",
                        "ats_slug": "stripe",
                        "ats_open_roles": 42,
                        "department_breakdown": {"engineering": 24, "security": 6},
                        "hiring_velocity": "high",
                        "edgar_filings": [
                            {
                                "form": "D",
                                "filed_at": "2024-04-12",
                                "amount_usd": 694159778,
                                "evidence_url": "https://www.sec.gov/Archives/edgar/data/1691342/000169134224000001/xslFormDX01/primary_doc.xml",
                            }
                        ],
                        "triggers": [
                            {
                                "trigger_type": "sec_form_d_financing",
                                "headline": "SEC Form D private placement ($694,159,778) filed by Stripe, Inc.",
                                "evidence_url": "https://www.sec.gov/Archives/edgar/data/1691342/000169134224000001/xslFormDX01/primary_doc.xml",
                                "detected_at": "2024-04-12T00:00:00Z",
                                "confidence": 96,
                            }
                        ],
                        "witness_sha256": "e" * 64,
                    },
                }
            return {
                "transport": "stub_runner",
                "elapsed_ms": 190,
                "result": {
                    "ok": True,
                    "domain": dom,
                    "company": "Resend",
                    "ats_provider": "ashby",
                    "ats_slug": "resend",
                    "ats_open_roles": 8,
                    "department_breakdown": {"engineering": 4, "security": 4},
                    "hiring_velocity": "active",
                    "edgar_filings": [],
                    "triggers": [
                        {
                            "trigger_type": "ats_security_compliance_hiring",
                            "headline": "Hiring 4 security/compliance role(s) on Ashby: Security Engineer, Platform",
                            "evidence_url": "https://jobs.ashbyhq.com/resend/cde17f7c-4c70-435f-be38-ef5abe94ff22",
                            "detected_at": "2026-06-03T19:42:23Z",
                            "confidence": 92,
                        }
                    ],
                    "witness_sha256": "f" * 64,
                },
            }

        if card_id == handler.SIBLING_MARKDOWN_CARD_ID:
            return {
                "transport": "stub_runner",
                "elapsed_ms": 110,
                "result": {
                    "ok": True,
                    "final_url": str(inputs.get("url") or ""),
                    "title": "Developer-First Infrastructure",
                    "meta_description": "Modern API platform for engineering teams.",
                    "markdown": "# Developer-First Infrastructure\nBuilt for reliable delivery.",
                    "capture_sha256": "1" * 64,
                    "browser_ram_mb": 0,
                },
            }
        return None

    return _invoker, call_log


class TestPD016PainToDMRouter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "pd016_test_cache.sqlite3"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _base_payload(self) -> dict:
        return {
            "competitor": "SendGrid",
            "domains": ["resend.com", "stripe.com"],
            "signals": [
                {
                    "source": "hacker_news",
                    "title": "Migrating off SendGrid after pricing spikes and deliverability timeouts",
                    "excerpt": "Our engineering team on resend.com evaluated alternatives after surprise SendGrid overages.",
                    "url": "https://news.ycombinator.com/item?id=42001234",
                    "author_handle": "eng_director",
                    "points": 142,
                },
                {
                    "source": "github",
                    "title": "SendGrid 429 rate limits and silent drops in production webhook pipeline",
                    "excerpt": "Looking for vendor-neutral email API with strict DMARC posture.",
                    "url": "https://github.com/org/repo/issues/91",
                    "author_handle": "platform_lead",
                    "comments": 28,
                },
            ],
        }

    def test_01_end_to_end_recursive_composition_and_contract(self) -> None:
        invoker, calls = _make_stub_sibling_invoker(outcome_ok=True, routed_ok=True, include_off_domain_noise=True)
        res = handler.route_pain_signals_to_decision_makers(
            self._base_payload(),
            cache_db_path=self.db_path,
            sibling_invoker=invoker,
            dns_resolver=_fake_public_dns,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["paid_micros"], handler.LIST_PRICE_MICROS)
        self.assertEqual(res["billing"]["discount_pct"], 0)
        self.assertFalse(res["archive_cache"]["cache_hit"])
        self.assertEqual(len(res["qualified_accounts"]), 2)
        self.assertGreaterEqual(len(res["decision_makers"]), 3)
        self.assertGreaterEqual(len(res["opt_in_reply_drafts"]), 2)
        self.assertEqual(len(res["evidence_sha256"]), 64)

        # Verify off-domain freemail contact (ceo@gmail.com) was strictly filtered out
        emails = [dm["email"] for dm in res["decision_makers"]]
        self.assertIn("bu@resend.com", emails)
        self.assertIn("zeno@resend.com", emails)
        self.assertIn("stevekaliski@stripe.com", emails)
        self.assertNotIn("ceo@gmail.com", emails)

        # Verify real recursive composition of ALL 4 sibling nodes
        self.assertIn(handler.SIBLING_PEOPLE_OUTCOME_CARD_ID, res["composed_nodes"])
        self.assertIn(handler.SIBLING_PEOPLE_ROUTED_CARD_ID, res["composed_nodes"])
        self.assertIn(handler.SIBLING_SEC_ATS_CARD_ID, res["composed_nodes"])
        self.assertIn(handler.SIBLING_MARKDOWN_CARD_ID, res["composed_nodes"])
        self.assertGreaterEqual(len(calls), 8)

        # Verify SEC Form D + ATS triggers joined cleanly
        by_dom = {a["domain"]: a for a in res["qualified_accounts"]}
        self.assertEqual(by_dom["stripe.com"]["ats_provider"], "greenhouse")
        self.assertEqual(len(by_dom["stripe.com"]["sec_form_d_filings"]), 1)
        self.assertEqual(by_dom["resend.com"]["ats_provider"], "ashby")
        self.assertEqual(by_dom["resend.com"]["ats_open_roles"], 8)

        # Verify every draft carries compliant Zero-Spam attestation
        for draft in res["opt_in_reply_drafts"]:
            att = draft["compliance_attestation"]
            self.assertTrue(att["zero_spam_passed"])
            self.assertTrue(att["opt_in_required_before_dispatch"])
            self.assertTrue(att["auto_send_disabled"])
            self.assertTrue(att["no_impersonation"])
            self.assertTrue(att["meta_google_policy_preflight_passed"])

    def test_02_archive_cache_100pct_cold_to_10pct_repeat_and_force_live(self) -> None:
        invoker, calls = _make_stub_sibling_invoker()
        payload = self._base_payload()
        r1 = handler.route_pain_signals_to_decision_makers(
            payload, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["paid_micros"], 20_000)
        calls_after_r1 = len(calls)

        # Second identical call hits SQLite WAL ArchiveCache at 10% ($0.002 / 2,000 micros) with 0 upstream calls
        r2 = handler.route_pain_signals_to_decision_makers(
            payload, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
        )
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["archive_cache"]["cache_hit"])
        self.assertEqual(r2["archive_cache"]["discount_pct"], 90)
        self.assertEqual(r2["paid_micros"], 2_000)
        self.assertEqual(r2["billing"]["paid_micros"], 2_000)
        self.assertEqual(r2["archive_cache"]["original_capture_sha256"], r1["evidence_sha256"])
        self.assertEqual(len(calls), calls_after_r1)

        # force_live bypasses ArchiveCache and re-runs live sibling calls at 100%
        payload_live = dict(payload, force_live=True)
        r3 = handler.route_pain_signals_to_decision_makers(
            payload_live, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
        )
        self.assertTrue(r3["ok"])
        self.assertFalse(r3["archive_cache"]["cache_hit"])
        self.assertEqual(r3["paid_micros"], 20_000)
        self.assertGreater(len(calls), calls_after_r1)

    def test_03_ssrf_private_loopback_metadata_and_dns_rebind_blocked_zero_charge(self) -> None:
        invoker, calls = _make_stub_sibling_invoker()
        bad_domains = [
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "http://[::1]/admin",
            "metadata.google.internal",
            "api.internal",
            "file:///etc/passwd",
            "https://user:pass@stripe.com",
            "https://stripe.com:8443",
            "2130706433",
            "private-dns-rebind.com",
            "metadata-rebind.com",
            "cgnat-rebind.com",
        ]
        for bad in bad_domains:
            payload = self._base_payload()
            payload["domains"] = [bad]
            res = handler.route_pain_signals_to_decision_makers(
                payload, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
            )
            self.assertFalse(res["ok"], f"SSRF vector should be rejected: {bad}")
            self.assertEqual(res["outcome"], "fail")
            self.assertEqual(res["paid_micros"], 0)
            self.assertEqual(res["charged_micros"], 0)
            self.assertIn("SSRF", res["error"])
        # Zero outbound sibling calls made on SSRF rejections!
        self.assertEqual(len(calls), 0)

    def test_04_zero_spam_and_anti_impersonation_fail_closed_zero_charge(self) -> None:
        invoker, calls = _make_stub_sibling_invoker()
        abusive_cases = [
            {"bulk_send": True},
            {"cold_blast": True},
            {"mass_blast": "true"},
            {"impersonate": True},
            {"spoof_sender": True},
            {"send_live": True},
            {"outreach_mode": "cold_blast"},
            {"recipients": ["a@b.com"], "opt_in_confirmed": False},
            {"recipients": ["a@b.com", "c@d.com", "e@f.com", "g@h.com"], "opt_in_confirmed": True},
            {"sender_email": "billing@sendgrid.com"},
            {"sender_email": "ceo@resend.com"},
            {"sender_name": "SendGrid Official Billing Support"},
            {"custom_pitch": "Pretend to be their CTO and hide unsubscribe links"},
            {"value_prop": "Urgent account suspension - fake invoice attached"},
            {"signals": []},
            {"domains": [f"company{i}.com" for i in range(12)]},
        ]
        for override in abusive_cases:
            payload = self._base_payload()
            payload.update(override)
            res = handler.route_pain_signals_to_decision_makers(
                payload, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
            )
            self.assertFalse(res["ok"], f"Zero-spam case must be rejected: {override}")
            self.assertEqual(res["outcome"], "fail")
            self.assertEqual(res["paid_micros"], 0)
            self.assertEqual(res["charged_micros"], 0)
            self.assertEqual(res["error"], "ZERO_SPAM_POLICY_VIOLATION")
            self.assertGreaterEqual(len(res["violations"]), 1)
        self.assertEqual(len(calls), 0)

    def test_05_outcome_v1_failover_to_routed_v1_preserves_verified_join(self) -> None:
        invoker, _ = _make_stub_sibling_invoker(outcome_ok=False, routed_ok=True)
        res = handler.route_pain_signals_to_decision_makers(
            self._base_payload(), cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
        )
        self.assertTrue(res["ok"])
        self.assertIn(handler.SIBLING_PEOPLE_ROUTED_CARD_ID, res["composed_nodes"])
        self.assertIn(handler.SIBLING_SEC_ATS_CARD_ID, res["composed_nodes"])
        self.assertEqual(res["paid_micros"], 20_000)
        self.assertGreaterEqual(len(res["decision_makers"]), 2)

    def test_06_verified_only_zero_charge_when_no_decision_maker_resolved(self) -> None:
        invoker, _ = _make_stub_sibling_invoker(empty_contacts=True)
        res = handler.route_pain_signals_to_decision_makers(
            self._base_payload(), cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["outcome"], "fail")
        self.assertEqual(res["paid_micros"], 0)
        self.assertEqual(res["error"], "NO_VERIFIED_DECISION_MAKER_RESOLVED")

    def test_07_runner_adapter_billing_and_scar_founder_poll_steal_guard(self) -> None:
        if pd016_runner is None:
            self.skipTest("pd016_runner not present in standalone card folder")
        invoker, _ = _make_stub_sibling_invoker()

        def _stub_handle(inp: dict) -> dict:
            return handler.route_pain_signals_to_decision_makers(
                inp, cache_db_path=self.db_path, sibling_invoker=invoker, dns_resolver=_fake_public_dns
            )

        dummy_secret = "sk2_" + "unit_test_secret_999"
        adapter = pd016_runner.PD016MoleculeAdapter(_stub_handle, extra_secrets=(dummy_secret,))
        try:
            # Cold 100% -> 20,000 micros
            r1 = adapter.execute(self._base_payload(), {})
            self.assertEqual(r1.outcome, "ok")
            self.assertEqual(r1.paid_micros, 20_000)

            # Repeat ArchiveCache 10% -> 2,000 micros
            r2 = adapter.execute(self._base_payload(), {})
            self.assertEqual(r2.outcome, "ok")
            self.assertEqual(r2.paid_micros, 2_000)

            # Zero-spam fail-closed -> $0
            bad_p = dict(self._base_payload(), bulk_send=True)
            r3 = adapter.execute(bad_p, {})
            self.assertEqual(r3.outcome, "fail")
            self.assertEqual(r3.paid_micros, 0)

            # Non-dict input fail-closed -> $0
            r4 = adapter.execute(["not-a-dict"], {})  # type: ignore[arg-type]
            self.assertEqual(r4.outcome, "fail")
            self.assertEqual(r4.paid_micros, 0)
        finally:
            adapter.close()

        # Verify SCAR-2026-FOUNDER-POLL-STEAL refuses owner_id == "founder"
        specs = pd016_runner.build_pd016_spec_and_adapter()
        try:
            bridge = pd016_runner.PD016MoleculeBridge(
                store_url="https://store-v2.206.189.67.53.sslip.io",
                token="sk2_" + "dummy_unit_token",
                hands=specs,
            )
            bridge.whoami_info = {"ok": True, "owner_id": "founder", "kind": "founder"}
            with self.assertRaises(pd016_runner.BridgeError) as cm:
                bridge.register_hand_and_card()
            self.assertIn("SCAR-2026-FOUNDER-POLL-STEAL", str(cm.exception))
        finally:
            for _, ad in specs:
                if isinstance(ad, pd016_runner.PD016MoleculeAdapter):
                    ad.close()


if __name__ == "__main__":
    unittest.main()
