"""Isolated offline unit tests for `bazaar_people_outcome_v1` & x402 exclusion compliance."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import handler


_X402_EXCLUDED_SUBSTRINGS = (
    "outbound email",
    "cold email",
    "sip trunk",
    "outbound call",
    "对外发信",
    "群发邮件",
    "外呼",
)


class TestBazaarPeopleOutcomeV1(unittest.TestCase):
    def test_card_yaml_respects_x402_catalog_rules_and_disjoint_hand_id(self) -> None:
        raw_yaml = (Path(__file__).resolve().parent / "card.yaml").read_text(encoding="utf-8")
        low = raw_yaml.lower()
        for bad in _X402_EXCLUDED_SUBSTRINGS:
            self.assertNotIn(bad, low)
        self.assertIn('hand_id: "h_bazaar_people_outcome_v1"', raw_yaml)
        self.assertIn("bazaar_people_routed_v1", raw_yaml)
        self.assertIn("agentmail_mailbox_io", raw_yaml)

    def test_end_to_end_outcome_synthesis_and_self_test_dispatch(self) -> None:
        calls: list[str] = []

        def fake_bazaar_invoke(cid: str, payload: dict[str, object], _idem: str, _max_m: int) -> dict[str, object]:
            calls.append(cid)
            if cid == "bazaar_people_routed_v1":
                return {
                    "ok": True,
                    "outcome": "ok",
                    "run_id": "run_l1_001",
                    "paid_micros": 25000,
                    "receipt_sig": "sig_l1",
                    "output": {
                        "ok": True,
                        "company_name": "Acme Robotics",
                        "verified_contacts": [
                            {
                                "email": "ada.lovelace@acme-robotics.com",
                                "name": "Ada Lovelace",
                                "title": "CTO",
                                "verification_status": "verified_smtp_non_catchall",
                                "confidence": 97,
                            }
                        ],
                    },
                }
            if cid == "us_zero_ram_web_markdown_fetch_live":
                return {
                    "ok": True,
                    "outcome": "ok",
                    "run_id": "run_web_001",
                    "paid_micros": 20000,
                    "receipt_sig": "sig_web",
                    "output": {
                        "ok": True,
                        "http_status": 200,
                        "final_url": "https://acme-robotics.com/",
                        "title": "Acme Robotics - Autonomous Fleet",
                        "markdown": "Acme Robotics automates warehouse logistics.",
                        "capture_sha256": "sha_web_123",
                    },
                }
            if cid == "us_tls_dnssec_dmarc_witness_live":
                return {
                    "ok": True,
                    "outcome": "ok",
                    "run_id": "run_tls_001",
                    "paid_micros": 20000,
                    "receipt_sig": "sig_tls",
                    "output": {
                        "domain": "acme-robotics.com",
                        "dmarc_policy": "reject",
                        "dnssec_ad_validated": True,
                        "has_spf": True,
                        "capture_sha256": "sha_tls_123",
                    },
                }
            if cid == "agentmail_mailbox_io":
                if payload.get("action") == "address":
                    return {
                        "ok": True,
                        "outcome": "ok",
                        "run_id": "run_am_addr",
                        "paid_micros": 20000,
                        "receipt_sig": "sig_am_addr",
                        "output": {"dedicated_subaddress": "w5gbs570gu+selftest_abc@agentmail.to"},
                    }
                return {
                    "ok": True,
                    "outcome": "ok",
                    "run_id": "run_am_send",
                    "paid_micros": 20000,
                    "receipt_sig": "sig_am_send",
                    "output": {"message_id": "<msg_123@agentmail.to>", "thread_id": "thd_123"},
                }
            raise AssertionError(f"Unexpected subcard: {cid}")

        def fake_http_get(url: str, _hdrs: dict[str, str] | None, _timeout: float) -> tuple[int, str, dict[str, str]]:
            if "boards-api.greenhouse.io" in url:
                return 200, json.dumps({"jobs": [{"title": "VP Revenue Operations"}, {"title": "Staff Platform Engineer"}]}), {}
            if "hn.algolia.com" in url:
                return 200, json.dumps({"hits": [{"title": "Acme Robotics Series B", "objectID": "42", "points": 180}]}), {}
            return 404, "", {}

        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "out.sqlite3"),
                "bazaar_invoke": fake_bazaar_invoke,
                "http_get": fake_http_get,
            }
            # CAN-SPAM gate: send_live without compliance_ack fails closed ($0)
            blocked = handler.handle({"domain": "acme-robotics.com", "outreach_mode": "send_live"}, ctx)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["error"], "COMPLIANCE_ACK_REQUIRED")
            self.assertEqual(blocked["billing"]["paid_micros"], 0)

            res = handler.handle(
                {"domain": "acme-robotics.com", "outreach_mode": "send_verified_self_test"},
                ctx,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["verified_decision_maker"]["email"], "ada.lovelace@acme-robotics.com")
            self.assertEqual(res["ats_open_roles"], 2)
            self.assertGreaterEqual(len(res["buying_triggers"]), 2)
            self.assertEqual(res["outreach_dispatch"]["status"], "dispatched")
            self.assertIn("Physical address:", res["outreach_draft"]["text"])
            self.assertEqual(res["billing"]["paid_micros"], 200000)
            self.assertEqual(res["billing"]["cogs_micros"], 105000)
            self.assertEqual(res["billing"]["gross_margin_micros"], 95000)
            self.assertEqual(
                set(calls),
                {
                    "bazaar_people_routed_v1",
                    "us_zero_ram_web_markdown_fetch_live",
                    "us_tls_dnssec_dmarc_witness_live",
                    "agentmail_mailbox_io",
                },
            )


if __name__ == "__main__":
    unittest.main()
