"""Isolated unit tests for fork_any_industry_cleanroom_live Causal Hand."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


class TestForkAnyIndustryCard(unittest.TestCase):
    def test_01_card_yaml_and_zero_self_deadlock(self) -> None:
        raw = (CARD_DIR / "card.yaml").read_text(encoding="utf-8")
        self.assertIn('card_id: "fork_any_industry_cleanroom_live"', raw)
        self.assertIn('layer: "L2_sovereign_organism"', raw)
        self.assertIn('tier: "curated"', raw)
        self.assertIn('scale: "civilization"', raw)
        handler.verify_zero_self_deadlock()
        self.assertEqual(len(handler.SUBCARDS), 6)

    def test_02_fail_closed_zero_spend_on_ssrf_and_invalid_inputs(self) -> None:
        with patch.object(handler, "_invoke_sibling", side_effect=AssertionError("forbidden on pre-gate failure")):
            for payload, err in (
                ("bad", "INVALID_INPUT_MUST_BE_OBJECT"),
                ({"unknown": 1}, "UNKNOWN_INPUT_KEYS"),
                ({"seat_count": True}, "INVALID_SEAT_COUNT"),
                ({"min_sequences": 5}, "INVALID_MIN_SEQUENCES"),
                ({"preset": "bad_preset"}, "UNSUPPORTED_PRESET"),
                ({"public_pricing_url": "http://169.254.169.254/latest/meta-data/"}, "URL_IP_LITERAL_FORBIDDEN"),
                ({"public_openapi_url": "http://localhost:8080/openapi.json"}, "URL_PRIVATE_HOST_FORBIDDEN"),
                ({"public_pricing_url": "https://user:pass@example.com/p"}, "URL_USERINFO_FORBIDDEN"),
            ):
                res = handler.handle(payload)
                self.assertFalse(res["ok"])
                self.assertEqual(res["error"], err)
                self.assertEqual(res["paid_micros"], 0)
                self.assertEqual(res["spend_micros"], 0)

    def test_03_composite_handle_with_mocked_siblings_and_ed25519(self) -> None:
        prices = {sc["card_id"]: sc["price_micros"] for sc in handler.SUBCARDS}

        def fake_sub(cid: str, _in: dict, _maxp: int, ik: str) -> dict:
            return {
                "ok": True,
                "card_id": cid,
                "run_id": f"r_mock_{cid[:8]}",
                "outcome": "ok",
                "paid_micros": prices[cid],
                "output": {"ok": True, "http_status": 200, "verification": {"conserved": True, "merkle_root": "abc"}},
            }

        with tempfile.TemporaryDirectory() as tmp:
            res = handler.handle(
                {"preset": "openstatus", "seat_count": 5, "min_sequences": 50, "include_tsa": False},
                ctx={"subcard_invoker": fake_sub, "key_dir": tmp},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["economics"]["price_micros"], 350000)
            self.assertEqual(res["economics"]["cogs_micros"], 205000)
            self.assertEqual(res["economics"]["gross_margin_micros"], 145000)
            self.assertEqual(res["conformance"]["equivalence_rate_pct"], 100.0)
            self.assertTrue(res["witness"]["ed25519"]["self_verified"])
            self.assertEqual(len(res["used_cards"]), 6)


if __name__ == "__main__":
    unittest.main()
