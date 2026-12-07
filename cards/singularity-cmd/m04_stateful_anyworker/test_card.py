"""Isolated unit tests for m04_stateful_anyworker."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("m04_worker_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStatefulAnyWorker(unittest.TestCase):
    def test_fsm_transition_and_zero_secret_redaction(self) -> None:
        mod = _load()
        ok_res = mod.handle(
            {
                "action": "validate_transition",
                "from_state": "RUNNING",
                "to_state": "RETRY_BACKOFF",
                "attempt": 3,
                "payload": {"case_id": "c1", "nested": {"api_key": "secret123", "token": "tok_abc"}},
            }
        )
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["redacted_fields_count"], 2)
        self.assertEqual(ok_res["redacted_payload"]["nested"]["api_key"], "[REDACTED_ZERO_SECRET]")
        self.assertEqual(ok_res["retry_backoff_sec"], 40.0)

        bad_res = mod.handle({"action": "validate_transition", "from_state": "VERIFIED_DONE", "to_state": "RUNNING"})
        self.assertFalse(bad_res["ok"])
        self.assertFalse(bad_res["transition_valid"])

    def test_saas_escape_tco(self) -> None:
        mod = _load()
        res = mod.handle({"action": "saas_escape_tco", "vendors": ["datadog", "auth0"]})
        self.assertTrue(res["ok"])
        self.assertEqual(res["incumbent_monthly_usd"], 5450)
        self.assertGreater(res["tco_collapse_pct"], 90.0)


if __name__ == "__main__":
    unittest.main()
