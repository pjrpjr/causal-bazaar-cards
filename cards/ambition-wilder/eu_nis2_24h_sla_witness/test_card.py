"""Isolated unit tests for eu_nis2_24h_sla_witness."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("nis2_sla_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestEUNis2SlaCard(unittest.TestCase):
    def test_statutory_deadlines_and_art21_gap(self) -> None:
        mod = _load()
        res = mod.handle(
            {
                "entity_name": "Acme Grid AG",
                "entity_class": "essential",
                "detected_at_utc": "2026-12-07T10:00:00Z",
                "evaluated_at_utc": "2026-12-07T16:00:00Z",
                "art21_controls_present": ["risk_analysis", "incident_handling"],
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["early_warning_deadline_utc"], "2026-12-08T10:00:00Z")
        self.assertEqual(res["incident_notification_deadline_utc"], "2026-12-10T10:00:00Z")
        self.assertFalse(res["early_warning_breached"])
        self.assertEqual(res["hours_to_24h_deadline"], 18.0)
        self.assertEqual(res["art21_coverage_pct"], 20.0)
        self.assertEqual(res["statutory_penalty_ceiling"]["max_eur"], 10_000_000)
        self.assertEqual(len(res["dossier_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
