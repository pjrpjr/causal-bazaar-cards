"""Isolated unit tests for cash_mouth_myerson_menu_escrow."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("cm_myerson_handler", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_myerson_and_waterfall_conservation(self) -> None:
        mod = _load()
        res = mod.handle({"incumbent_monthly_cents": 2500, "unit_cogs_cents": 150, "gross_micros": 79_000_003})
        self.assertTrue(res["ok"])
        self.assertTrue(res["conservation_verified"])
        self.assertEqual(sum(x["amount_micros"] for x in res["waterfall_allocation"]), 79_000_003)
        self.assertTrue(res["myerson_menu"]["ic_ir_certificate"]["incentive_compatible"])

    def test_fail_closed_on_invalid_bps(self) -> None:
        mod = _load()
        res = mod.handle({"waterfall": [{"recipient_id": "a", "bps": 5000}]})
        self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
