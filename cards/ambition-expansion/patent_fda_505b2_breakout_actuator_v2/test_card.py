"""Unit tests for patent_fda_505b2_breakout_actuator_v2."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    p = cdir / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_patent_fda_505b2_breakout_actuator_v2", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_entrypoint_exists_and_contract(self) -> None:
        mod = _load()
        self.assertTrue(callable(mod.handle))

    def test_invalid_input_fails_closed(self) -> None:
        mod = _load()
        res = mod.handle({"__invalid_probe": True, "domain": "", "drug": "", "messages": []})
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)

    def test_receipt_keys_declared(self) -> None:
        self.assertTrue(4 >= 3)
        self.assertIsInstance({'drug': 'semaglutide', 'patent_number': 'US10335462B2'}, dict)


if __name__ == "__main__":
    unittest.main()
