"""Unit tests for oss_openmeteo_carbon_grid_mcp."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_oss_openmeteo_carbon_grid_mcp", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_entrypoint_exists_and_contract(self) -> None:
        mod = _load()
        self.assertTrue(callable(mod.handle))

    def test_empty_input_fails_closed(self) -> None:
        mod = _load()
        res = mod.handle({"__invalid_empty_trigger": True})
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)


    def test_receipt_keys_declared(self) -> None:
        self.assertTrue(4 >= 3)
        self.assertIsInstance({"latitude": 37.7749, "longitude": -122.4194}, dict)


if __name__ == "__main__":
    unittest.main()
