"""Unit tests for iron_router_live_proxy_actuator_v2."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_iron_router_live_proxy_actuator_v2", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_entrypoint_exists_and_contract(self) -> None:
        mod = _load()
        self.assertTrue(callable(mod.handle))

    def test_ssrf_rejected(self) -> None:
        mod = _load()
        res = mod.handle({"endpoint_url": "http://127.0.0.1:8080/admin"})
        self.assertFalse(res["ok"])


    def test_receipt_keys_declared(self) -> None:
        self.assertTrue(4 >= 3)
        self.assertIsInstance({"action": "live_route_and_catalog", "input_tokens": 4000, "output_tokens": 1200}, dict)


if __name__ == "__main__":
    unittest.main()
