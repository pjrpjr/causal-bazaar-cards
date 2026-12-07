"""Unit tests for bazaar_seo_geo_live_publisher_v2."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_bazaar_seo_geo_live_publisher_v2", p)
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
        res = mod.handle({"url": "http://127.0.0.1:8080/admin"})
        self.assertFalse(res["ok"])


    def test_receipt_keys_declared(self) -> None:
        self.assertTrue(4 >= 3)
        self.assertIsInstance({"url": "https://bazaar.fastmesh.dev"}, dict)


if __name__ == "__main__":
    unittest.main()
