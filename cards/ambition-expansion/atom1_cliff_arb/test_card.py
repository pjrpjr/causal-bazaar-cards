"""Isolated unit tests for atom1_cliff_arb."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom1_cliff_arb", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom1CliffArb(unittest.TestCase):

    def test_negative_price_dispatch_and_infer_floor(self) -> None:
        mod = _load()
        res = mod.handle({
            "op": "dispatch_neg_price",
            "prices": [-80.0, -60.0, 10.0, 120.0, 150.0, -50.0],
            "power_kw": 100.0,
            "battery_kwh": 100.0,
            "min_run_slots": 1,
            "fee_per_kwh": 0.005,
        })
        self.assertTrue(res["ok"])
        self.assertEqual(res["atom_id"], "atom1_cliff_arb")
        self.assertIn("result_sha256", res)
        self.assertIsInstance(res["result"], dict)


if __name__ == "__main__":
    unittest.main()
