"""Isolated unit tests for atom5_formal_symbolic_core."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom5_formal_symbolic_core", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom5FormalSymbolicCore(unittest.TestCase):

    def test_exact_polytope_arbitrage_and_lp(self) -> None:
        mod = _load()
        res = mod.handle({
            "op": "verify_polytope_arb",
            "legs": [
                {"name": "A", "ask": "0.40", "bid": "0.38", "ask_size": "50"},
                {"name": "B", "ask": "0.50", "bid": "0.48", "ask_size": "50"},
            ],
            "exhaustive": True,
            "mutually_exclusive": True,
        })
        self.assertTrue(res["ok"])
        self.assertTrue(res["result"]["has_positive_arb"])
        self.assertEqual(len(res["result_sha256"]), 64)

        lp = mod.handle({
            "op": "exact_lp",
            "c": [3, 2],
            "a_ub": [[1, 1], [2, 1]],
            "b_ub": [4, 5],
        })
        self.assertTrue(lp["ok"])


if __name__ == "__main__":
    unittest.main()
