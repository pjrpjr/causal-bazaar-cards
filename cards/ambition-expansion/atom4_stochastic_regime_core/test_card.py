"""Isolated unit tests for atom4_stochastic_regime_core."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom4_stochastic_regime_core", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom4StochasticRegimeCore(unittest.TestCase):

    def test_parrondo_and_eprocess_regime_break(self) -> None:
        mod = _load()
        par = mod.handle({"op": "parrondo_exact_proof", "p_a": 0.495, "p_b1": 0.095, "p_b2": 0.745, "mod_m": 3})
        self.assertTrue(par["ok"])
        self.assertIn("result_sha256", par)

        series = [0.01 * ((i % 3) - 1) for i in range(40)] + [3.5 + 0.05 * i for i in range(20)]
        ep = mod.handle({"op": "eprocess_regime_break", "series": series, "alpha": 0.01, "baseline_window": 24})
        self.assertTrue(ep["ok"])
        self.assertIsInstance(ep["result"], dict)


if __name__ == "__main__":
    unittest.main()
