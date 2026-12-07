"""Isolated unit tests for atom7_causal_bandit_core."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom7_causal_bandit_core", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom7CausalBanditCore(unittest.TestCase):

    def test_synthetic_control_and_aipw(self) -> None:
        mod = _load()
        sc = mod.handle({
            "op": "synthetic_control",
            "treated_series": [10.0, 12.0, 14.0, 16.0, 26.0, 30.0],
            "donor_series": [[10.0, 12.0, 14.0, 16.0, 18.0, 20.0], [5.0, 6.0, 7.0, 8.0, 9.0, 10.0]],
            "pre_periods": 4,
            "placebo": False,
        })
        self.assertTrue(sc["ok"])
        self.assertGreater(sc["result"]["att_post"], 5.0)


if __name__ == "__main__":
    unittest.main()
