"""Isolated unit tests for atom6_graph_ot_core."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom6_graph_ot_core", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom6GraphOtCore(unittest.TestCase):

    def test_spfa_negative_cycle_and_sinkhorn_ot(self) -> None:
        mod = _load()
        cyc = mod.handle({
            "op": "spfa_negative_cycle",
            "edges": [["A", "B", -1.0], ["B", "C", -1.0], ["C", "A", -1.0]],
        })
        self.assertTrue(cyc["ok"])
        self.assertTrue(cyc["result"]["has_negative_cycle"])

        ot = mod.handle({
            "op": "sinkhorn_ot",
            "supply": [0.5, 0.5],
            "demand": [0.4, 0.6],
            "cost_matrix": [[0.1, 0.9], [0.8, 0.2]],
            "reg": 0.05,
        })
        self.assertTrue(ot["ok"])
        self.assertIn("transport_cost", ot["result"])


if __name__ == "__main__":
    unittest.main()
