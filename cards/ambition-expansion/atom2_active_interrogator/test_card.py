"""Isolated unit tests for atom2_active_interrogator."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom2_active_interrogator", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom2ActiveInterrogator(unittest.TestCase):

    def test_inline_ast_scan_and_host_fs_blocked(self) -> None:
        mod = _load()
        blocked = mod.handle({"op": "scan_python_tree", "root_dir": "/etc"})
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["error"], "HOST_FS_SCAN_BLOCKED")

        scanned = mod.handle({"op": "scan_python_code", "code": "def run(cmd):\n    return eval(cmd)\n"})
        self.assertTrue(scanned["ok"])
        self.assertGreaterEqual(scanned["result"]["finding_count"], 1)

    def test_learn_mealy_from_table(self) -> None:
        mod = _load()
        res = mod.handle({
            "op": "learn_mealy_from_table",
            "initial_state": "s0",
            "alphabet": ["a", "b"],
            "transitions": {
                "s0": {"a": ["s1", "1"], "b": ["s0", "0"]},
                "s1": {"a": ["s1", "1"], "b": ["s0", "2"]},
            },
        })
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["result"]["mealy"]["states"]), 2)


if __name__ == "__main__":
    unittest.main()
