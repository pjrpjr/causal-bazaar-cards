"""Isolated unit tests for atom8_streaming_spectral_core."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("handler_atom8_streaming_spectral_core", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom8StreamingSpectralCore(unittest.TestCase):

    def test_frequent_directions_sketch(self) -> None:
        mod = _load()
        res = mod.handle({
            "op": "frequent_directions",
            "rows": [
                [1.0, 0.0, 0.2, 0.1],
                [0.0, 1.0, 0.1, 0.2],
                [1.2, 0.1, 0.3, 0.0],
                [0.1, 1.1, 0.0, 0.3],
                [0.9, 0.2, 0.2, 0.1],
            ],
            "sketch_size": 2,
            "top_k": 2,
        })
        self.assertTrue(res["ok"])
        self.assertIn("singular_values", res["result"])
        self.assertEqual(len(res["result_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
