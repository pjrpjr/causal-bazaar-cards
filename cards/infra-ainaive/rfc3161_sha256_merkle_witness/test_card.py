"""Isolated unit tests for rfc3161_sha256_merkle_witness."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("merkle_witness_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMerkleWitnessCard(unittest.TestCase):
    def test_merkle_root_and_tamper_detection(self) -> None:
        mod = _load()
        res = mod.handle({"records": [{"k": 1}, {"k": 2}, {"k": 3}], "verify_index": 1})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proof_verified"])
        self.assertEqual(res["leaf_count"], 3)
        # Tamper with root -> must fail verification
        bad_root = "0" * 64
        self.assertFalse(mod.verify_inclusion_proof(res["leaf_hashes"][1], res["inclusion_proof"], bad_root))


if __name__ == "__main__":
    unittest.main()
