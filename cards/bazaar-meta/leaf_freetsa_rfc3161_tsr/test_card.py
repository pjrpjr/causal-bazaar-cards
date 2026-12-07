"""Isolated unit tests for L0_leaf leaf_freetsa_rfc3161_tsr."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("leaf_freetsa_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLeafFreeTSACard(unittest.TestCase):
    def test_valid_der_tsq_structure(self) -> None:
        mod = _load()
        digest = hashlib.sha256(b"causal-bazaar").hexdigest()
        res = mod.handle({"digest_sha256": digest, "submit_live": False})
        self.assertTrue(res["ok"])
        tsq_bytes = bytes.fromhex(res["tsq_der_hex"])
        self.assertEqual(len(tsq_bytes), 59)
        self.assertEqual(tsq_bytes[0], 0x30)  # ASN.1 SEQUENCE
        self.assertIn(bytes.fromhex(digest), tsq_bytes)

    def test_rejects_bad_digest(self) -> None:
        mod = _load()
        res = mod.handle({"digest_sha256": "not-hex"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "INVALID_DIGEST")


if __name__ == "__main__":
    unittest.main()
