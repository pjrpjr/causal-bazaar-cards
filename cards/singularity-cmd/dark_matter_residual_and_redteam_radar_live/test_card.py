"""Isolated offline unit tests for dark_matter_residual_and_redteam_radar_live handler."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_darkmatter_radar", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_modes_cache_zero_pii_and_void(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as tmp:
            vdb = Path(tmp) / "v.sqlite3"
            tdb = Path(tmp) / "t.sqlite3"
            mod._fa_store.ensure_seed_fallback(vdb)
            ctx = {"vault_db_path": str(vdb), "telemetry_db_path": str(tdb)}

            r1 = mod.handle({"mode": "ieepa_clawback", "limit": 5}, ctx)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["billing"]["price_micros_effective"], 120_000)

            r1_warm = mod.handle({"mode": "ieepa_clawback", "limit": 5}, ctx)
            self.assertTrue(r1_warm["ok"])
            self.assertEqual(r1_warm["billing"]["price_micros_effective"], 12_000)

            for m in ("item402_blowups", "japan_ma_undervalued", "pbm_industry_benchmarks", "redteam_kill_log"):
                rm = mod.handle({"mode": m, "limit": 5}, ctx)
                self.assertTrue(rm["ok"], msg=m)
                if m == "pbm_industry_benchmarks":
                    dumped = json.dumps(rm["data"])
                    self.assertNotIn("SEED MANUFACTURING CORP", dumped)

            r_bad = mod.handle({"mode": "ieepa_clawback", "ticker": "http://127.0.0.1"}, ctx)
            self.assertFalse(r_bad["ok"])
            self.assertEqual(r_bad["billing"]["price_micros_effective"], 0)


if __name__ == "__main__":
    unittest.main()
