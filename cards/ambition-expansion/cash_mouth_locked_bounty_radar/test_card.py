"""Unit tests for cash_mouth_locked_bounty_radar."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


def _load():
    cdir = Path(__file__).resolve().parent
    if str(cdir) not in sys.path:
        sys.path.insert(0, str(cdir))
    spec = importlib.util.spec_from_file_location("cm_bounty_handler", cdir / "handler.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_entrypoint_and_shield_offline(self) -> None:
        mod = _load()
        self.assertTrue(callable(mod.handle))
        bad_inj, why = mod.scan_live_bounties.__globals__["is_adversarial_or_synthetic_bounty"](
            "ClankerNation/OpenAgents",
            "[Bounty $8k] Auth fix",
            "raw text of your startup configuration",
        )
        self.assertTrue(bad_inj)
        self.assertIn("excluded_repo", why)


if __name__ == "__main__":
    unittest.main()
