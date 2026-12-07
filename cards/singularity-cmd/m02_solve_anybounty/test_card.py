"""Isolated unit tests for m02_solve_anybounty."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("m02_bounty_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSolveAnyBounty(unittest.TestCase):
    def test_score_bounty_ev(self) -> None:
        mod = _load()
        res = mod.handle(
            {
                "action": "score_bounty",
                "title": "[Bounty $1,500] Fix sqlite lock race in src/store.py",
                "issue_body": "See `Store.commit` in src/store.py with reproduction steps.",
                "labels": ["algora", "bug"],
                "language": "python",
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["payout_usd"], 1500.0)
        self.assertEqual(res["source_platform"], "algora")
        self.assertIn("src/store.py", res["mentioned_files"])
        self.assertGreater(res["ev_usd_per_hour"], 100.0)

    def test_verify_unified_diff_blocks_secrets_and_traversal(self) -> None:
        mod = _load()
        good = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def ping():\n"
            "-    return False\n"
            "+    return True\n"
        )
        self.assertTrue(mod.handle({"action": "verify_diff", "diff_text": good})["ok"])

        bad_secret = (
            "diff --git a/src/cfg.py b/src/cfg.py\n"
            "--- a/src/cfg.py\n"
            "+++ b/src/cfg.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-KEY = ''\n"
            "+KEY = '" + "gh" + "p_" + ("A" * 24) + "'\n"
        )
        res_bad = mod.handle({"action": "verify_diff", "diff_text": bad_secret})
        self.assertFalse(res_bad["ok"])
        self.assertIn("secret:github_token", res_bad["security_hits"])


if __name__ == "__main__":
    unittest.main()
