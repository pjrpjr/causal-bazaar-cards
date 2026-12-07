#!/usr/bin/env python3
"""Run every card's isolated `test_card.py` in a fresh Python subprocess."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_all_card_tests(repo_root: Path = REPO_ROOT) -> tuple[bool, list[dict[str, object]]]:
    cards_root = repo_root / "cards"
    test_files = sorted(cards_root.glob("*/*/test_card.py"))
    results: list[dict[str, object]] = []
    all_ok = True
    for tf in test_files:
        rel = str(tf.relative_to(repo_root)).replace("\\", "/")
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(tf)],
            cwd=str(tf.parent),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ok = proc.returncode == 0
        if not ok:
            all_ok = False
        results.append(
            {
                "test": rel,
                "ok": ok,
                "returncode": proc.returncode,
                "elapsed_ms": elapsed_ms,
                "stderr": (proc.stderr or "").strip()[-600:],
            }
        )
    return all_ok, results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run all isolated per-card test_card.py suites.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    args = parser.parse_args(argv)
    ok, results = run_all_card_tests(Path(args.repo_root).expanduser().resolve())
    print(json.dumps({"ok": ok, "cards_tested": len(results), "results": results}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
