#!/usr/bin/env python3
"""Ephemeral isolated worker shim executed per card invocation by `bazaar-hand-runner`.

Runs in a fresh Python `-I` process with OS memory limits (`RLIMIT_AS` on Linux) and exits
immediately after returning a single JSON payload on stdout — guaranteeing strictly `0 MB`
idle RAM retention across 1,000-5,000+ hosted Causal Hands.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
from typing import Any


def _apply_linux_limits(max_memory_mb: int) -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        # Virtual address space budget (allow generous room for Python 3.12 shared libs/mmap while capping runaway allocs)
        as_bytes = max(int(max_memory_mb) * 6, 384) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (as_bytes, as_bytes))
    except Exception:
        pass


def _peak_rss_kb() -> int:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # Linux reports ru_maxrss in KiB; macOS reports in bytes
    if sys.platform == "darwin":
        return int(usage.ru_maxrss // 1024)
    return int(usage.ru_maxrss)


def main() -> int:
    t0 = time.monotonic()
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stdout.write(json.dumps({"ok": False, "error": "EMPTY_WORKER_STDIN"}))
        return 1

    try:
        req = json.loads(raw)
        card_dir = Path(req["card_dir"]).resolve()
        entrypoint = str(req.get("entrypoint") or "handler.py:handle")
        inputs = req.get("inputs") if isinstance(req.get("inputs"), dict) else {}
        ctx = req.get("ctx") if isinstance(req.get("ctx"), dict) else {}
        max_memory_mb = int(req.get("max_memory_mb") or 64)

        _apply_linux_limits(max_memory_mb)

        ep_file, ep_func = entrypoint.split(":", 1)
        handler_path = (card_dir / ep_file).resolve()
        if not str(handler_path).startswith(str(card_dir)):
            raise ValueError("Entrypoint escapes card directory")
        if not handler_path.is_file():
            raise FileNotFoundError(f"Handler not found: {handler_path}")

        # Allow card-local helper modules without polluting parent daemon
        sys.path.insert(0, str(card_dir))
        os.chdir(str(card_dir))

        spec = importlib.util.spec_from_file_location("causal_hand_ephemeral", handler_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load module spec from {handler_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, ep_func)

        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        accepts_ctx = len(params) >= 2 or any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        result = fn(inputs, ctx) if accepts_ctx else fn(inputs)
        if not isinstance(result, dict):
            result = {"ok": False, "error": "NON_DICT_HANDLER_RESULT", "raw_type": type(result).__name__}

        envelope = {
            "ok": True,
            "result": result,
            "worker_elapsed_ms": int((time.monotonic() - t0) * 1000),
            "worker_rss_peak_kb": _peak_rss_kb(),
        }
        sys.stdout.write(json.dumps(envelope, ensure_ascii=False))
        return 0
    except Exception as exc:
        err = {
            "ok": False,
            "error": "WORKER_EXCEPTION",
            "detail": f"{type(exc).__name__}: {exc}",
            "traceback_tail": traceback.format_exc()[-600:],
            "worker_elapsed_ms": int((time.monotonic() - t0) * 1000),
            "worker_rss_peak_kb": _peak_rss_kb(),
        }
        sys.stdout.write(json.dumps(err, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
