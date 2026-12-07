#!/usr/bin/env python3
"""Zero-secret Edge-Bridge Shim connecting `bazaar_edge_hand.py --cmd` to `bazaar-hand-runner`.

Reads the local runner auth token from `BAZAAR_RUNNER_TOKEN_FILE` (default:
`/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token`) in-memory so
no bearer token ever appears on CLI argv (`ps`), forwards `inputs` JSON from stdin
to `POST http://127.0.0.1:18890/invoke/<card_id>`, unwraps `result`, enforces
verified-only billing (`ok=False` -> `$0`), and emits 10% `paid_micros` on
ArchiveCache hits.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.request
from typing import Any

DEFAULT_RUNNER_URL = "http://127.0.0.1:18890"
DEFAULT_TOKEN_FILE = "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token"


def invoke_runner_card(
    card_id: str,
    inputs: dict[str, Any],
    *,
    runner_url: str = DEFAULT_RUNNER_URL,
    token_file: str = DEFAULT_TOKEN_FILE,
    price_micros: int = 0,
    run_id: str = "",
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    tok_path = Path(token_file).expanduser()
    token = tok_path.read_text(encoding="utf-8").strip() if tok_path.is_file() else os.environ.get("BAZAAR_RUNNER_TOKEN", "").strip()
    if not token:
        return {"ok": False, "outcome": "fail", "error": "RUNNER_TOKEN_MISSING"}

    payload = json.dumps(
        {
            "inputs": dict(inputs or {}),
            "run_id": run_id or os.environ.get("CAUSAL_RUN_ID", ""),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{runner_url.rstrip('/')}/invoke/{card_id}",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            env = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read(16_384).decode("utf-8", "replace") if exc.fp else str(exc)
        try:
            err_obj = json.loads(raw)
        except Exception:
            err_obj = {"error": raw[:300]}
        err_obj["ok"] = False
        err_obj["outcome"] = "fail"
        return err_obj
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "RUNNER_UNREACHABLE", "detail": str(exc)[:240]}

    if env.get("ok") and isinstance(env.get("result"), dict):
        out = dict(env["result"])
        out.setdefault("archive_cache_hit", bool(env.get("cache_hit", False)))
        if bool(env.get("cache_hit")) and price_micros > 0 and "paid_micros" not in out:
            out["paid_micros"] = max(1, int(price_micros) // 10)
        return out

    fail = dict(env.get("result")) if isinstance(env.get("result"), dict) else {}
    fail["ok"] = False
    fail["outcome"] = "fail"
    fail.setdefault("error", env.get("error") or "RUNNER_VERIFICATION_FAILED")
    if env.get("missing_output_keys"):
        fail["missing_output_keys"] = env["missing_output_keys"]
    return fail


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Forward Causal Bazaar stdin inputs to bazaar-hand-runner.")
    ap.add_argument("--card-id", required=True)
    ap.add_argument("--runner-url", default=os.environ.get("BAZAAR_RUNNER_URL", DEFAULT_RUNNER_URL))
    ap.add_argument("--token-file", default=os.environ.get("BAZAAR_RUNNER_TOKEN_FILE", DEFAULT_TOKEN_FILE))
    ap.add_argument("--price-micros", type=int, default=0)
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args(argv)

    raw_in = sys.stdin.read().strip()
    inputs = json.loads(raw_in) if raw_in else {}
    out = invoke_runner_card(
        args.card_id,
        inputs if isinstance(inputs, dict) else {},
        runner_url=args.runner_url,
        token_file=args.token_file,
        price_micros=args.price_micros,
        timeout_sec=args.timeout,
    )
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
