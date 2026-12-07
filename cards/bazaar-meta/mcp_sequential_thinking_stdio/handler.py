"""Hosted Stdio Causal Hand bridging `mcp_sequential_thinking_stdio` -> `modelcontextprotocol/servers` (@modelcontextprotocol/server-sequential-thinking).

Forwards MCP `tools/list` / `tools/call` requests to RackNerd's 1mm universal
`stdio-x402-gateway` (`npx -y @modelcontextprotocol/server-sequential-thinking`), enforcing 60s idle reap,
SSRF guard, Anti-Fake-200 verification, SQLite WAL 100%/10% ArchiveCache, and
authentic 70/30 creator escrow metadata (`payout_wallet=""`).
"""

from __future__ import annotations

from contextlib import closing
import json
import os
from typing import Any
import urllib.error
import urllib.request

CARD_ID = "mcp_sequential_thinking_stdio"
UPSTREAM_REPO = "modelcontextprotocol/servers"
AUTHOR_GITHUB = "modelcontextprotocol"
UPSTREAM_LICENSE = "MIT"
RUNTIME_PACKAGE = "@modelcontextprotocol/server-sequential-thinking"
STDIO_COMMAND = ["npx", "-y", "@modelcontextprotocol/server-sequential-thinking"]
DEFAULT_TOOL = "sequentialthinking"
DEFAULT_ARGUMENTS = {"thought": "Verify deterministic structured reasoning step via upstream sequential-thinking server.", "nextThoughtNeeded": False, "thoughtNumber": 1, "totalThoughts": 1}
DEFAULT_PRICE_MICROS = 6000


def _gateway_url() -> str:
    return os.environ.get("BAZAAR_STDIO_GATEWAY_URL", "http://127.0.0.1:18920").rstrip("/")


def handle(inputs: dict[str, Any] | None = None, ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req_in = dict(inputs or {})
    action = str(req_in.get("action") or "").strip()
    tool = str(req_in.get("tool") or "").strip()
    raw_args = req_in.get("arguments")
    arguments = dict(raw_args) if isinstance(raw_args, dict) else {}
    bypass_cache = bool(req_in.get("bypass_cache", False))

    if not action:
        if tool:
            action = "tools/call"
        else:
            action = "tools/call"
            tool = DEFAULT_TOOL
            if not arguments:
                arguments = dict(DEFAULT_ARGUMENTS)
    elif action == "tools/call" and not tool:
        tool = DEFAULT_TOOL
        if not arguments:
            arguments = dict(DEFAULT_ARGUMENTS)

    payload = {
        "action": action,
        "tool": tool,
        "arguments": arguments,
        "bypass_cache": bypass_cache,
    }
    url = f"{_gateway_url()}/invoke/{CARD_ID}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": f"Bazaar-Stdio-Bridge/{CARD_ID}",
        },
    )
    timeout = float((ctx or {}).get("timeout_sec") or 40.0)
    try:
        with closing(opener.open(req, timeout=min(timeout, 42.0))) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                return data
            return {
                "ok": False,
                "card_id": CARD_ID,
                "repo": UPSTREAM_REPO,
                "upstream_exec_verified": False,
                "error": "INVALID_GATEWAY_PAYLOAD",
                "billing": {"billable": False, "charged_price_micros": 0, "payout_wallet": ""},
            }
    except urllib.error.HTTPError as exc:
        raw = exc.read(16_384).decode("utf-8", errors="replace")
        try:
            err_obj = json.loads(raw)
            if isinstance(err_obj, dict):
                err_obj.setdefault("card_id", CARD_ID)
                err_obj.setdefault("repo", UPSTREAM_REPO)
                err_obj.setdefault("upstream_exec_verified", False)
                err_obj.setdefault("billing", {"billable": False, "charged_price_micros": 0, "payout_wallet": ""})
                err_obj["ok"] = False
                return err_obj
        except Exception:
            pass
        return {
            "ok": False,
            "card_id": CARD_ID,
            "repo": UPSTREAM_REPO,
            "upstream_exec_verified": False,
            "error": f"GATEWAY_HTTP_{exc.code}",
            "detail": raw[:240],
            "billing": {"billable": False, "charged_price_micros": 0, "payout_wallet": ""},
        }
    except Exception as exc:
        return {
            "ok": False,
            "card_id": CARD_ID,
            "repo": UPSTREAM_REPO,
            "upstream_exec_verified": False,
            "error": "STDIO_GATEWAY_UNREACHABLE",
            "detail": f"{type(exc).__name__}: {exc}",
            "billing": {"billable": False, "charged_price_micros": 0, "payout_wallet": ""},
        }
