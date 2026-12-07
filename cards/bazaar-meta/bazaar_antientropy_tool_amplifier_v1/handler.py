"""Q15 Anti-Entropy Tool & Remote MCP Amplifier (`bazaar_antientropy_tool_amplifier_v1`)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from antientropy_amplifier import ArchiveCache, amplify_http_call, ssrf_validate_url


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    action = str(inputs.get("action") or "probe_and_amplify").strip().lower()
    target_url = str(inputs.get("url") or "https://bazaar.fastmesh.dev/health").strip()
    mode = str(inputs.get("probe_mode") or "http").strip().lower()

    safe, why = ssrf_validate_url(target_url)
    if not safe:
        return {"ok": False, "error": "VALIDATION_OR_SSRF_REJECTED", "reason": why, "target_url": target_url}

    cache = ArchiveCache("/tmp/bazaar_q15_cache/bazaar_antientropy_amp_v1.sqlite3")
    try:
        if mode == "mcp_jsonrpc":
            res = amplify_http_call(
                target_url,
                method="POST",
                headers={"Accept": "application/json, text/event-stream"},
                json_body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "bazaar-q15", "version": "2.1"},
                    },
                },
                cache=None,
                expect_json=True,
                card_id="bazaar_antientropy_tool_amplifier_v1",
                price_micros=50000,
            )
        else:
            res = amplify_http_call(
                target_url,
                method="GET",
                cache=cache,
                cache_ttl_sec=300,
                expect_json=False,
                card_id="bazaar_antientropy_tool_amplifier_v1",
                price_micros=50000,
            )
    finally:
        cache.close()

    receipt_sha = hashlib.sha256(
        json.dumps({"url": target_url, "ok": res.get("ok"), "sha": res.get("sha256", "")}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "ok": bool(res.get("ok")),
        "action": action,
        "target_url": target_url,
        "upstream_verified": bool(res.get("ok")),
        "cache_state": res.get("cache_state", "miss"),
        "reason": res.get("reason", ""),
        "latency_ms": float(res.get("latency_ms") or 0.0),
        "payload_sha256": res.get("sha256") or "",
        "receipt_sha256": receipt_sha,
        "billing": res.get("billing") or {},
    }
