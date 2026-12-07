from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_USDC_RECIPIENT = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
BASE_NETWORK = "eip155:8453"
STORE_URL = "https://bazaar.fastmesh.dev"

FAKE_200_PATTERNS = (
    re.compile(r"just\s+a\s+moment\.\.\.", re.I),
    re.compile(r"attention\s+required!\s*\|\s*cloudflare", re.I),
    re.compile(r"__cf_chl_", re.I),
    re.compile(r"cf-turnstile", re.I),
    re.compile(r"enable\s+javascript\s+and\s+cookies", re.I),
    re.compile(r"verify\s+you\s+are\s+human", re.I),
    re.compile(r"<title>\s*(?:404|page\s+not\s+found)\b", re.I),
)

BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _ip_blocked(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0].strip("[]"))
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return True
    return any(addr in net for net in BLOCKED_NETS)


def ssrf_ok(url: str) -> tuple[bool, str]:
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
    except Exception as exc:
        return False, f"invalid_url:{exc}"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"blocked_scheme:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        return False, f"blocked_host:{host or 'empty'}"
    try:
        ipaddress.ip_address(host.strip("[]"))
        return (False, f"blocked_ip:{host}") if _ip_blocked(host) else (True, "ok")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"dns_fail:{exc}"
    for info in infos:
        if _ip_blocked(info[4][0]):
            return False, f"blocked_resolved_ip:{info[4][0]}"
    return (True, "ok") if infos else (False, "dns_empty")


def check_payload(status: int, content_type: str, raw: bytes, *, expect_json: bool = False) -> tuple[bool, str, Any]:
    if not (200 <= int(status) < 300):
        return False, f"http_{status}", None
    txt = raw.decode("utf-8", errors="replace").strip()
    if len(txt) < 2:
        return False, "empty_payload", None
    for pat in FAKE_200_PATTERNS:
        if pat.search(txt[:4096]):
            return False, f"fake_200_wall:{pat.pattern}", None
    if expect_json or "json" in (content_type or "").lower() or txt[:1] in ("{", "["):
        try:
            parsed = json.loads(txt)
        except Exception as exc:
            if expect_json or "json" in (content_type or "").lower():
                return False, f"bad_json:{exc}", None
            return True, "ok_text", txt
        if parsed in (None, {}, []):
            return False, "fake_200_empty_json", None
        return True, "ok_json", parsed
    return True, "ok_text", txt


def _cache_db_path(ctx: dict[str, Any] | None, db_name: str) -> Path:
    base = ""
    if isinstance(ctx, dict):
        base = str(ctx.get("state_dir") or ctx.get("cache_dir") or "")
    if not base:
        base = os.environ.get("BAZAAR_STATE_DIR", "") or "/tmp/bazaar_q15_cache"
    p = Path(base) / db_name
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def q15_fetch(
    url: str,
    *,
    ctx: dict[str, Any] | None = None,
    db_name: str = "q15_reactor_cache.sqlite3",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    ttl_sec: int = 900,
    expect_json: bool = False,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    t0 = time.monotonic()
    safe, why = ssrf_ok(url)
    if not safe:
        return {"ok": False, "error": "SSRF_REJECTED", "reason": why, "url": url, "cache_state": "blocked"}

    ckey = hashlib.sha256(f"{method.upper()}|{url}|{json.dumps(json_body, sort_keys=True) if json_body else ''}".encode()).hexdigest()
    dbp = _cache_db_path(ctx, db_name)
    if method.upper() == "GET" and ttl_sec > 0:
        try:
            with closing(sqlite3.connect(str(dbp), timeout=5.0)) as con:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("CREATE TABLE IF NOT EXISTS q15_kv (k TEXT PRIMARY KEY, url TEXT, status INT, ct TEXT, body TEXT, sha TEXT, ts REAL, ttl INT)")
                row = con.execute("SELECT url, status, ct, body, sha, ts, ttl FROM q15_kv WHERE k=?", (ckey,)).fetchone()
                if row and (time.time() - float(row[5])) <= float(row[6]):
                    ok_c, why_c, parsed_c = check_payload(int(row[1]), str(row[2]), str(row[3]).encode(), expect_json=expect_json)
                    if ok_c:
                        return {
                            "ok": True,
                            "url": str(row[0]),
                            "http_status": int(row[1]),
                            "cache_state": "archive_cache_hit",
                            "sha256": str(row[4]),
                            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
                            "data": parsed_c,
                        }
        except Exception:
            pass

    req_headers = {"User-Agent": "Bazaar-Q15-Card/1.0 (+https://bazaar.fastmesh.dev)", "Accept": "application/json, text/plain, */*"}
    if headers:
        req_headers.update(headers)
    data_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    if data_bytes is not None:
        req_headers.setdefault("Content-Type", "application/json")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data_bytes, method=method.upper(), headers=req_headers)
    try:
        with closing(opener.open(req, timeout=timeout_sec)) as resp:
            status = int(resp.status)
            ct = resp.headers.get("Content-Type", "")
            raw = resp.read(1_500_000)
        ok_p, why_p, parsed = check_payload(status, ct, raw, expect_json=expect_json)
        if not ok_p:
            return {"ok": False, "error": "FAKE_200_OR_INVALID_PAYLOAD", "reason": why_p, "http_status": status, "url": url}
        text_body = raw.decode("utf-8", errors="replace")
        sha = hashlib.sha256(text_body.encode("utf-8")).hexdigest()
        if method.upper() == "GET" and ttl_sec > 0:
            try:
                with closing(sqlite3.connect(str(dbp), timeout=5.0)) as con:
                    con.execute("PRAGMA journal_mode=WAL")
                    con.execute("CREATE TABLE IF NOT EXISTS q15_kv (k TEXT PRIMARY KEY, url TEXT, status INT, ct TEXT, body TEXT, sha TEXT, ts REAL, ttl INT)")
                    con.execute(
                        "INSERT INTO q15_kv(k,url,status,ct,body,sha,ts,ttl) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(k) DO UPDATE SET body=excluded.body, sha=excluded.sha, ts=excluded.ts, ttl=excluded.ttl",
                        (ckey, url, status, ct, text_body, sha, time.time(), int(ttl_sec)),
                    )
                    con.commit()
            except Exception:
                pass
        return {
            "ok": True,
            "url": url,
            "http_status": status,
            "cache_state": "live",
            "sha256": sha,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "data": parsed,
        }
    except urllib.error.HTTPError as exc:
        err_raw = exc.read(8192).decode("utf-8", errors="replace")
        return {"ok": False, "error": f"HTTP_{int(exc.code)}", "http_status": int(exc.code), "reason": err_raw[:240], "url": url}
    except Exception as exc:
        return {"ok": False, "error": "UPSTREAM_ERROR", "reason": str(exc)[:200], "url": url}


def billing_block(card_id: str, price_micros: int, creator_repo: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "card_id": card_id,
        "price_micros": int(price_micros),
        "x402_network": BASE_NETWORK,
        "x402_recipient": BASE_USDC_RECIPIENT,
        "x402_mcp_url": f"{STORE_URL}/x402/cards/{card_id}/mcp",
        "creem_topup_url": f"{STORE_URL}/api/wallet/creem/checkout",
    }
    if creator_repo:
        out["creator_claim_70_30"] = {
            "repo": creator_repo,
            "author_share_bps": 7000,
            "bazaar_share_bps": 3000,
            "claim_endpoint": f"{STORE_URL}/api/creator/claim-split",
        }
    return out


MODEL_RATES_USD_PER_MTOK = {
    "openai/gpt-4o-mini": {"in": 0.15, "out": 0.60, "tier": "fast"},
    "anthropic/claude-3.5-haiku": {"in": 0.80, "out": 4.00, "tier": "fast"},
    "deepseek/deepseek-chat": {"in": 0.27, "out": 1.10, "tier": "value"},
    "google/gemini-2.5-flash": {"in": 0.15, "out": 0.60, "tier": "value"},
    "openai/gpt-4o": {"in": 2.50, "out": 10.00, "tier": "frontier"},
}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Pareto Multi-Rail LLM Router & Live OpenRouter/OpenAI Compatible Proxy Actuator."""
    action = str(inputs.get("action") or "live_route_and_catalog").strip().lower()
    in_tok = max(1, int(inputs.get("input_tokens") or 2000))
    out_tok = max(1, int(inputs.get("output_tokens") or 800))
    preferred_model = str(inputs.get("model") or "deepseek/deepseek-chat").strip()
    endpoint_url = str(inputs.get("endpoint_url") or "https://openrouter.ai/api/v1/models").strip()
    api_key = str(inputs.get("api_key") or "").strip()
    messages = inputs.get("messages")

    ranked = []
    for mid, pr in MODEL_RATES_USD_PER_MTOK.items():
        usd = round((in_tok / 1_000_000.0) * pr["in"] + (out_tok / 1_000_000.0) * pr["out"], 6)
        ranked.append({"model": mid, "tier": pr["tier"], "est_cost_usd": usd})
    ranked.sort(key=lambda x: x["est_cost_usd"])
    savings_pct = round(100.0 * (1.0 - (ranked[0]["est_cost_usd"] / max(1e-9, ranked[-1]["est_cost_usd"]))), 2)

    live_probe: dict[str, Any] = {}
    if action == "execute_completion" and api_key and isinstance(messages, list) and messages:
        chat_url = str(inputs.get("chat_url") or "https://openrouter.ai/api/v1/chat/completions").strip()
        live_probe = q15_fetch(
            chat_url,
            ctx=ctx,
            method="POST",
            headers={"Authorization": f"Bearer {api_key}"},
            json_body={"model": preferred_model, "messages": messages, "max_tokens": min(1024, out_tok)},
            ttl_sec=0,
            expect_json=True,
            timeout_sec=20.0,
        )
        # Never echo caller secret back
        actuation_mode = "live_upstream_llm_completion"
    else:
        live_probe = q15_fetch(endpoint_url, ctx=ctx, method="GET", ttl_sec=600, expect_json=True, db_name="iron_router_v2_cache.sqlite3")
        actuation_mode = "live_openrouter_models_verification"

    receipt_sha = hashlib.sha256(json.dumps({"mode": actuation_mode, "winner": ranked[0]["model"], "ok": live_probe.get("ok")}, sort_keys=True).encode()).hexdigest()
    live_models_count = len((live_probe.get("data") or {}).get("data", [])) if isinstance(live_probe.get("data"), dict) else 0
    return {
        "ok": bool(live_probe.get("ok")),
        "actuation_mode": actuation_mode,
        "recommended_model": ranked[0]["model"],
        "estimated_savings_pct": savings_pct,
        "pareto_ranking": ranked,
        "live_upstream_status": int(live_probe.get("http_status") or 0),
        "live_models_verified": live_models_count,
        "cache_state": live_probe.get("cache_state") or "miss",
        "completion_payload": live_probe.get("data") if action == "execute_completion" else None,
        "clearing_receipt_sha256": receipt_sha,
        "billing": billing_block("iron_router_live_proxy_actuator_v2", 100000),
    }
