#!/usr/bin/env python3
"""V5-027 Amplify-AnyTool & Q15 Anti-Entropy Engine (pure Python 3.12+ stdlib).

Turns raw flaky endpoints / unhosted OSS MCP tools into deterministic, zero-fake-200,
SSRF-shielded, SQLite-WAL ArchiveCache (100%/10%) metered Causal Bazaar assets with
x402 Base USDC + Creem billing metadata and 70/30 creator claim tracking.
"""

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
DEFAULT_CREATOR_SPLIT = {"author_share_bps": 7000, "bazaar_share_bps": 3000}

FAKE_200_PATTERNS = (
    re.compile(r"just\s+a\s+moment\.\.\.", re.I),
    re.compile(r"attention\s+required!\s*\|\s*cloudflare", re.I),
    re.compile(r"__cf_chl_", re.I),
    re.compile(r"cf-turnstile", re.I),
    re.compile(r"enable\s+javascript\s+and\s+cookies", re.I),
    re.compile(r"verify\s+you\s+are\s+human", re.I),
    re.compile(r"access\s+denied\s*\|\s*cloudflare", re.I),
    re.compile(r"<title>\s*(?:404|page\s+not\s+found|sign\s+in|log\s+in)\b", re.I),
)

BLOCKED_NETWORKS = (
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
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def _ip_is_blocked(ip_str: str) -> bool:
    clean = ip_str.split("%", 1)[0].strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return True
    return any(addr in net for net in BLOCKED_NETWORKS)


def ssrf_validate_url(url: str, *, allow_private_for_test: bool = False) -> tuple[bool, str]:
    """Fail-closed SSRF validator rejecting private, loopback, link-local, metadata targets."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
    except Exception as exc:
        return False, f"invalid_url:{exc}"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"blocked_scheme:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_hostname"
    if allow_private_for_test:
        return True, "ok_test_override"
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        return False, f"blocked_host:{host}"
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False
    if is_literal_ip:
        if _ip_is_blocked(host):
            return False, f"blocked_literal_ip:{host}"
        return True, "ok"
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"dns_resolution_failed:{exc}"
    if not infos:
        return False, "dns_empty"
    for info in infos:
        ip_raw = info[4][0]
        if _ip_is_blocked(ip_raw):
            return False, f"blocked_resolved_ip:{ip_raw}"
    return True, "ok"


def detect_fake_200(
    status: int,
    content_type: str,
    body: bytes | str,
    *,
    expect_json: bool = False,
    min_bytes: int = 8,
) -> tuple[bool, str, Any]:
    """Return (is_valid, reason, decoded_payload). Traps soft-404, bot walls, and empty JSON."""
    if not (200 <= int(status) < 300):
        return False, f"http_status_{status}", None
    text = body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else str(body or "")
    stripped = text.strip()
    if len(stripped.encode("utf-8")) < min_bytes:
        return False, f"empty_or_tiny_payload:{len(stripped)}", None
    sample = stripped[:4096]
    for pat in FAKE_200_PATTERNS:
        if pat.search(sample):
            return False, f"fake_200_bot_or_soft404:{pat.pattern}", None

    ct_low = (content_type or "").lower()
    parsed: Any = None
    if expect_json or "json" in ct_low or stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except Exception as exc:
            if expect_json or "json" in ct_low:
                return False, f"invalid_json_in_200:{exc}", None
        else:
            if parsed in (None, {}, []):
                return False, "fake_200_empty_json_container", None
            if isinstance(parsed, dict):
                if parsed.get("ok") is False or (parsed.get("error") and not parsed.get("data") and not parsed.get("results")):
                    err_val = parsed.get("error") or parsed.get("message") or "ok_false"
                    return False, f"fake_200_json_error:{str(err_val)[:120]}", None
    return True, "verified_real_payload", parsed if parsed is not None else stripped


class ArchiveCache:
    """Q15 SQLite WAL 100%/10% ArchiveCache keeping verified non-fake-200 payloads deterministic."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS q15_archive_cache (
                cache_key TEXT PRIMARY KEY,
                source_url TEXT NOT NULL,
                status INTEGER NOT NULL,
                content_type TEXT NOT NULL,
                payload_text TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                fetched_at REAL NOT NULL,
                ttl_sec INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                fake200_blocked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ArchiveCache:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @staticmethod
    def make_key(url: str, method: str = "GET", body_hash: str = "") -> str:
        raw = f"{method.upper()}|{url}|{body_hash}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def get(self, cache_key: str, *, allow_stale: bool = True) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT source_url, status, content_type, payload_text, sha256, fetched_at, ttl_sec, hit_count FROM q15_archive_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        age = max(0.0, time.time() - float(row[5]))
        fresh = age <= float(row[6])
        if not fresh and not allow_stale:
            return None
        self._conn.execute(
            "UPDATE q15_archive_cache SET hit_count = hit_count + 1 WHERE cache_key = ?",
            (cache_key,),
        )
        self._conn.commit()
        return {
            "source_url": row[0],
            "status": int(row[1]),
            "content_type": row[2],
            "payload_text": row[3],
            "sha256": row[4],
            "age_sec": round(age, 2),
            "fresh": fresh,
            "hit_count": int(row[7]) + 1,
        }

    def put(self, cache_key: str, *, url: str, status: int, content_type: str, payload_text: str, ttl_sec: int) -> str:
        digest = hashlib.sha256(payload_text.encode("utf-8", errors="replace")).hexdigest()
        self._conn.execute(
            """
            INSERT INTO q15_archive_cache(cache_key, source_url, status, content_type, payload_text, sha256, fetched_at, ttl_sec, hit_count, fake200_blocked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
            ON CONFLICT(cache_key) DO UPDATE SET
                source_url=excluded.source_url,
                status=excluded.status,
                content_type=excluded.content_type,
                payload_text=excluded.payload_text,
                sha256=excluded.sha256,
                fetched_at=excluded.fetched_at,
                ttl_sec=excluded.ttl_sec
            """,
            (cache_key, url, int(status), content_type, payload_text, digest, time.time(), int(ttl_sec)),
        )
        self._conn.commit()
        return digest

    def record_fake200_block(self, cache_key: str, url: str) -> None:
        self._conn.execute(
            """
            INSERT INTO q15_archive_cache(cache_key, source_url, status, content_type, payload_text, sha256, fetched_at, ttl_sec, hit_count, fake200_blocked)
            VALUES (?, ?, 0, '', '', '', 0, 0, 0, 1)
            ON CONFLICT(cache_key) DO UPDATE SET fake200_blocked = q15_archive_cache.fake200_blocked + 1
            """,
            (cache_key, url),
        )
        self._conn.commit()


def amplify_http_call(
    primary_url: str,
    *,
    fallback_urls: tuple[str, ...] = (),
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    cache: ArchiveCache | None = None,
    cache_ttl_sec: int = 1800,
    expect_json: bool = False,
    timeout_sec: float = 12.0,
    allow_private_for_test: bool = False,
    creator_repo: str = "",
    card_id: str = "",
    price_micros: int = 10000,
) -> dict[str, Any]:
    """Execute Q15 failover waterfall with SSRF protection, Fake-200 gate, and ArchiveCache."""
    t0 = time.monotonic()
    urls = [primary_url, *fallback_urls]
    body_bytes = json.dumps(json_body, sort_keys=True).encode("utf-8") if json_body is not None else b""
    body_hash = hashlib.sha256(body_bytes).hexdigest()[:16] if body_bytes else ""
    ckey = ArchiveCache.make_key(primary_url, method, body_hash)

    if cache is not None and method.upper() == "GET":
        cached = cache.get(ckey, allow_stale=False)
        if cached is not None:
            ok_c, reason_c, parsed_c = detect_fake_200(
                cached["status"], cached["content_type"], cached["payload_text"], expect_json=expect_json
            )
            if ok_c:
                return _build_envelope(
                    ok=True,
                    source_url=cached["source_url"],
                    cache_state="archive_cache_fresh",
                    reason=reason_c,
                    payload=parsed_c,
                    sha256=cached["sha256"],
                    latency_ms=(time.monotonic() - t0) * 1000.0,
                    attempts=[],
                    creator_repo=creator_repo,
                    card_id=card_id,
                    price_micros=price_micros,
                )

    attempts: list[dict[str, Any]] = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req_headers = {"User-Agent": "Bazaar-Q15-Amplifier/1.0", "Accept": "application/json, text/plain, */*"}
    if headers:
        req_headers.update(headers)
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")

    for url in urls:
        safe, ssrf_reason = ssrf_validate_url(url, allow_private_for_test=allow_private_for_test)
        if not safe:
            attempts.append({"url": url, "ok": False, "stage": "ssrf_guard", "reason": ssrf_reason})
            continue
        req = urllib.request.Request(url, data=body_bytes if json_body is not None else None, method=method.upper(), headers=req_headers)
        try:
            with closing(opener.open(req, timeout=timeout_sec)) as resp:
                status = int(resp.status)
                ct = resp.headers.get("Content-Type", "")
                raw = resp.read(2_000_000)
            valid, val_reason, parsed = detect_fake_200(status, ct, raw, expect_json=expect_json)
            if not valid:
                if cache is not None:
                    cache.record_fake200_block(ckey, url)
                attempts.append({"url": url, "ok": False, "stage": "fake_200_gate", "status": status, "reason": val_reason})
                continue
            text_payload = raw.decode("utf-8", errors="replace")
            digest = hashlib.sha256(text_payload.encode("utf-8")).hexdigest()
            if cache is not None and method.upper() == "GET":
                digest = cache.put(ckey, url=url, status=status, content_type=ct, payload_text=text_payload, ttl_sec=cache_ttl_sec)
            return _build_envelope(
                ok=True,
                source_url=url,
                cache_state="live_verified",
                reason=val_reason,
                payload=parsed,
                sha256=digest,
                latency_ms=(time.monotonic() - t0) * 1000.0,
                attempts=attempts,
                creator_repo=creator_repo,
                card_id=card_id,
                price_micros=price_micros,
            )
        except urllib.error.HTTPError as exc:
            attempts.append({"url": url, "ok": False, "stage": "http_error", "status": int(exc.code), "reason": str(exc.reason)})
        except Exception as exc:
            attempts.append({"url": url, "ok": False, "stage": "transport_error", "reason": str(exc)[:180]})

    if cache is not None and method.upper() == "GET":
        stale = cache.get(ckey, allow_stale=True)
        if stale is not None:
            ok_s, _, parsed_s = detect_fake_200(stale["status"], stale["content_type"], stale["payload_text"], expect_json=expect_json)
            if ok_s:
                return _build_envelope(
                    ok=True,
                    source_url=stale["source_url"],
                    cache_state="archive_cache_stale_fallback",
                    reason="upstream_degraded_served_verified_archive",
                    payload=parsed_s,
                    sha256=stale["sha256"],
                    latency_ms=(time.monotonic() - t0) * 1000.0,
                    attempts=attempts,
                    creator_repo=creator_repo,
                    card_id=card_id,
                    price_micros=price_micros,
                )

    return _build_envelope(
        ok=False,
        source_url=primary_url,
        cache_state="miss",
        reason=attempts[-1]["reason"] if attempts else "no_viable_target",
        payload=None,
        sha256="",
        latency_ms=(time.monotonic() - t0) * 1000.0,
        attempts=attempts,
        creator_repo=creator_repo,
        card_id=card_id,
        price_micros=price_micros,
    )


def _build_envelope(
    *,
    ok: bool,
    source_url: str,
    cache_state: str,
    reason: str,
    payload: Any,
    sha256: str,
    latency_ms: float,
    attempts: list[dict[str, Any]],
    creator_repo: str,
    card_id: str,
    price_micros: int,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": ok,
        "verified": ok,
        "cache_state": cache_state,
        "reason": reason,
        "source_url": source_url,
        "sha256": sha256,
        "latency_ms": round(latency_ms, 2),
        "attempts": attempts,
        "payload": payload,
        "billing": {
            "price_micros": int(price_micros),
            "x402_network": BASE_NETWORK,
            "x402_recipient": BASE_USDC_RECIPIENT,
            "x402_mcp_url": f"{STORE_URL}/x402/cards/{card_id}/mcp" if card_id else f"{STORE_URL}/mcp/",
            "creem_topup_url": f"{STORE_URL}/api/wallet/creem/checkout",
        },
        "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if creator_repo:
        out["creator_claim_70_30"] = {
            "repo": creator_repo,
            **DEFAULT_CREATOR_SPLIT,
            "claim_url": f"{STORE_URL}/api/creator/claim-split",
        }
    return out
