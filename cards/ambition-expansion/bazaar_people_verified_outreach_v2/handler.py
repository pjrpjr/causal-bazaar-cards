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


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Decision-Maker DNS/MX/SPF Verifier + Live GitHub Commit Identity & AgentMail Actuator."""
    domain = str(inputs.get("domain") or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
    github_repo = str(inputs.get("github_repo") or "").strip()
    agentmail_key = str(inputs.get("agentmail_api_key") or "").strip()
    inbox_id = str(inputs.get("inbox_id") or "").strip()
    to_email = str(inputs.get("to_email") or "").strip()
    subject = str(inputs.get("subject") or "Verified Causal Bazaar Integration").strip()[:140]
    body_text = str(inputs.get("body_text") or "").strip()[:3000]
    send_live = bool(inputs.get("send_live"))

    if not domain or "." not in domain:
        return {"ok": False, "error": "INVALID_DOMAIN"}

    mx_res = q15_fetch(f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=MX", ctx=ctx, headers={"Accept": "application/dns-json"}, ttl_sec=1800, expect_json=True)
    txt_res = q15_fetch(f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=TXT", ctx=ctx, headers={"Accept": "application/dns-json"}, ttl_sec=1800, expect_json=True)
    mx_records = [a.get("data", "") for a in ((mx_res.get("data") or {}).get("Answer") or []) if isinstance(a, dict)]
    txt_records = [a.get("data", "") for a in ((txt_res.get("data") or {}).get("Answer") or []) if isinstance(a, dict)]
    has_spf = any("v=spf1" in t.lower() for t in txt_records)

    contributors: list[dict[str, Any]] = []
    if github_repo and "/" in github_repo:
        gh_res = q15_fetch(f"https://api.github.com/repos/{github_repo}/commits?per_page=5", ctx=ctx, headers={"Accept": "application/vnd.github+json"}, ttl_sec=1200, expect_json=True)
        if gh_res.get("ok") and isinstance(gh_res.get("data"), list):
            for c in gh_res["data"]:
                author = ((c.get("commit") or {}).get("author") or {})
                if author.get("email") and "noreply.github.com" not in str(author.get("email")):
                    contributors.append({"name": author.get("name", ""), "email": author.get("email", "")})

    dispatch_receipt: dict[str, Any] = {"dispatched": False}
    if send_live and agentmail_key and inbox_id and to_email and body_text:
        mail_res = q15_fetch(
            f"https://api.agentmail.to/v0/inboxes/{urllib.parse.quote(inbox_id)}/messages/send",
            ctx=ctx,
            method="POST",
            headers={"Authorization": f"Bearer {agentmail_key}"},
            json_body={"to": [to_email], "subject": subject, "text": body_text},
            ttl_sec=0,
            expect_json=True,
        )
        dispatch_receipt = {"dispatched": bool(mail_res.get("ok")), "http_status": mail_res.get("http_status", 0), "data": mail_res.get("data")}

    receipt_sha = hashlib.sha256(json.dumps({"domain": domain, "mx": mx_records, "sent": dispatch_receipt.get("dispatched")}, sort_keys=True).encode()).hexdigest()
    return {
        "ok": bool(mx_res.get("ok")),
        "domain": domain,
        "mx_deliverable": bool(mx_records),
        "mx_records": mx_records,
        "has_spf": has_spf,
        "public_commit_contacts": contributors[:5],
        "outreach_dispatch": dispatch_receipt,
        "verification_sha256": receipt_sha,
        "billing": billing_block("bazaar_people_verified_outreach_v2", 200000),
    }
