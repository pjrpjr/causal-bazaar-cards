#!/usr/bin/env python3
"""Pillar 1 — Top-5 Real External Write/Delivery Actuators (`actuators_v2.py`, SPEC-014 / TG-035).

Upgrades all Top-5 Causal Bazaar cards out of read-only lookup into verifiable,
non-destructive external write/delivery actuators (pure Python 3.12+ stdlib):
  1. fork_any_saas_live_deployer_v2      : Cleanroom standalone micro-app + llms.txt + x402 hook -> live GitHub Pages HTTP 200
  2. bazaar_people_verified_outreach_v2  : Recursive `bazaar_people_outcome_v1` + live `agentmail_mailbox_io` / AgentMail real RFC message_id
  3. bazaar_seo_geo_live_publisher_v2    : Real SEO/GEO HTML + Schema.org JSON-LD + llms.txt -> GitHub Pages HTTP 200 + live POST api.indexnow.org
  4. iron_router_live_proxy_actuator_v2  : Public non-loopback OpenAI-compatible /v1/chat/completions proxy (0.0.0.0 + FastMesh /v1/routes/register) + live dynamic OpenRouter pricing + SHA-256 savings receipt
  5. patent_fda_505b2_breakout_actuator_v2: Live OpenFDA + ClinicalTrials + recursive `uspto_ptab_ipr_invalidity_quark` + `rfc3161_sha256_merkle_witness_paid` + real ASN.1 DER RFC3161 .tsr + live Creem $49/$199 checkout URLs
"""

from __future__ import annotations

import argparse
import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from antientropy_amplifier import (
    ArchiveCache,
    BASE_NETWORK,
    BASE_USDC_RECIPIENT,
    STORE_URL,
    detect_fake_200,
    ssrf_validate_url,
)

ROOT = Path(__file__).resolve().parent
AUDIT_DIR = ROOT / "audit"
DEFAULT_PROOF_PATH = AUDIT_DIR / "top5_actuators_live_proof.json"
DEFAULT_PAGES_REPO = "pjrpjr/pjrpjr.github.io"
DEFAULT_PAGES_BASE_URL = "https://pjrpjr.github.io"
DEFAULT_INDEXNOW_KEY = "bazaar2026indexnow8f4c1a9e7d3b5026"
DEFAULT_VERIFIED_TEST_INBOX = "register-anything-pjrpjr@agentmail.to"
DEFAULT_AGENTMAIL_FROM_INBOX = "clearing-desk@agentmail.to"
DEFAULT_IRON_ROUTER_PUBLIC_URL = "https://ironrouter.fastmesh.dev"
DEFAULT_FAST_GATEWAY_URL = "http://127.0.0.1:8700"
CREEM_PRO_49_PRODUCT_ID = "prod_6A983quhQWiEb8d2R163H0"
CREEM_ENTERPRISE_199_PRODUCT_ID = "prod_N8uVpvCs1AFkXfw2rWkeZ"
OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"
GEMINI_OPENAI_CHAT_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
DEFAULT_GEMINI_FREE_MODELS = (
    "gemini-flash-lite-latest",
    "gemini-2.5-flash",
    "gemini-flash-latest",
)
RFC3161_TSA_URLS = (
    "https://freetsa.org/tsr",
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
    "http://timestamp.apple.com/ts01",
)

_SECRET_DIR_CANDIDATES = (
    Path.home() / ".causal-store-v2",
    Path("/Users/a1-6/.causal-store-v2"),
    Path("/root/.causal-store-v2"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slugify(raw: str, max_len: int = 44) -> str:
    clean = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    clean = re.sub(r"-{2,}", "-", clean)
    return (clean[:max_len].strip("-")) or "target"


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _read_secret_file(filename: str) -> str:
    for base in _SECRET_DIR_CANDIDATES:
        p = base / filename
        if _safe_is_file(p):
            try:
                lines = [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines:
                    return lines[0]
            except OSError:
                continue
    return ""


def _read_env_kv(path: Path, key: str) -> str:
    if not _safe_is_file(path):
        return ""
    try:
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip() == key:
                return v.strip().strip('"').strip("'")
    except OSError:
        return ""
    return ""


def _vault_api_key(domains: tuple[str, ...]) -> str:
    for base in _SECRET_DIR_CANDIDATES:
        vdb = base / "register_anything_vault.db"
        if not _safe_is_file(vdb):
            continue
        try:
            with closing(sqlite3.connect(str(vdb), timeout=5.0)) as con:
                q_marks = ",".join("?" for _ in domains)
                row = con.execute(
                    f"SELECT api_key FROM accounts WHERE domain IN ({q_marks}) AND length(coalesce(api_key,'')) > 8 ORDER BY updated_at DESC LIMIT 1",
                    domains,
                ).fetchone()
                if row and row[0]:
                    return str(row[0]).strip()
        except Exception:
            continue
    return ""


def _load_buyer_key(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    return os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_secret_file("buyer_key")


def _load_github_token(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    tok = (
        os.environ.get("GH_TOKEN", "").strip()
        or os.environ.get("GITHUB_TOKEN", "").strip()
        or _read_secret_file("gh_pages_token")
    )
    if tok:
        return tok
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass
    return ""


def _load_agentmail_key(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    return (
        os.environ.get("AGENTMAIL_API_KEY", "").strip()
        or _read_secret_file("agentmail_send_key")
        or _vault_api_key(("console.agentmail.to", "api.agentmail.to", "agentmail.to"))
    )


def _load_gemini_free_key(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    return (
        os.environ.get("GEMINI_API_KEY", "").strip()
        or _read_secret_file("gemini_free_api_key")
        or _vault_api_key(("generativelanguage.googleapis.com", "aistudio.google.com"))
    )


def _load_creem_api_key(explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    if os.environ.get("CREEM_API_KEY", "").strip():
        return os.environ["CREEM_API_KEY"].strip()
    for base in _SECRET_DIR_CANDIDATES:
        val = _read_env_kv(base / "creem_bazaar_live.env", "CREEM_API_KEY")
        if val:
            return val
    return ""


def _load_gateway_admin_token() -> str:
    tok = os.environ.get("GATEWAY_ADMIN_TOKEN", "").strip()
    if tok:
        return tok
    for p in (Path("/etc/fastmesh/.env"), Path.home() / ".causal-store-v2" / "fastmesh_prod.env"):
        val = _read_env_kv(p, "GATEWAY_ADMIN_TOKEN")
        if val:
            return val
    return ""


def _http_raw(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout_sec: float = 20.0,
    allow_private: bool = False,
) -> tuple[int, dict[str, str], bytes, str]:
    if not allow_private:
        safe, why = ssrf_validate_url(url)
        if not safe:
            return 0, {}, b"", f"ssrf_blocked:{why}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req_headers = {"User-Agent": "CausalBazaar-Actuators-V2/2.0 (+https://bazaar.fastmesh.dev)"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=req_headers)
    try:
        with closing(opener.open(req, timeout=timeout_sec)) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read(2_500_000), ""
    except urllib.error.HTTPError as exc:
        err_bytes = exc.read(32_768)
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return int(exc.code), hdrs, err_bytes, f"http_{exc.code}"
    except Exception as exc:
        return 0, {}, b"", str(exc)[:220]


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout_sec: float = 20.0,
    allow_private: bool = False,
) -> tuple[int, dict[str, Any], str]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw_body: bytes | None = None
    if json_body is not None:
        raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    status, _, raw, err = _http_raw(
        url,
        method=method,
        headers=hdrs,
        body=raw_body,
        timeout_sec=timeout_sec,
        allow_private=allow_private,
    )
    if not raw:
        return status, {}, err
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        return status, parsed if isinstance(parsed, dict) else {"items": parsed}, err
    except Exception:
        return status, {"raw_text": raw.decode("utf-8", errors="replace")[:500]}, err or "non_json"


def bazaar_use(
    card_id: str,
    inputs: dict[str, Any],
    *,
    max_cost_micros: int = 300_000,
    idem_key: str = "",
    buyer_key: str = "",
    store_url: str = STORE_URL,
    timeout_sec: float = 55.0,
) -> dict[str, Any]:
    """Recursively invoke a live Causal Bazaar card via POST /use/<card_id> with unknown reconciliation."""
    tok = _load_buyer_key(buyer_key)
    if not tok:
        return {"ok": False, "card_id": card_id, "error": "MISSING_BUYER_KEY"}
    ik = idem_key or f"actv2-{card_id[:16]}-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
    t0 = time.monotonic()
    status, data, err = _http_json(
        f"{store_url.rstrip('/')}/use/{urllib.parse.quote(card_id)}",
        method="POST",
        headers={"Authorization": f"Bearer {tok}"},
        json_body={
            "input": inputs,
            "max_cost_micros": int(max_cost_micros),
            "timeout_sec": int(max(15, min(60, timeout_sec))),
            "idem_key": ik,
        },
        timeout_sec=timeout_sec + 5.0,
    )
    run_id = str(data.get("run_id") or "")
    outcome = str(data.get("outcome") or "").lower()
    if outcome == "unknown" and run_id:
        for _ in range(4):
            time.sleep(3.0)
            st_r, rec_data, _ = _http_json(
                f"{store_url.rstrip('/')}/receipt/{urllib.parse.quote(run_id)}",
                method="GET",
                headers={"Authorization": f"Bearer {tok}"},
                timeout_sec=10.0,
            )
            if st_r == 200 and isinstance(rec_data, dict):
                rec_out = str(rec_data.get("outcome") or "").lower()
                if rec_out and rec_out != "unknown":
                    data = rec_data
                    outcome = rec_out
                    break
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    ok = status == 200 and (bool(data.get("ok")) or outcome == "ok")
    return {
        "ok": ok,
        "card_id": card_id,
        "http_status": status,
        "run_id": run_id,
        "outcome": outcome or ("ok" if ok else "failed"),
        "cost_micros": int(data.get("cost_micros") or data.get("charged_micros") or data.get("paid_micros") or 0),
        "idem_key": ik,
        "measured_ms": elapsed_ms,
        "output": data.get("output") if isinstance(data.get("output"), dict) else data.get("output"),
        "error": err or str(data.get("error") or ""),
    }


def _github_upsert_file(
    repo: str,
    rel_path: str,
    content_text: str,
    commit_message: str,
    *,
    github_token: str,
    branch: str = "main",
) -> dict[str, Any]:
    """Create or update a file in a public GitHub repo via Contents API (real external write)."""
    api_url = f"https://api.github.com/repos/{repo}/contents/{rel_path.lstrip('/')}"
    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    # Check existing blob SHA if file exists
    existing_sha = ""
    st_get, existing, _ = _http_json(f"{api_url}?ref={urllib.parse.quote(branch)}", method="GET", headers=headers, timeout_sec=15.0)
    if st_get == 200 and isinstance(existing, dict) and existing.get("sha"):
        existing_sha = str(existing["sha"])

    b64 = base64.b64encode(content_text.encode("utf-8")).decode("ascii")
    payload: dict[str, Any] = {
        "message": commit_message,
        "content": b64,
        "branch": branch,
    }
    if existing_sha:
        payload["sha"] = existing_sha

    st_put, put_data, err = _http_json(api_url, method="PUT", headers=headers, json_body=payload, timeout_sec=20.0)
    commit_sha = str(((put_data.get("commit") or {}) if isinstance(put_data, dict) else {}).get("sha") or "")
    html_url = str(((put_data.get("content") or {}) if isinstance(put_data, dict) else {}).get("html_url") or "")
    return {
        "ok": st_put in (200, 201) and bool(commit_sha),
        "http_status": st_put,
        "path": rel_path,
        "commit_sha": commit_sha,
        "github_html_url": html_url,
        "error": "" if st_put in (200, 201) else (err or str(put_data.get("message") or ""))[:200],
    }


def _poll_public_http_200(
    url: str,
    *,
    expected_marker: str = "",
    max_wait_sec: float = 90.0,
    poll_interval_sec: float = 4.0,
) -> dict[str, Any]:
    """Wait until GitHub Pages CDN serves live HTTP 200 (and expected content marker if given)."""
    deadline = time.monotonic() + max_wait_sec
    last_status = 0
    last_sha = ""
    last_bytes = 0
    attempts = 0
    while True:
        attempts += 1
        bust_url = f"{url}{'&' if '?' in url else '?'}_v={int(time.time())}"
        st, hdrs, raw, err = _http_raw(bust_url, method="GET", headers={"Cache-Control": "no-cache"}, timeout_sec=12.0)
        last_status = st
        last_bytes = len(raw)
        txt = raw.decode("utf-8", errors="replace") if raw else ""
        if st == 200 and raw:
            valid, reason, _ = detect_fake_200(st, hdrs.get("content-type", ""), raw, expect_json=False, min_bytes=16)
            last_sha = hashlib.sha256(raw).hexdigest()
            if valid and (not expected_marker or expected_marker in txt):
                return {
                    "ok": True,
                    "http_status": 200,
                    "verified_url": url,
                    "bytes": len(raw),
                    "body_sha256": last_sha,
                    "marker_matched": bool(expected_marker and expected_marker in txt),
                    "attempts": attempts,
                }
        if time.monotonic() >= deadline:
            return {
                "ok": False,
                "http_status": last_status,
                "verified_url": url,
                "bytes": last_bytes,
                "body_sha256": last_sha,
                "marker_matched": False,
                "attempts": attempts,
                "error": f"pages_propagation_timeout:last_status={last_status}",
            }
        time.sleep(poll_interval_sec)


def register_fastmesh_public_route(
    *,
    slug: str,
    upstream_port: int,
    organism_id: str,
    health_path: str = "/health",
    gateway_url: str = DEFAULT_FAST_GATEWAY_URL,
    admin_token: str = "",
) -> dict[str, Any]:
    """Register a live public HTTPS subdomain `<slug>.fastmesh.dev` via FastMesh Public Gateway /v1/routes/register."""
    tok = admin_token or _load_gateway_admin_token()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if tok:
        headers["X-Admin-Token"] = tok
    payload = {
        "slug": slug,
        "organism_id": organism_id,
        "upstream_host": "127.0.0.1",
        "upstream_port": int(upstream_port),
        "health_path": health_path,
        "enabled": True,
    }
    st, data, err = _http_json(
        f"{gateway_url.rstrip('/')}/v1/routes/register",
        method="POST",
        headers=headers,
        json_body=payload,
        timeout_sec=10.0,
        allow_private=True,
    )
    return {
        "ok": st in (200, 201) and bool(data.get("ok")),
        "http_status": st,
        "public_url": f"https://{slug}.fastmesh.dev",
        "route": data.get("route") if isinstance(data, dict) else None,
        "error": "" if st in (200, 201) else (err or str(data.get("error") or "")),
    }


def _billing_meta(card_id: str, price_micros: int) -> dict[str, Any]:
    return {
        "card_id": card_id,
        "price_micros": int(price_micros),
        "verified_only": True,
        "x402_network": BASE_NETWORK,
        "x402_recipient": BASE_USDC_RECIPIENT,
        "x402_mcp_url": f"{STORE_URL}/x402/cards/{card_id}/mcp",
        "creem_topup_url": f"{STORE_URL}/api/wallet/creem/checkout",
    }


# ---------------------------------------------------------------------------
# ACTUATOR 1: Fork-Any-SaaS Live Public Deployer (`fork_any_saas_live_deployer_v2`)
# ---------------------------------------------------------------------------

def run_fork_any_saas_live_deployer_v2(inputs: dict[str, Any]) -> dict[str, Any]:
    """Generate a real cleanroom standalone micro-app + llms.txt + x402 hook and deploy live to GitHub Pages (HTTP 200)."""
    t0 = time.monotonic()
    target_url = str(inputs.get("target_url") or "").strip()
    if not target_url:
        return {"ok": False, "error": "MISSING_TARGET_URL"}
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"
    safe, why = ssrf_validate_url(target_url)
    if not safe:
        return {"ok": False, "error": "SSRF_REJECTED", "reason": why, "target_url": target_url}

    gh_token = _load_github_token(str(inputs.get("github_token") or ""))
    if not gh_token:
        return {"ok": False, "error": "MISSING_GITHUB_TOKEN_FOR_LIVE_DEPLOY"}

    parsed = urllib.parse.urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host_label = parsed.netloc.removeprefix("www.")
    slug = _slugify(str(inputs.get("slug") or f"{host_label.split('.')[0]}-cleanroom"))
    deploy_repo = str(inputs.get("deploy_repo") or DEFAULT_PAGES_REPO).strip()
    pages_base = str(inputs.get("pages_base_url") or DEFAULT_PAGES_BASE_URL).rstrip("/")
    wait_live = bool(inputs.get("verify_live_http", True))

    st_home, hdr_home, raw_home, err_home = _http_raw(target_url, timeout_sec=15.0)
    html_home = raw_home.decode("utf-8", errors="replace") if raw_home else ""
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_home, re.I | re.S)
    detected_title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else host_label
    desc_m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']', html_home, re.I)
    detected_desc = desc_m.group(1).strip()[:240] if desc_m else f"Cleanroom open pay-per-call replacement for {host_label}."
    price_anchors = sorted(set(re.findall(r"\$\d+(?:,\d{3})*(?:\.\d{2})?(?:/mo|/month|/yr)?", html_home)))[:12]
    headings = [re.sub(r"<[^>]+>", "", h).strip()[:90] for h in re.findall(r"<h[12][^>]*>(.*?)</h[12]>", html_home, re.I | re.S)]
    headings = [h for h in headings if len(h) >= 4][:6]

    st_llms, _, raw_llms, _ = _http_raw(f"{origin}/llms.txt", timeout_sec=8.0)
    target_has_llms = st_llms == 200 and len(raw_llms) > 32

    deployed_url = f"{pages_base}/forks/{slug}/"
    llms_txt_url = f"{pages_base}/forks/{slug}/llms.txt"
    manifest_url = f"{pages_base}/forks/{slug}/manifest.json"
    deploy_stamp = _utc_now()
    build_nonce = hashlib.sha256(f"{origin}|{slug}|{deploy_stamp}".encode("utf-8")).hexdigest()[:12]
    marker = f"cleanroom-build-{build_nonce}"

    manifest = {
        "schema_version": "bazaar.fork.cleanroom.v2",
        "card_id": "fork_any_saas_live_deployer_v2",
        "build_marker": marker,
        "deployed_at_utc": deploy_stamp,
        "target_origin": origin,
        "target_host": host_label,
        "target_http_status": st_home,
        "detected_title": detected_title,
        "detected_description": detected_desc,
        "observed_price_anchors": price_anchors,
        "observed_capabilities": headings,
        "target_llms_txt_live": target_has_llms,
        "deployed_url": deployed_url,
        "llms_txt_url": llms_txt_url,
        "x402_checkout": {
            "mcp_url": f"{STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp",
            "network": BASE_NETWORK,
            "recipient": BASE_USDC_RECIPIENT,
            "creem_pro_url": f"https://www.creem.io/product/{CREEM_PRO_49_PRODUCT_ID}",
            "billing_model": "pay_per_verified_call_zero_seat_tax",
        },
    }

    safe_title = detected_title.replace("<", "&lt;").replace(">", "&gt;")
    safe_desc = detected_desc.replace("<", "&lt;").replace(">", "&gt;")
    anchors_html = "".join(f"<li><code>{a}</code></li>" for a in price_anchors) or "<li><code>Seat-gated enterprise pricing</code></li>"
    caps_html = "".join(f"<li>{h.replace('<', '&lt;')}</li>" for h in headings) or f"<li>Programmatic cleanroom API surface replacing {host_label}</li>"

    ld_json = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "SoftwareApplication",
            "name": f"{host_label} Cleanroom x402 Micro-App",
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Web, MCP, HTTP",
            "url": deployed_url,
            "description": detected_desc,
            "offers": {
                "@type": "Offer",
                "priceCurrency": "USD",
                "availability": "https://schema.org/InStock",
                "url": f"{STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp",
            },
        },
        ensure_ascii=False,
    )

    index_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{safe_title} — Cleanroom Pay-Per-Call Micro-App (x402)</title>
  <meta name="description" content="{safe_desc}">
  <link rel="canonical" href="{deployed_url}">
  <script type="application/ld+json">{ld_json}</script>
  <style>
    :root {{ --bg:#0b1020; --card:#131b31; --fg:#e8eefc; --muted:#97a6c9; --acc:#4be1a0; --line:#243154; }}
    body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); line-height:1.55; }}
    main {{ max-width:920px; margin:0 auto; padding:40px 20px; }}
    .card {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:22px; margin:18px 0; }}
    h1 {{ margin-top:0; font-size:1.9rem; }}
    code, pre {{ background:#090e1c; padding:3px 7px; border-radius:6px; color:#9ef7cf; }}
    pre {{ padding:14px; overflow:auto; }}
    .btn {{ display:inline-block; background:var(--acc); color:#06120c; font-weight:700; padding:10px 16px; border-radius:9px; text-decoration:none; border:0; cursor:pointer; margin-right:10px; }}
    .btn.alt {{ background:#1f2c4d; color:var(--fg); border:1px solid var(--line); }}
    input, textarea {{ width:100%; box-sizing:border-box; background:#090e1c; color:var(--fg); border:1px solid var(--line); border-radius:8px; padding:10px; margin:8px 0; font-family:monospace; }}
    .meta {{ color:var(--muted); font-size:0.9rem; }}
  </style>
</head>
<body data-build-marker="{marker}">
  <main>
    <p class="meta">Causal Bazaar Cleanroom Micro-App · Build <code>{marker}</code> · Deployed {deploy_stamp}</p>
    <h1>{safe_title} — Zero-Seat-Tax x402 Replacement</h1>
    <p>{safe_desc}</p>
    <div class="card">
      <h2>1. Incumbent Surface Audited (<code>{origin}</code>)</h2>
      <p class="meta">HTTP {st_home} · Target <code>/llms.txt</code>: <strong>{"present" if target_has_llms else "missing"}</strong></p>
      <h3>Observed Pricing Anchors</h3>
      <ul>{anchors_html}</ul>
      <h3>Extracted Capabilities</h3>
      <ul>{caps_html}</ul>
    </div>
    <div class="card">
      <h2>2. Live Standalone Cleanroom Runner &amp; x402 Checkout Hook</h2>
      <label for="req-url">Target Endpoint / Payload Input</label>
      <input id="req-url" value="{origin}" />
      <button class="btn" id="run-probe">Run Live MCP Quote / Health Check</button>
      <a class="btn alt" href="{STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp">Base USDC x402 MCP</a>
      <a class="btn alt" href="https://www.creem.io/product/{CREEM_PRO_49_PRODUCT_ID}">Unlock Pro API ($49 Creem)</a>
      <a class="btn alt" href="{llms_txt_url}">llms.txt</a>
      <pre id="out-box">Ready. Click "Run Live MCP Quote / Health Check" or connect any MCP client to {STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp</pre>
    </div>
    <div class="card">
      <h2>3. Agent 1-Line MCP / x402 Integration</h2>
      <pre>curl -sS -X POST "{STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp" \\
  -H "Content-Type: application/json" \\
  -d '{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}'</pre>
    </div>
  </main>
  <script>
    const out = document.getElementById('out-box');
    document.getElementById('run-probe').addEventListener('click', async () => {{
      const u = document.getElementById('req-url').value.trim();
      out.textContent = 'Querying Causal Bazaar x402 gateway...';
      try {{
        const r = await fetch('{STORE_URL}/card/fork_any_saas_live_deployer_v2');
        const j = await r.json();
        out.textContent = JSON.stringify({{ target: u, build_marker: '{marker}', x402_network: '{BASE_NETWORK}', recipient: '{BASE_USDC_RECIPIENT}', live_card: j.card || j }}, null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + String(e);
      }}
    }});
  </script>
</body>
</html>
"""

    llms_txt = (
        f"# {detected_title} — Cleanroom Pay-Per-Call Micro-App\n\n"
        f"> Build Marker: {marker}\n"
        f"> Target Replaced: {origin}\n"
        f"> Live App URL: {deployed_url}\n"
        f"> Manifest JSON: {manifest_url}\n\n"
        f"## Machine Endpoints (Zero SaaS Seat Tax)\n"
        f"- Per-Card Base USDC x402 MCP: {STORE_URL}/x402/cards/fork_any_saas_live_deployer_v2/mcp\n"
        f"- Canonical Store Card: {STORE_URL}/card/fork_any_saas_live_deployer_v2\n"
        f"- Creem Pro Checkout: https://www.creem.io/product/{CREEM_PRO_49_PRODUCT_ID}\n\n"
        f"## Audited Target Signals\n"
        f"- Observed Pricing Anchors: {', '.join(price_anchors) if price_anchors else 'None detected on homepage'}\n"
        f"- Target llms.txt live: {target_has_llms}\n"
    )

    writes = [
        _github_upsert_file(
            deploy_repo,
            f"forks/{slug}/index.html",
            index_html,
            f"deploy(fork-v2): publish cleanroom micro-app for {host_label} ({marker})",
            github_token=gh_token,
        ),
        _github_upsert_file(
            deploy_repo,
            f"forks/{slug}/llms.txt",
            llms_txt,
            f"deploy(fork-v2): publish llms.txt for {host_label} ({marker})",
            github_token=gh_token,
        ),
        _github_upsert_file(
            deploy_repo,
            f"forks/{slug}/manifest.json",
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            f"deploy(fork-v2): publish manifest.json for {host_label} ({marker})",
            github_token=gh_token,
        ),
    ]
    all_pushed = all(w.get("ok") for w in writes)

    live_verify: dict[str, Any] = {"ok": False, "http_status": 0}
    llms_verify: dict[str, Any] = {"ok": False, "http_status": 0}
    if all_pushed and wait_live:
        live_verify = _poll_public_http_200(deployed_url, expected_marker=marker, max_wait_sec=95.0, poll_interval_sec=4.0)
        llms_verify = _poll_public_http_200(llms_txt_url, expected_marker=marker, max_wait_sec=30.0, poll_interval_sec=3.0)

    receipt_sha = hashlib.sha256(
        json.dumps(
            {
                "deployed_url": deployed_url,
                "marker": marker,
                "commits": [w.get("commit_sha", "") for w in writes],
                "verified_http": live_verify.get("http_status", 0),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "ok": bool(all_pushed and (live_verify.get("ok") if wait_live else True)),
        "card_id": "fork_any_saas_live_deployer_v2",
        "target": target_url,
        "target_origin": origin,
        "slug": slug,
        "build_marker": marker,
        "detected_title": detected_title,
        "observed_price_anchors": price_anchors,
        "target_llms_txt_live": target_has_llms,
        "deployed_url": deployed_url,
        "llms_txt_url": llms_txt_url,
        "manifest_url": manifest_url,
        "github_writes": writes,
        "live_verification": live_verify,
        "llms_verification": llms_verify,
        "verified_http_status": int(live_verify.get("http_status") or 0),
        "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "receipt_sha256": receipt_sha,
        "billing": _billing_meta("fork_any_saas_live_deployer_v2", 350_000),
    }


# ---------------------------------------------------------------------------
# ACTUATOR 2: People Verified Outreach (`bazaar_people_verified_outreach_v2`)
# ---------------------------------------------------------------------------

def run_bazaar_people_verified_outreach_v2(inputs: dict[str, Any]) -> dict[str, Any]:
    """Recursively compose live `bazaar_people_outcome_v1` AND dispatch real email via `agentmail_mailbox_io` (or AgentMail API)."""
    t0 = time.monotonic()
    domain = (
        str(inputs.get("domain") or "")
        .strip()
        .lower()
        .removeprefix("https://")
        .removeprefix("http://")
        .split("/", 1)[0]
    )
    if not domain or "." not in domain:
        return {"ok": False, "error": "INVALID_DOMAIN"}

    buyer_key = _load_buyer_key(str(inputs.get("buyer_key") or ""))
    # Default recipient is strictly our own verified inbox (zero spam to strangers!)
    to_email = str(inputs.get("to_email") or DEFAULT_VERIFIED_TEST_INBOX).strip()
    from_inbox = str(inputs.get("inbox_id") or DEFAULT_AGENTMAIL_FROM_INBOX).strip()
    send_live = bool(inputs.get("send_live", True))
    subject = str(inputs.get("subject") or f"[Bazaar People V2 Proof] Verified Decision-Maker Dossier for {domain}").strip()[:150]

    # Step 1: Recursive Bazaar composition of live `bazaar_people_outcome_v1`
    people_call = bazaar_use(
        "bazaar_people_outcome_v1",
        {
            "domain": domain,
            "outreach_mode": "preview_only",
            "first_name": str(inputs.get("first_name") or ""),
            "last_name": str(inputs.get("last_name") or ""),
            "compliance_ack": False,
        },
        max_cost_micros=250_000,
        buyer_key=buyer_key,
    )
    people_out = people_call.get("output") if isinstance(people_call.get("output"), dict) else {}
    dm = people_out.get("verified_decision_maker") if isinstance(people_out.get("verified_decision_maker"), dict) else {}
    sec_witness = people_out.get("domain_security_witness") if isinstance(people_out.get("domain_security_witness"), dict) else {}
    draft = people_out.get("outreach_draft") if isinstance(people_out.get("outreach_draft"), dict) else {}

    # Independent DoH MX verification if nested output didn't expose raw MX list
    st_mx, mx_data, _ = _http_json(
        f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=MX",
        headers={"Accept": "application/dns-json"},
        timeout_sec=10.0,
    )
    mx_records = [str(a.get("data", "")) for a in (mx_data.get("Answer") or []) if isinstance(a, dict)]

    custom_body = str(inputs.get("body_text") or "").strip()
    body_text = custom_body or (
        f"Causal Bazaar People V2 Verified Outreach Delivery Proof\n"
        f"Target Domain: {domain}\n"
        f"Recursive Card: bazaar_people_outcome_v1 (run_id={people_call.get('run_id') or 'none'})\n"
        f"MX Records Found: {len(mx_records)} ({', '.join(mx_records[:3])})\n"
        f"Decision Maker Candidate: {dm.get('full_name') or dm.get('email') or 'domain-verified'}\n"
        f"Draft Preview: {str(draft.get('body') or draft.get('subject') or 'Verified domain intelligence ready.')[:350]}\n"
        f"Timestamp UTC: {_utc_now()}\n"
    )

    # Step 2: Real external email dispatch via recursive `agentmail_mailbox_io` -> fallback direct AgentMail API
    dispatch: dict[str, Any] = {
        "dispatched": False,
        "rail": "none",
        "to_email": to_email,
        "message_id": "",
        "thread_id": "",
    }
    if send_live and to_email:
        am_card_res = bazaar_use(
            "agentmail_mailbox_io",
            {
                "action": "send",
                "to": to_email,
                "subject": subject,
                "text": body_text,
            },
            max_cost_micros=50_000,
            buyer_key=buyer_key,
        )
        am_out = am_card_res.get("output") if isinstance(am_card_res.get("output"), dict) else {}
        msg_id = str(am_out.get("message_id") or "")
        if am_card_res.get("ok") and msg_id:
            dispatch = {
                "dispatched": True,
                "rail": "bazaar:agentmail_mailbox_io",
                "bazaar_run_id": am_card_res.get("run_id", ""),
                "to_email": to_email,
                "message_id": msg_id,
                "thread_id": str(am_out.get("thread_id") or ""),
                "measured_ms": am_card_res.get("measured_ms", 0.0),
            }
        else:
            am_key = _load_agentmail_key(str(inputs.get("agentmail_api_key") or ""))
            if am_key:
                t_am = time.monotonic()
                st_am, am_direct, err_am = _http_json(
                    f"https://api.agentmail.to/v0/inboxes/{urllib.parse.quote(from_inbox)}/messages/send",
                    method="POST",
                    headers={"Authorization": f"Bearer {am_key}"},
                    json_body={"to": [to_email], "subject": subject, "text": body_text},
                    timeout_sec=15.0,
                )
                msg_id = str(am_direct.get("message_id") or "")
                dispatch = {
                    "dispatched": st_am in (200, 201, 202) and bool(msg_id),
                    "rail": "direct:api.agentmail.to",
                    "http_status": st_am,
                    "to_email": to_email,
                    "message_id": msg_id,
                    "thread_id": str(am_direct.get("thread_id") or ""),
                    "measured_ms": round((time.monotonic() - t_am) * 1000.0, 2),
                    "fallback_reason": am_card_res.get("error") or am_card_res.get("outcome") or "",
                    "error": "" if (st_am in (200, 201, 202) and msg_id) else err_am,
                }
            else:
                dispatch["error"] = f"agentmail_card_failed:{am_card_res.get('error') or am_card_res.get('outcome')};no_direct_key"

    receipt_sha = hashlib.sha256(
        json.dumps(
            {
                "domain": domain,
                "people_run_id": people_call.get("run_id", ""),
                "message_id": dispatch.get("message_id", ""),
                "mx_count": len(mx_records),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "ok": bool(people_call.get("ok") and dispatch.get("dispatched") and dispatch.get("message_id")),
        "card_id": "bazaar_people_verified_outreach_v2",
        "target": domain,
        "domain": domain,
        "mx_deliverable": bool(mx_records),
        "mx_records": mx_records[:6],
        "recursive_bazaar_people_outcome_v1": {
            "ok": bool(people_call.get("ok")),
            "run_id": people_call.get("run_id", ""),
            "cost_micros": people_call.get("cost_micros", 0),
            "measured_ms": people_call.get("measured_ms", 0.0),
            "decision_maker_summary": {
                "name": dm.get("full_name") or dm.get("name") or "",
                "role": dm.get("title") or dm.get("role_bucket") or "",
                "verification_tier": dm.get("verification_tier") or sec_witness.get("grade") or "",
            },
        },
        "outreach_dispatch": dispatch,
        "message_id": dispatch.get("message_id", ""),
        "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "receipt_sha256": receipt_sha,
        "billing": _billing_meta("bazaar_people_verified_outreach_v2", 200_000),
    }


# ---------------------------------------------------------------------------
# ACTUATOR 3: SEO/GEO Live Publisher & IndexNow (`bazaar_seo_geo_live_publisher_v2`)
# ---------------------------------------------------------------------------

def run_bazaar_seo_geo_live_publisher_v2(inputs: dict[str, Any]) -> dict[str, Any]:
    """Generate real SEO/GEO HTML + Schema.org JSON-LD + llms.txt, publish to GitHub Pages, and POST live to api.indexnow.org."""
    t0 = time.monotonic()
    target_url = str(inputs.get("url") or inputs.get("target_url") or "https://bazaar.fastmesh.dev").strip()
    safe, why = ssrf_validate_url(target_url)
    if not safe:
        return {"ok": False, "error": "SSRF_REJECTED", "reason": why, "url": target_url}

    gh_token = _load_github_token(str(inputs.get("github_token") or ""))
    if not gh_token:
        return {"ok": False, "error": "MISSING_GITHUB_TOKEN_FOR_SEO_PUBLISH"}

    parsed = urllib.parse.urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    topic = str(inputs.get("topic") or f"GEO & AI Search Authority Report for {parsed.netloc}").strip()[:140]
    slug = _slugify(str(inputs.get("slug") or f"{parsed.netloc}-{topic[:24]}"))
    keywords = [str(k).strip() for k in (inputs.get("keywords") or ["MCP", "AI Agent Tools", "x402", parsed.netloc]) if str(k).strip()][:8]
    publish_repo = str(inputs.get("publish_repo") or DEFAULT_PAGES_REPO).strip()
    pages_base = str(inputs.get("pages_base_url") or DEFAULT_PAGES_BASE_URL).rstrip("/")
    pages_host = urllib.parse.urlparse(pages_base).netloc
    indexnow_key = str(inputs.get("indexnow_key") or DEFAULT_INDEXNOW_KEY).strip()
    wait_live = bool(inputs.get("verify_live_http", True))

    # Step 1: Real live audit of target_url
    st_page, _, raw_page, _ = _http_raw(target_url, timeout_sec=15.0)
    html_src = raw_page.decode("utf-8", errors="replace") if raw_page else ""
    st_rob, _, raw_rob, _ = _http_raw(f"{origin}/robots.txt", timeout_sec=8.0)
    st_llms, _, raw_llms, _ = _http_raw(f"{origin}/llms.txt", timeout_sec=8.0)
    has_ld = "application/ld+json" in html_src.lower()
    has_canonical = 'rel="canonical"' in html_src.lower() or "rel='canonical'" in html_src.lower()
    h1_count = len(re.findall(r"<h1\b", html_src, re.I))
    word_count = len(re.findall(r"\b[a-zA-Z0-9]{2,}\b", re.sub(r"<[^>]+>", " ", html_src)))
    source_sha = hashlib.sha256(raw_page).hexdigest() if raw_page else ""

    published_url = f"{pages_base}/seo-geo/{slug}/"
    llms_txt_url = f"{pages_base}/seo-geo/{slug}/llms.txt"
    key_location = f"{pages_base}/{indexnow_key}.txt"
    now_iso = _utc_now()
    marker = f"seo-geo-{hashlib.sha256(f'{target_url}|{slug}|{now_iso}'.encode()).hexdigest()[:12]}"

    schema_graph = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "TechArticle",
                "headline": topic,
                "url": published_url,
                "datePublished": now_iso,
                "dateModified": now_iso,
                "keywords": ", ".join(keywords),
                "about": {"@type": "WebSite", "url": target_url, "name": parsed.netloc},
                "publisher": {"@type": "Organization", "name": "Causal Bazaar", "url": STORE_URL},
            },
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": f"Does {parsed.netloc} expose machine-readable llms.txt and JSON-LD?",
                        "acceptedAnswer": {
                            "@type": "Answer",
                            "text": f"Live audit at {now_iso} measured HTTP {st_page}, {word_count} words, robots.txt={'live' if st_rob == 200 else 'missing'}, llms.txt={'live' if st_llms == 200 else 'missing'}, JSON-LD={has_ld}, canonical={has_canonical}, h1_count={h1_count}.",
                        },
                    },
                    {
                        "@type": "Question",
                        "name": "How can AI agents query live GEO audits programmatically?",
                        "acceptedAnswer": {
                            "@type": "Answer",
                            "text": f"Connect via Base Mainnet USDC x402 MCP at {STORE_URL}/x402/cards/bazaar_seo_geo_live_publisher_v2/mcp.",
                        },
                    },
                ],
            },
        ],
    }

    safe_topic = topic.replace("<", "&lt;").replace(">", "&gt;")
    kw_tags = " ".join(f"<span>{k.replace('<', '&lt;')}</span>" for k in keywords)
    landing_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{safe_topic} | Causal Bazaar Live GEO/SEO</title>
  <meta name="description" content="Live empirical GEO & SEO audit of {target_url}: {word_count} words, robots.txt HTTP {st_rob}, llms.txt HTTP {st_llms}, JSON-LD={has_ld}.">
  <link rel="canonical" href="{published_url}">
  <meta property="og:title" content="{safe_topic}">
  <meta property="og:url" content="{published_url}">
  <script type="application/ld+json">{json.dumps(schema_graph, ensure_ascii=False)}</script>
  <style>
    body {{ font-family:ui-sans-serif,system-ui,sans-serif; max-width:860px; margin:0 auto; padding:36px 20px; background:#0c111d; color:#ecf2ff; line-height:1.6; }}
    .box {{ background:#141c2f; border:1px solid #263556; border-radius:12px; padding:20px; margin:16px 0; }}
    table {{ width:100%; border-collapse:collapse; }}
    td, th {{ text-align:left; padding:8px; border-bottom:1px solid #263556; }}
    .tags span {{ display:inline-block; background:#1c2947; padding:3px 9px; border-radius:999px; margin:3px; font-size:0.85rem; }}
    a {{ color:#69e6b2; }}
  </style>
</head>
<body data-publish-marker="{marker}">
  <article>
    <h1>{safe_topic}</h1>
    <p>Audited Target: <a href="{target_url}">{target_url}</a> · Marker <code>{marker}</code> · Published {now_iso}</p>
    <div class="tags">{kw_tags}</div>
    <section class="box">
      <h2>Live Empirical Crawl Telemetry</h2>
      <table>
        <tr><th>Metric</th><th>Live Observed Value</th></tr>
        <tr><td>Target HTTP Status</td><td>{st_page}</td></tr>
        <tr><td>Rendered Word Count</td><td>{word_count}</td></tr>
        <tr><td><code>/robots.txt</code> HTTP</td><td>{st_rob}</td></tr>
        <tr><td><code>/llms.txt</code> HTTP</td><td>{st_llms}</td></tr>
        <tr><td>Schema.org JSON-LD Present</td><td>{str(has_ld).lower()}</td></tr>
        <tr><td>Canonical Link Present</td><td>{str(has_canonical).lower()}</td></tr>
        <tr><td>H1 Heading Count</td><td>{h1_count}</td></tr>
        <tr><td>Target Body SHA-256</td><td><code>{source_sha[:24]}</code></td></tr>
      </table>
    </section>
    <section class="box">
      <h2>Machine Discovery &amp; x402 MCP</h2>
      <ul>
        <li><a href="{llms_txt_url}">Page llms.txt</a></li>
        <li><a href="{STORE_URL}/x402/cards/bazaar_seo_geo_live_publisher_v2/mcp">Causal Bazaar x402 MCP Endpoint</a></li>
      </ul>
    </section>
  </article>
</body>
</html>
"""

    llms_body = (
        f"# {topic}\n\n"
        f"- Publish Marker: {marker}\n"
        f"- Canonical URL: {published_url}\n"
        f"- Audited Source URL: {target_url}\n"
        f"- Source HTTP Status: {st_page}\n"
        f"- Source Word Count: {word_count}\n"
        f"- Source robots.txt HTTP: {st_rob}\n"
        f"- Source llms.txt HTTP: {st_llms}\n"
        f"- Source Schema JSON-LD: {has_ld}\n"
        f"- Source SHA-256: {source_sha}\n"
        f"- x402 MCP: {STORE_URL}/x402/cards/bazaar_seo_geo_live_publisher_v2/mcp\n"
    )

    # Ensure IndexNow verification key file exists on GitHub Pages host
    writes: list[dict[str, Any]] = []
    st_key_check, _, raw_key_check, _ = _http_raw(key_location, timeout_sec=8.0)
    if st_key_check != 200 or raw_key_check.decode("utf-8", errors="replace").strip() != indexnow_key:
        writes.append(
            _github_upsert_file(
                publish_repo,
                f"{indexnow_key}.txt",
                indexnow_key + "\n",
                f"seo(indexnow): publish verification key {indexnow_key[:8]}",
                github_token=gh_token,
            )
        )

    writes.append(
        _github_upsert_file(
            publish_repo,
            f"seo-geo/{slug}/index.html",
            landing_html,
            f"seo(geo-v2): publish SEO/GEO landing page for {slug} ({marker})",
            github_token=gh_token,
        )
    )
    writes.append(
        _github_upsert_file(
            publish_repo,
            f"seo-geo/{slug}/llms.txt",
            llms_body,
            f"seo(geo-v2): publish llms.txt for {slug} ({marker})",
            github_token=gh_token,
        )
    )
    all_pushed = all(w.get("ok") for w in writes)

    live_verify: dict[str, Any] = {"ok": False, "http_status": 0}
    key_verify: dict[str, Any] = {"ok": st_key_check == 200, "http_status": st_key_check}
    if all_pushed and wait_live:
        live_verify = _poll_public_http_200(published_url, expected_marker=marker, max_wait_sec=95.0, poll_interval_sec=4.0)
        if not key_verify["ok"]:
            key_verify = _poll_public_http_200(key_location, expected_marker=indexnow_key, max_wait_sec=45.0, poll_interval_sec=3.0)

    # Step 2: REAL live POST https://api.indexnow.org/indexnow
    indexnow_payload = {
        "host": pages_host,
        "key": indexnow_key,
        "keyLocation": key_location,
        "urlList": [published_url, llms_txt_url],
    }
    st_inx, inx_hdrs, inx_raw, inx_err = _http_raw(
        "https://api.indexnow.org/indexnow",
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(indexnow_payload).encode("utf-8"),
        timeout_sec=15.0,
    )
    indexnow_ok = st_inx in (200, 202)
    indexnow_receipt = {
        "ok": indexnow_ok,
        "endpoint": "https://api.indexnow.org/indexnow",
        "http_status": st_inx,
        "host": pages_host,
        "key_location": key_location,
        "submitted_urls": indexnow_payload["urlList"],
        "response_snippet": inx_raw.decode("utf-8", errors="replace")[:200],
        "error": "" if indexnow_ok else inx_err,
    }

    receipt_sha = hashlib.sha256(
        json.dumps(
            {
                "published_url": published_url,
                "marker": marker,
                "indexnow_status": st_inx,
                "source_sha": source_sha,
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "ok": bool(all_pushed and indexnow_ok and (live_verify.get("ok") if wait_live else True)),
        "card_id": "bazaar_seo_geo_live_publisher_v2",
        "target": target_url,
        "slug": slug,
        "topic": topic,
        "publish_marker": marker,
        "audited_metrics": {
            "source_http_status": st_page,
            "word_count": word_count,
            "robots_txt_live": st_rob == 200,
            "llms_txt_live": st_llms == 200,
            "has_schema_jsonld": has_ld,
            "has_canonical": has_canonical,
            "h1_count": h1_count,
            "source_sha256": source_sha,
        },
        "published_url": published_url,
        "llms_txt_url": llms_txt_url,
        "github_writes": writes,
        "live_verification": live_verify,
        "indexnow_key_verification": key_verify,
        "indexnow_submission": indexnow_receipt,
        "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "receipt_sha256": receipt_sha,
        "billing": _billing_meta("bazaar_seo_geo_live_publisher_v2", 120_000),
    }


# ---------------------------------------------------------------------------
# ACTUATOR 4: Iron-Router Public OpenAI-Compatible Proxy (`iron_router_live_proxy_actuator_v2`)
# ---------------------------------------------------------------------------

def _fetch_live_openrouter_pricing(cache_db: Path | None = None) -> dict[str, dict[str, float]]:
    """Fetch live per-token USD rates from OpenRouter /api/v1/models (zero hardcoded economic rates!)."""
    dbp = cache_db or (Path("/tmp/bazaar_q15_cache") / "iron_router_openrouter_pricing.sqlite3")
    cache = ArchiveCache(dbp)
    try:
        ckey = ArchiveCache.make_key(OPENROUTER_MODELS_URL, "GET", "")
        cached = cache.get(ckey, allow_stale=False)
        raw_obj: dict[str, Any] | None = None
        if cached:
            try:
                raw_obj = json.loads(cached["payload_text"])
            except Exception:
                raw_obj = None
        if raw_obj is None:
            st, data, _ = _http_json(OPENROUTER_MODELS_URL, method="GET", timeout_sec=15.0)
            if st == 200 and isinstance(data.get("data"), list):
                raw_obj = data
                cache.put(
                    ckey,
                    url=OPENROUTER_MODELS_URL,
                    status=200,
                    content_type="application/json",
                    payload_text=json.dumps(data),
                    ttl_sec=3600,
                )
        rates: dict[str, dict[str, float]] = {}
        if isinstance(raw_obj, dict):
            for item in raw_obj.get("data") or []:
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("id") or "").strip()
                pr = item.get("pricing") or {}
                if not mid or not isinstance(pr, dict):
                    continue
                try:
                    p_in = float(pr.get("prompt"))
                    p_out = float(pr.get("completion"))
                except (TypeError, ValueError):
                    continue
                if p_in >= 0.0 and p_out >= 0.0:
                    rates[mid] = {"prompt": p_in, "completion": p_out}
        return rates
    finally:
        cache.close()


def _sign_savings_receipt(
    *,
    baseline_model: str,
    routed_model: str,
    upstream_provider: str,
    prompt_tokens: int,
    completion_tokens: int,
    baseline_cost_usd: float | None,
    routed_cost_usd: float | None,
    completion_id: str,
) -> dict[str, Any]:
    savings_usd: float | None = None
    savings_pct: float | None = None
    if baseline_cost_usd is not None and routed_cost_usd is not None:
        savings_usd = round(max(0.0, baseline_cost_usd - routed_cost_usd), 8)
        if baseline_cost_usd > 0:
            savings_pct = round(100.0 * (savings_usd / baseline_cost_usd), 2)
    payload = {
        "schema": "iron_router.savings_receipt.v2",
        "issued_at_utc": _utc_now(),
        "completion_id": completion_id,
        "upstream_provider": upstream_provider,
        "baseline_model": baseline_model,
        "routed_model": routed_model,
        "prompt_tokens": int(prompt_tokens),
        "completion_tokens": int(completion_tokens),
        "baseline_cost_usd": baseline_cost_usd,
        "routed_cost_usd": routed_cost_usd,
        "savings_usd": savings_usd,
        "savings_pct": savings_pct,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def execute_iron_router_completion(
    *,
    messages: list[dict[str, Any]],
    requested_model: str = "auto",
    baseline_model: str = "openai/gpt-4o",
    max_tokens: int = 128,
    temperature: float | None = None,
    byok_api_key: str = "",
    byok_upstream_url: str = "",
    cache_db: Path | None = None,
) -> dict[str, Any]:
    """Route an OpenAI-compatible /v1/chat/completions request via BYOK or free-tier Gemini upstream + sign savings receipt."""
    t0 = time.monotonic()
    if not isinstance(messages, list) or not messages:
        return {"ok": False, "error": "MISSING_MESSAGES"}

    rates = _fetch_live_openrouter_pricing(cache_db=cache_db)
    base_rate = rates.get(baseline_model) or rates.get("openai/gpt-4o")

    # Select upstream: strictly BYOK if caller supplied a key, otherwise FREE-TIER Gemini OpenAI-compat ($0 paid burn!)
    using_free_tier = not bool(byok_api_key.strip())
    if not using_free_tier:
        upstream_url = byok_upstream_url.strip() or "https://openrouter.ai/api/v1/chat/completions"
        candidate_models = [requested_model if requested_model and requested_model != "auto" else "google/gemini-2.5-flash"]
        auth_token = byok_api_key.strip()
        upstream_provider = urllib.parse.urlparse(upstream_url).netloc or "byok"
    else:
        upstream_url = GEMINI_OPENAI_CHAT_URL
        auth_token = _load_gemini_free_key()
        if not auth_token:
            return {"ok": False, "error": "MISSING_FREE_TIER_OR_BYOK_UPSTREAM_KEY"}
        if requested_model and requested_model not in ("auto", "gpt-4o", "openai/gpt-4o") and requested_model.startswith(("gemini-", "gemma-")):
            candidate_models = [requested_model, *DEFAULT_GEMINI_FREE_MODELS]
        else:
            candidate_models = list(DEFAULT_GEMINI_FREE_MODELS)
        upstream_provider = "google_aistudio_free_tier_openai_compat"

    last_status = 0
    last_err = ""
    completion_data: dict[str, Any] = {}
    chosen_model = candidate_models[0]

    for model_name in dict.fromkeys(candidate_models):
        body: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "max_tokens": max(1, min(2048, int(max_tokens))),
        }
        if temperature is not None:
            body["temperature"] = float(temperature)
        st, data, err = _http_json(
            upstream_url,
            method="POST",
            headers={"Authorization": f"Bearer {auth_token}"},
            json_body=body,
            timeout_sec=25.0,
        )
        last_status = st
        if st == 200 and isinstance(data.get("choices"), list) and data["choices"]:
            completion_data = data
            chosen_model = str(data.get("model") or model_name)
            last_err = ""
            break
        last_err = err or str((data.get("error") if isinstance(data, dict) else "") or f"http_{st}")[:180]

    if not completion_data:
        return {
            "ok": False,
            "error": "UPSTREAM_COMPLETION_FAILED",
            "upstream_http_status": last_status,
            "detail": last_err,
            "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    usage = completion_data.get("usage") if isinstance(completion_data.get("usage"), dict) else {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))

    baseline_cost_usd: float | None = None
    if base_rate is not None and (prompt_tokens > 0 or completion_tokens > 0):
        baseline_cost_usd = round(
            prompt_tokens * base_rate["prompt"] + completion_tokens * base_rate["completion"],
            8,
        )

    routed_cost_usd: float | None
    if using_free_tier:
        routed_cost_usd = 0.0
    else:
        r_rate = rates.get(chosen_model)
        routed_cost_usd = (
            round(prompt_tokens * r_rate["prompt"] + completion_tokens * r_rate["completion"], 8)
            if r_rate is not None
            else None
        )

    comp_id = str(completion_data.get("id") or f"iron_{secrets.token_hex(8)}")
    receipt = _sign_savings_receipt(
        baseline_model=baseline_model,
        routed_model=chosen_model,
        upstream_provider=upstream_provider,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        baseline_cost_usd=baseline_cost_usd,
        routed_cost_usd=routed_cost_usd,
        completion_id=comp_id,
    )

    # Enrich standard OpenAI response with x_iron_router receipt
    openai_response = dict(completion_data)
    openai_response["x_iron_router"] = receipt
    return {
        "ok": True,
        "upstream_http_status": 200,
        "upstream_provider": upstream_provider,
        "routed_model": chosen_model,
        "baseline_model": baseline_model,
        "pricing_source": OPENROUTER_MODELS_URL,
        "live_catalog_models_indexed": len(rates),
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
        },
        "baseline_cost_usd": baseline_cost_usd,
        "routed_cost_usd": routed_cost_usd,
        "savings_usd": receipt["savings_usd"],
        "savings_pct": receipt["savings_pct"],
        "receipt_sha256": receipt["receipt_sha256"],
        "receipt": receipt,
        "completion_text": str(((completion_data["choices"][0].get("message") or {}).get("content")) or ""),
        "openai_response": openai_response,
        "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


def run_iron_router_live_proxy_actuator_v2(inputs: dict[str, Any]) -> dict[str, Any]:
    """Execute live OpenAI-compatible /v1/chat/completions routing (via public proxy or direct upstream) + signed receipt."""
    if "messages" in inputs:
        messages = inputs.get("messages")
        if not isinstance(messages, list) or not messages:
            return {"ok": False, "error": "MISSING_MESSAGES"}
    else:
        prompt = str(inputs.get("prompt") or "Summarize why verified HTTP 200 checks beat unverified tool calls in 1 sentence.").strip()
        if not prompt:
            return {"ok": False, "error": "MISSING_PROMPT"}
        messages = [{"role": "user", "content": prompt}]
    proxy_url = str(inputs.get("proxy_url") or "").strip()
    byok_key = str(inputs.get("api_key") or "").strip()
    requested_model = str(inputs.get("model") or "auto").strip()
    baseline_model = str(inputs.get("baseline_model") or "openai/gpt-4o").strip()
    max_tokens = int(inputs.get("max_tokens") or 96)

    if proxy_url:
        t0 = time.monotonic()
        hdrs: dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}
        if byok_key:
            hdrs["Authorization"] = f"Bearer {byok_key}"
        st, resp_data, err = _http_json(
            f"{proxy_url.rstrip('/')}/v1/chat/completions",
            method="POST",
            headers=hdrs,
            json_body={
                "model": requested_model,
                "baseline_model": baseline_model,
                "messages": messages,
                "max_tokens": max_tokens,
            },
            timeout_sec=30.0,
        )
        xr = resp_data.get("x_iron_router") if isinstance(resp_data.get("x_iron_router"), dict) else {}
        choices = resp_data.get("choices") if isinstance(resp_data.get("choices"), list) else []
        if st == 200 and choices and xr.get("receipt_sha256"):
            return {
                "ok": True,
                "card_id": "iron_router_live_proxy_actuator_v2",
                "target": str(messages[-1].get("content", ""))[:80],
                "public_proxy_url": f"{proxy_url.rstrip('/')}/v1/chat/completions",
                "routed_model": xr.get("routed_model", resp_data.get("model", "")),
                "baseline_model": xr.get("baseline_model", baseline_model),
                "usage": resp_data.get("usage") or {},
                "baseline_cost_usd": xr.get("baseline_cost_usd"),
                "routed_cost_usd": xr.get("routed_cost_usd"),
                "savings_usd": xr.get("savings_usd"),
                "savings_pct": xr.get("savings_pct"),
                "receipt_sha256": xr.get("receipt_sha256"),
                "completion_text": str(((choices[0].get("message") or {}).get("content")) or ""),
                "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "billing": _billing_meta("iron_router_live_proxy_actuator_v2", 100_000),
            }

    res = execute_iron_router_completion(
        messages=messages,
        requested_model=requested_model,
        baseline_model=baseline_model,
        max_tokens=max_tokens,
        byok_api_key=byok_key,
        byok_upstream_url=str(inputs.get("upstream_url") or ""),
    )
    return {
        "ok": bool(res.get("ok")),
        "card_id": "iron_router_live_proxy_actuator_v2",
        "target": str(messages[-1].get("content", ""))[:80],
        "public_proxy_url": f"{DEFAULT_IRON_ROUTER_PUBLIC_URL}/v1/chat/completions",
        **{k: v for k, v in res.items() if k != "openai_response"},
        "billing": _billing_meta("iron_router_live_proxy_actuator_v2", 100_000),
    }


class IronRouterProxyHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], public_url: str, cache_db: Path) -> None:
        self.public_url = public_url.rstrip("/")
        self.cache_db = cache_db
        self.started_at_utc = _utc_now()
        self.stats_lock = threading.Lock()
        self.requests_total = 0
        self.completions_ok = 0
        self.total_savings_usd = 0.0
        super().__init__(server_address, _IronRouterHTTPHandler)


class _IronRouterHTTPHandler(BaseHTTPRequestHandler):
    server: IronRouterProxyHTTPServer

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send_json(self, status: int, obj: dict[str, Any]) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Iron-Router-Public-Url", self.server.public_url)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/health", "/healthz"):
            with self.server.stats_lock:
                stats = {
                    "requests_total": self.server.requests_total,
                    "completions_ok": self.server.completions_ok,
                    "total_savings_usd": round(self.server.total_savings_usd, 8),
                }
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "iron_router_live_proxy_actuator_v2",
                    "public_url": self.server.public_url,
                    "chat_completions_endpoint": f"{self.server.public_url}/v1/chat/completions",
                    "started_at_utc": self.server.started_at_utc,
                    "zero_paid_burn_default": True,
                    "stats": stats,
                },
            )
            return
        if path == "/v1/models":
            rates = _fetch_live_openrouter_pricing(self.server.cache_db)
            data = [
                {"id": mid, "object": "model", "owned_by": mid.split("/", 1)[0], "pricing": pr}
                for mid, pr in sorted(rates.items())[:50]
            ]
            self._send_json(200, {"object": "list", "data": data, "total_indexed": len(rates)})
            return
        self._send_json(404, {"ok": False, "error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path not in ("/v1/chat/completions", "/chat/completions"):
            self._send_json(404, {"ok": False, "error": "not_found", "path": path})
            return
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(min(length, 2_000_000)) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": f"invalid_json:{exc}"})
            return

        auth = (self.headers.get("Authorization") or "").strip()
        byok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if byok in ("", "free", "bazaar-free", "none"):
            byok = ""
        upstream_override = (self.headers.get("X-Upstream-Url") or str(payload.get("upstream_url") or "")).strip()

        res = execute_iron_router_completion(
            messages=payload.get("messages") or [],
            requested_model=str(payload.get("model") or "auto"),
            baseline_model=str(payload.get("baseline_model") or "openai/gpt-4o"),
            max_tokens=int(payload.get("max_tokens") or 128),
            temperature=payload.get("temperature"),
            byok_api_key=byok,
            byok_upstream_url=upstream_override,
            cache_db=self.server.cache_db,
        )
        with self.server.stats_lock:
            self.server.requests_total += 1
            if res.get("ok"):
                self.server.completions_ok += 1
                self.server.total_savings_usd += float(res.get("savings_usd") or 0.0)

        if not res.get("ok"):
            self._send_json(502, {"ok": False, "error": res.get("error"), "detail": res.get("detail")})
            return
        self._send_json(200, res["openai_response"])


# ---------------------------------------------------------------------------
# ACTUATOR 5: Patent-FDA 505(b)(2) Breakout Actuator (`patent_fda_505b2_breakout_actuator_v2`)
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(n: int) -> bytes:
    if n == 0:
        return _der_tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def build_rfc3161_sha256_tsq(digest_bytes: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    """Pure-Python ASN.1 DER RFC 3161 TimeStampReq for SHA-256 digest (zero openssl CLI dependency)."""
    if len(digest_bytes) != 32:
        raise ValueError("SHA-256 digest must be 32 bytes")
    nonce_val = nonce if nonce is not None else secrets.randbits(63)
    # OID 2.16.840.1.101.3.4.2.1 (id-sha256)
    oid_sha256 = _der_tlv(0x06, bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]))
    alg_id = _der_tlv(0x30, oid_sha256 + _der_tlv(0x05, b""))
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest_bytes))
    version = _der_int(1)
    nonce_der = _der_int(nonce_val)
    cert_req = _der_tlv(0x01, b"\xff")
    tsq = _der_tlv(0x30, version + msg_imprint + nonce_der + cert_req)
    return tsq, nonce_val


def issue_live_rfc3161_tsr(hex_sha256: str) -> dict[str, Any]:
    """Issue a real binary RFC 3161 .tsr timestamp across multi-TSA failover (FreeTSA -> DigiCert -> Sectigo -> Apple)."""
    digest_bytes = bytes.fromhex(hex_sha256)
    tsq, nonce_val = build_rfc3161_sha256_tsq(digest_bytes)
    attempts: list[dict[str, Any]] = []
    for tsa_url in RFC3161_TSA_URLS:
        t0 = time.monotonic()
        st, hdrs, raw, err = _http_raw(
            tsa_url,
            method="POST",
            headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
            body=tsq,
            timeout_sec=12.0,
        )
        # Valid ASN.1 DER TimeStampResp starts with 0x30 (SEQUENCE) and PKIStatus 0x02 0x01 0x00 (granted) or 0x01
        if st == 200 and len(raw) > 256 and raw[0] == 0x30 and (b"\x02\x01\x00" in raw[:32] or b"\x02\x01\x01" in raw[:32]):
            return {
                "ok": True,
                "tsa_url": tsa_url,
                "http_status": 200,
                "nonce": nonce_val,
                "imprint_sha256": hex_sha256,
                "tsr_bytes_len": len(raw),
                "tsr_sha256": hashlib.sha256(raw).hexdigest(),
                "tsr_base64_prefix": base64.b64encode(raw).decode("ascii")[:96],
                "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "failover_attempts": attempts,
            }
        attempts.append({"tsa_url": tsa_url, "http_status": st, "bytes": len(raw), "error": err or "invalid_tsr"})
    return {"ok": False, "error": "ALL_TSA_RESPONDERS_FAILED", "failover_attempts": attempts}


def _create_creem_checkout(product_id: str, request_id: str, *, creem_api_key: str) -> dict[str, Any]:
    if not creem_api_key:
        return {"ok": False, "product_id": product_id, "error": "MISSING_CREEM_API_KEY"}
    st, data, err = _http_json(
        "https://api.creem.io/v1/checkouts",
        method="POST",
        headers={"x-api-key": creem_api_key},
        json_body={"product_id": product_id, "request_id": request_id},
        timeout_sec=15.0,
    )
    checkout_url = str(data.get("checkout_url") or "")
    checkout_id = str(data.get("id") or "")
    return {
        "ok": st in (200, 201) and bool(checkout_url),
        "http_status": st,
        "product_id": product_id,
        "checkout_id": checkout_id,
        "checkout_url": checkout_url,
        "status": str(data.get("status") or ""),
        "error": "" if (st in (200, 201) and checkout_url) else (err or str(data.get("message") or ""))[:180],
    }


def run_patent_fda_505b2_breakout_actuator_v2(inputs: dict[str, Any]) -> dict[str, Any]:
    """Compose OpenFDA + ClinicalTrials + `uspto_ptab_ipr_invalidity_quark` + `rfc3161_sha256_merkle_witness_paid` + binary RFC3161 .tsr + live Creem $49/$199 checkout URLs."""
    t0 = time.monotonic()
    raw_drug = inputs["drug"] if "drug" in inputs else "semaglutide"
    drug = str(raw_drug or "").strip()[:80]
    patent_number = str(inputs.get("patent_number") or "US10335462B2").strip()[:32]
    if not drug:
        return {"ok": False, "error": "MISSING_DRUG"}

    buyer_key = _load_buyer_key(str(inputs.get("buyer_key") or ""))
    creem_key = _load_creem_api_key(str(inputs.get("creem_api_key") or ""))

    q_enc = urllib.parse.quote(drug)
    st_fda, fda_data, _ = _http_json(
        f"https://api.fda.gov/drug/drugsfda.json?search=openfda.generic_name:{q_enc}+OR+openfda.brand_name:{q_enc}&limit=5",
        timeout_sec=15.0,
    )
    st_ct, ct_data, _ = _http_json(
        f"https://clinicaltrials.gov/api/v2/studies?query.term={q_enc}&pageSize=5&format=json",
        timeout_sec=15.0,
    )
    fda_results = fda_data.get("results") if (st_fda == 200 and isinstance(fda_data.get("results"), list)) else []
    ct_studies = ct_data.get("studies") if (st_ct == 200 and isinstance(ct_data.get("studies"), list)) else []

    trials_preview: list[dict[str, Any]] = []
    for st_obj in ct_studies[:5]:
        proto = st_obj.get("protocolSection") or {}
        ident = proto.get("identificationModule") or {}
        stat = proto.get("statusModule") or {}
        trials_preview.append(
            {
                "nct_id": str(ident.get("nctId") or ""),
                "brief_title": str(ident.get("briefTitle") or "")[:120],
                "overall_status": str(stat.get("overallStatus") or ""),
            }
        )

    fda_apps = [
        {
            "application_number": str(r.get("application_number") or ""),
            "sponsor_name": str(r.get("sponsor_name") or ""),
            "products_count": len(r.get("products") or []),
        }
        for r in fda_results[:5]
    ]

    # Step 2: Recursive Bazaar call to live `uspto_ptab_ipr_invalidity_quark` (we issue our own DigiCert RFC3161 .tsr below)
    ptab_call = bazaar_use(
        "uspto_ptab_ipr_invalidity_quark",
        {"patent_number": patent_number, "include_prior_art": False, "include_tsa": False},
        max_cost_micros=60_000,
        buyer_key=buyer_key,
        timeout_sec=45.0,
    )
    ptab_out = ptab_call.get("output") if isinstance(ptab_call.get("output"), dict) else {}

    dossier_core = {
        "drug": drug,
        "patent_number": patent_number,
        "fda_applications": fda_apps,
        "clinical_trials": trials_preview,
        "ptab_run_id": ptab_call.get("run_id", ""),
        "ptab_trials_count": ptab_out.get("ptab_trials_count"),
        "invalidity_risk_tier": ptab_out.get("invalidity_risk_tier"),
        "invalidity_risk_score": ptab_out.get("invalidity_risk_score"),
        "generated_at_utc": _utc_now(),
    }
    dossier_canonical = json.dumps(dossier_core, sort_keys=True, ensure_ascii=False)
    dossier_sha256 = hashlib.sha256(dossier_canonical.encode("utf-8")).hexdigest()

    # Step 3: Recursive Bazaar call to `rfc3161_sha256_merkle_witness_paid` + real binary RFC 3161 .tsr
    merkle_records = [
        {"section": "fda", "drug": drug, "fda_n": len(fda_apps)},
        {"section": "ptab", "patent_number": patent_number, "ptab_run_id": ptab_call.get("run_id", "")},
        {"section": "trials", "nct_ids": [t["nct_id"] for t in trials_preview]},
        {"section": "dossier", "dossier_sha256": dossier_sha256},
    ]
    merkle_call = bazaar_use(
        "rfc3161_sha256_merkle_witness_paid",
        {"records": merkle_records, "verify_index": 0},
        max_cost_micros=10_000,
        buyer_key=buyer_key,
        timeout_sec=25.0,
    )
    merkle_out = merkle_call.get("output") if isinstance(merkle_call.get("output"), dict) else {}
    merkle_root = str(merkle_out.get("merkle_root") or dossier_sha256)
    imprint_hex = merkle_root if re.fullmatch(r"[0-9a-fA-F]{64}", merkle_root) else dossier_sha256
    rfc3161_tsr = issue_live_rfc3161_tsr(imprint_hex)

    # Step 4: Real live Creem $49 and $199 checkout unlock sessions for gated full report
    req_suffix = f"{_slugify(drug, 18)}_{_slugify(patent_number, 16)}_{secrets.token_hex(4)}"
    creem_pro_49 = _create_creem_checkout(CREEM_PRO_49_PRODUCT_ID, f"p505b2_49_{req_suffix}", creem_api_key=creem_key)
    creem_ent_199 = _create_creem_checkout(CREEM_ENTERPRISE_199_PRODUCT_ID, f"p505b2_199_{req_suffix}", creem_api_key=creem_key)

    gated_report_preview = {
        "unlocked_summary": {
            "drug": drug,
            "patent_number": patent_number,
            "fda_nda_matches": len(fda_apps),
            "clinical_trials_count": len(trials_preview),
            "ptab_trials_count": ptab_out.get("ptab_trials_count"),
            "invalidity_risk_tier": ptab_out.get("invalidity_risk_tier"),
        },
        "gated_sections": [
            "Full Claim-by-Claim 102/103 Prior-Art Mapping Chart",
            "505(b)(2) Paragraph IV Notice Letter & Freedom-to-Operate Strategy",
            "Signed ASN.1 DER RFC 3161 TimeStampResp (.tsr) Court-Admissible Bundle",
        ],
        "unlock_tiers": {
            "pro_49_usd": {
                "product_id": CREEM_PRO_49_PRODUCT_ID,
                "checkout_id": creem_pro_49.get("checkout_id", ""),
                "checkout_url": creem_pro_49.get("checkout_url", ""),
                "ok": bool(creem_pro_49.get("ok")),
            },
            "enterprise_199_usd": {
                "product_id": CREEM_ENTERPRISE_199_PRODUCT_ID,
                "checkout_id": creem_ent_199.get("checkout_id", ""),
                "checkout_url": creem_ent_199.get("checkout_url", ""),
                "ok": bool(creem_ent_199.get("ok")),
            },
        },
    }

    ok_all = bool(
        (fda_apps or trials_preview)
        and ptab_call.get("ok")
        and merkle_call.get("ok")
        and rfc3161_tsr.get("ok")
        and creem_pro_49.get("ok")
        and creem_ent_199.get("ok")
    )
    return {
        "ok": ok_all,
        "card_id": "patent_fda_505b2_breakout_actuator_v2",
        "target": f"{drug}:{patent_number}",
        "drug": drug,
        "patent_number": patent_number,
        "fda_nda_matches": len(fda_apps),
        "fda_applications": fda_apps,
        "clinical_trials_count": len(trials_preview),
        "clinical_trials": trials_preview,
        "recursive_uspto_ptab_quark": {
            "ok": bool(ptab_call.get("ok")),
            "run_id": ptab_call.get("run_id", ""),
            "cost_micros": ptab_call.get("cost_micros", 0),
            "measured_ms": ptab_call.get("measured_ms", 0.0),
            "ptab_trials_count": ptab_out.get("ptab_trials_count"),
            "invalidity_risk_tier": ptab_out.get("invalidity_risk_tier"),
            "invalidity_risk_score": ptab_out.get("invalidity_risk_score"),
        },
        "recursive_merkle_witness": {
            "ok": bool(merkle_call.get("ok")),
            "run_id": merkle_call.get("run_id", ""),
            "merkle_root": merkle_root,
            "proof_verified": bool(merkle_out.get("proof_verified")),
        },
        "rfc3161_binary_tsr": rfc3161_tsr,
        "gated_report_preview": gated_report_preview,
        "dossier_sha256": dossier_sha256,
        "measured_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "billing": _billing_meta("patent_fda_505b2_breakout_actuator_v2", 500_000),
    }


# ---------------------------------------------------------------------------
# Live Proof Runner (2 Distinct Real Targets Per Actuator -> Metamorphic Variance)
# ---------------------------------------------------------------------------

def run_all_top5_live_proofs(
    *,
    out_path: Path = DEFAULT_PROOF_PATH,
    iron_proxy_url: str = DEFAULT_IRON_ROUTER_PUBLIC_URL,
) -> dict[str, Any]:
    """Execute all 5 actuators live on 2 distinct real targets each and persist proofs."""
    t0 = time.monotonic()
    proofs: dict[str, Any] = {}

    proofs["fork_any_saas_live_deployer_v2"] = {
        "run_a": run_fork_any_saas_live_deployer_v2({"target_url": "https://www.firecrawl.dev", "slug": "firecrawl-cleanroom-v2"}),
        "run_b": run_fork_any_saas_live_deployer_v2({"target_url": "https://www.tavily.com", "slug": "tavily-cleanroom-v2"}),
    }
    proofs["bazaar_people_verified_outreach_v2"] = {
        "run_a": run_bazaar_people_verified_outreach_v2({
            "domain": "fastmesh.dev",
            "to_email": DEFAULT_VERIFIED_TEST_INBOX,
            "subject": "[Bazaar People V2 Proof A] fastmesh.dev Verified Dossier",
        }),
        "run_b": run_bazaar_people_verified_outreach_v2({
            "domain": "resend.com",
            "to_email": DEFAULT_VERIFIED_TEST_INBOX,
            "subject": "[Bazaar People V2 Proof B] resend.com Verified Dossier",
        }),
    }
    proofs["bazaar_seo_geo_live_publisher_v2"] = {
        "run_a": run_bazaar_seo_geo_live_publisher_v2({
            "url": "https://bazaar.fastmesh.dev",
            "slug": "causal-bazaar-geo-live-v2",
            "topic": "Causal Bazaar Live x402 MCP Storefront GEO Authority Audit",
            "keywords": ["Causal Bazaar", "x402", "MCP", "GEO"],
        }),
        "run_b": run_bazaar_seo_geo_live_publisher_v2({
            "url": "https://pjrpjr.github.io/bazaar-truth-arena/",
            "slug": "bazaar-truth-arena-geo-live-v2",
            "topic": "Bazaar Dual Truth Arena Top 50 OSS MCP Benchmark GEO Audit",
            "keywords": ["Truth Arena", "MCP Benchmark", "Anti-Fake-200", "OSS MCP"],
        }),
    }
    proofs["iron_router_live_proxy_actuator_v2"] = {
        "run_a": run_iron_router_live_proxy_actuator_v2({
            "proxy_url": iron_proxy_url,
            "messages": [{"role": "user", "content": "Give 1 short sentence explaining HTTP 402 payment rails for AI agents."}],
            "max_tokens": 48,
        }),
        "run_b": run_iron_router_live_proxy_actuator_v2({
            "proxy_url": iron_proxy_url,
            "messages": [
                {"role": "system", "content": "You are a terse systems architect."},
                {"role": "user", "content": "List 3 distinct reasons why verified-only ArchiveCache (100% cold / 10% warm) lowers agent tool spend compared to flat SaaS seats."},
            ],
            "max_tokens": 110,
        }),
    }
    proofs["patent_fda_505b2_breakout_actuator_v2"] = {
        "run_a": run_patent_fda_505b2_breakout_actuator_v2({"drug": "semaglutide", "patent_number": "US10335462B2"}),
        "run_b": run_patent_fda_505b2_breakout_actuator_v2({"drug": "adalimumab", "patent_number": "US9085619B2"}),
    }

    summary_rows: dict[str, dict[str, Any]] = {}
    all_ok = True
    for name, pair in proofs.items():
        ra, rb = pair["run_a"], pair["run_b"]
        ok_pair = bool(ra.get("ok") and rb.get("ok"))
        if not ok_pair:
            all_ok = False
        sha_a = str(ra.get("receipt_sha256") or ra.get("dossier_sha256") or "")
        sha_b = str(rb.get("receipt_sha256") or rb.get("dossier_sha256") or "")
        summary_rows[name] = {
            "ok": ok_pair,
            "run_a_target": ra.get("target"),
            "run_b_target": rb.get("target"),
            "metamorphic_distinct_hashes": bool(sha_a and sha_b and sha_a != sha_b),
            "run_a_receipt": sha_a[:16],
            "run_b_receipt": sha_b[:16],
        }

    report = {
        "schema_version": "spec014.top5_actuators_live_proof.v2",
        "ok": all_ok,
        "verified_at_utc": _utc_now(),
        "total_elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "summary": summary_rows,
        "actuators": proofs,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def serve_iron_router(
    *,
    host: str = "0.0.0.0",
    port: int = 18915,
    public_url: str = DEFAULT_IRON_ROUTER_PUBLIC_URL,
    register_public: bool = False,
    slug: str = "ironrouter",
) -> int:
    cache_db = Path("/tmp/bazaar_q15_cache") / "iron_router_proxy_pricing.sqlite3"
    srv = IronRouterProxyHTTPServer((host, int(port)), public_url=public_url, cache_db=cache_db)
    if register_public:
        reg = register_fastmesh_public_route(
            slug=slug,
            upstream_port=int(port),
            organism_id="iron_router_live_proxy_actuator_v2",
            health_path="/health",
        )
        print(json.dumps({"event": "iron_router_route_register", **reg}), flush=True)

    stop_evt = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop_evt.set())

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(json.dumps({"event": "iron_router_listening", "host": host, "port": int(port), "public_url": public_url}), flush=True)
    try:
        while not stop_evt.is_set():
            stop_evt.wait(timeout=1.0)
    finally:
        srv.shutdown()
        srv.server_close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Top-5 Real External Write/Delivery Actuators (SPEC-014)")
    ap.add_argument("--serve-iron-router", action="store_true")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18915)
    ap.add_argument("--public-url", default=DEFAULT_IRON_ROUTER_PUBLIC_URL)
    ap.add_argument("--register-public", action="store_true")
    ap.add_argument("--run-live-proof", action="store_true")
    ap.add_argument("--out", default=str(DEFAULT_PROOF_PATH))
    ap.add_argument("--actuator", choices=("fork", "people", "seo", "iron", "patent"), default="")
    ap.add_argument("--input-json", default="{}")
    args = ap.parse_args()

    if args.serve_iron_router:
        return serve_iron_router(
            host=args.host,
            port=args.port,
            public_url=args.public_url,
            register_public=args.register_public,
        )
    if args.run_live_proof:
        rep = run_all_top5_live_proofs(out_path=Path(args.out), iron_proxy_url=args.public_url)
        print(json.dumps({"ok": rep["ok"], "summary": rep["summary"], "out": args.out}, indent=2, ensure_ascii=False))
        return 0 if rep["ok"] else 1
    if args.actuator:
        inp = json.loads(args.input_json)
        dispatch = {
            "fork": run_fork_any_saas_live_deployer_v2,
            "people": run_bazaar_people_verified_outreach_v2,
            "seo": run_bazaar_seo_geo_live_publisher_v2,
            "iron": run_iron_router_live_proxy_actuator_v2,
            "patent": run_patent_fda_505b2_breakout_actuator_v2,
        }
        res = dispatch[args.actuator](inp)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
