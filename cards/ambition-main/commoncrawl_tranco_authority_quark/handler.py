"""Stateless Causal Hand: CommonCrawl x Tranco Zero-Upstream Domain Authority Quark (PD-013).

Aggregates 5 live $0-upstream official sources concurrently from RackNerd US fiber:
  1. Tranco 30d Rank API (`tranco-list.eu/api/ranks/domain/{domain}`)
  2. CommonCrawl Dynamic Latest Index (`index.commoncrawl.org/collinfo.json` 24h cache + CDX)
  3. Internet Archive Wayback Machine CDX (`web.archive.org/cdx/search/cdx`)
  4. Hacker News Algolia Search API (`hn.algolia.com/api/v1/search`)
  5. GitHub Repositories Search API (`api.github.com/search/repositories`)

Features:
  - Strict hostname normalization & SSRF/private-IP/injection rejection
  - Timeout isolation & single-source graceful degradation
  - Persistent SQLite WAL ArchiveCache (7d-30d configurable TTL): 100% cold ($0.01) / 10% repeat ($0.001)
  - Verified-only billing gate: ok=False & paid_micros=0 on invalid/SSRF/empty misses
  - Canonical SHA-256 `evidence_sha256` + optional Wish90 Ed25519 witness signature
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "commoncrawl_tranco_authority_quark"
HAND_ID = "h_90c_cc_tranco_authority_v1"

DEFAULT_CACHE_TTL_DAYS = 14
MIN_CACHE_TTL_DAYS = 7
MAX_CACHE_TTL_DAYS = 30
COLLINFO_TTL_SEC = 86_400

COLD_PRICE_MICROS = 10_000
REPEAT_DISCOUNT_PCT = 90
REPEAT_PRICE_MICROS = 1_000

DEFAULT_RACKNERD_STATE_DIR = Path("/root/ainaive-work/bazaar-hand-runner/state")
DEFAULT_WISH90_KEY_DIR = Path("/root/ainaive-work/wish90_hypergraph_hands/keys")
USER_AGENT = "CausalBazaar-CommonCrawlTrancoQuark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"

_FORBIDDEN_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f;|&$`'\"<>(){}\\\[\],]")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".localdomain",
    ".intranet",
    ".onion",
    ".invalid",
    ".test",
)
_BLOCKED_EXACT = frozenset({"localhost", "ip6-localhost", "ip6-loopback", "broadcasthost", "metadata"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_ALLOWED_INPUT_KEYS = frozenset(
    {
        "domain",
        "cache_ttl_days",
        "bypass_cache",
        "include_ed25519",
        "_max_price_micros",
        "_run_id",
        "_trace_id",
        "_idem_key",
        "_card_id",
        "_hand_id",
        "_buyer_id",
        "_caller_id",
    }
)

TransportFn = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], str]]
DnsResolverFn = Callable[[str, int], list[Any]]


def utc_now_iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _default_transport(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
    merged = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
    req = urllib.request.Request(url, headers=merged, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            body = resp.read(512_000).decode("utf-8", errors="replace")
            return int(getattr(resp, "status", 200)), hdrs, body
    except urllib.error.HTTPError as exc:
        hdrs = {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read(32_768).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), hdrs, body
    except Exception as exc:
        return 0, {}, f"{type(exc).__name__}: {exc}"


def _looks_like_numeric_or_hex_ip(host: str) -> bool:
    labels = host.split(".")
    if all(lbl.isdigit() for lbl in labels):
        return True
    if len(labels) == 1 and (host.startswith("0x") or host.isdigit()):
        return True
    if any(re.fullmatch(r"0x[0-9a-f]+", lbl) for lbl in labels) and len(labels) <= 4:
        return True
    return False


def normalize_domain(
    raw_domain: Any,
    *,
    dns_resolver: DnsResolverFn | None = None,
) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError("domain must be a non-empty string")
    raw = raw_domain.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("domain must be 1..2048 characters")
    if _FORBIDDEN_CHARS_RE.search(raw):
        raise ValueError("domain contains forbidden whitespace or control/injection characters")
    if "@" in raw:
        raise ValueError("credentials/userinfo are forbidden in domain")

    candidate = raw
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ValueError(f"disallowed scheme: {scheme!r}")
    else:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw) and not re.match(r"^[^/:]+:(?:80|443)(?:$|/)", raw):
            raise ValueError("disallowed scheme or non-standard port in domain")
        parsed = urllib.parse.urlsplit(f"https://{raw}")

    if parsed.username or parsed.password:
        raise ValueError("credentials/userinfo are forbidden in domain")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"disallowed port: {port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("empty hostname after normalization")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA hostname: {exc}") from exc

    if host.startswith("www.") and len(host.split(".")) >= 3:
        host = host[4:]

    if len(host) > 253 or host in _BLOCKED_EXACT or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"disallowed internal or reserved hostname: {host!r}")

    try:
        ipaddress.ip_address(host)
        raise ValueError(f"IP literal rejected for SSRF protection: {host!r}")
    except ValueError as exc:
        if "IP literal rejected" in str(exc):
            raise

    if _looks_like_numeric_or_hex_ip(host):
        raise ValueError(f"numeric/hex IP representation rejected: {host!r}")

    if not _DOMAIN_RE.match(host):
        raise ValueError(f"invalid hostname syntax: {host!r}")

    labels = host.split(".")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError(f"invalid public TLD in hostname: {host!r}")

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, 443)
    except socket.gaierror:
        infos = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"non-public DNS IP blocked for SSRF protection: {ip_str}")

    return host


def _resolve_cache_db_path(ctx: dict[str, Any] | None = None) -> Path:
    if isinstance(ctx, dict) and ctx.get("cache_db_path"):
        return Path(str(ctx["cache_db_path"])).expanduser().resolve()
    env_path = os.environ.get("CC_TRANCO_CACHE_DB", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    try:
        if DEFAULT_RACKNERD_STATE_DIR.is_dir() and os.access(DEFAULT_RACKNERD_STATE_DIR, os.W_OK):
            return DEFAULT_RACKNERD_STATE_DIR / "commoncrawl_tranco_archive_cache.sqlite3"
    except OSError:
        pass
    return Path(tempfile.gettempdir()) / "commoncrawl_tranco_archive_cache.sqlite3"


def _open_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS domain_authority_cache (
            domain TEXT PRIMARY KEY,
            cached_at_epoch REAL NOT NULL,
            cached_at_utc TEXT NOT NULL,
            evidence_sha256 TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collinfo_cache (
            cache_key TEXT PRIMARY KEY,
            fetched_at_epoch REAL NOT NULL,
            latest_index TEXT NOT NULL,
            cdx_api TEXT NOT NULL,
            fallback_index TEXT NOT NULL,
            fallback_cdx_api TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _cache_get_domain(db_path: Path, domain: str, ttl_days: int) -> tuple[dict[str, Any], str] | None:
    now = time.time()
    ttl_sec = float(ttl_days) * 86_400.0
    conn = _open_cache_conn(db_path)
    try:
        row = conn.execute(
            "SELECT cached_at_epoch, cached_at_utc, payload_json FROM domain_authority_cache WHERE domain = ?",
            (domain,),
        ).fetchone()
        if not row:
            return None
        cached_at_epoch, cached_at_utc, payload_json = float(row[0]), str(row[1]), str(row[2])
        if cached_at_epoch + ttl_sec <= now:
            return None
        conn.execute("UPDATE domain_authority_cache SET hits = hits + 1 WHERE domain = ?", (domain,))
        conn.commit()
        parsed = json.loads(payload_json)
        if not isinstance(parsed, dict) or not parsed.get("ok"):
            return None
        return parsed, cached_at_utc
    finally:
        conn.close()


def _cache_put_domain(
    db_path: Path,
    domain: str,
    cached_at_epoch: float,
    cached_at_utc: str,
    evidence_sha256: str,
    payload: dict[str, Any],
) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    conn = _open_cache_conn(db_path)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO domain_authority_cache
                (domain, cached_at_epoch, cached_at_utc, evidence_sha256, payload_json, hits)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (domain, cached_at_epoch, cached_at_utc, evidence_sha256, raw),
        )
        conn.commit()
    finally:
        conn.close()


def _get_latest_cc_index(
    db_path: Path,
    tx: TransportFn,
) -> tuple[str | None, str | None, str | None, str | None, dict[str, Any]]:
    now = time.time()
    conn = _open_cache_conn(db_path)
    try:
        row = conn.execute(
            "SELECT fetched_at_epoch, latest_index, cdx_api, fallback_index, fallback_cdx_api "
            "FROM collinfo_cache WHERE cache_key = 'collinfo'"
        ).fetchone()
        if row and (now - float(row[0])) < COLLINFO_TTL_SEC and row[1] and row[2]:
            return str(row[1]), str(row[2]), str(row[3] or ""), str(row[4] or ""), {
                "cached": True,
                "http_status": 200,
            }
    finally:
        conn.close()

    st, _, body = tx("https://index.commoncrawl.org/collinfo.json", {}, 6.0)
    if st != 200:
        return None, None, None, None, {"cached": False, "http_status": st, "error": body[:160]}
    try:
        cols = json.loads(body)
        if not isinstance(cols, list) or not cols or not isinstance(cols[0], dict):
            return None, None, None, None, {"cached": False, "http_status": st, "error": "invalid collinfo JSON"}
        latest_id = str(cols[0].get("id") or "")
        cdx_api = str(cols[0].get("cdx-api") or "")
        fb_id = str(cols[1].get("id") or "") if len(cols) > 1 and isinstance(cols[1], dict) else ""
        fb_api = str(cols[1].get("cdx-api") or "") if len(cols) > 1 and isinstance(cols[1], dict) else ""
        if not latest_id or not cdx_api:
            return None, None, None, None, {"cached": False, "http_status": st, "error": "empty collinfo fields"}
        conn = _open_cache_conn(db_path)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO collinfo_cache
                    (cache_key, fetched_at_epoch, latest_index, cdx_api, fallback_index, fallback_cdx_api)
                VALUES ('collinfo', ?, ?, ?, ?, ?)
                """,
                (now, latest_id, cdx_api, fb_id, fb_api),
            )
            conn.commit()
        finally:
            conn.close()
        return latest_id, cdx_api, fb_id, fb_api, {"cached": False, "http_status": 200}
    except Exception as exc:
        return None, None, None, None, {"cached": False, "http_status": st, "error": str(exc)[:160]}


def _probe_tranco(domain: str, tx: TransportFn) -> dict[str, Any]:
    url = f"https://tranco-list.eu/api/ranks/domain/{urllib.parse.quote(domain)}"
    t0 = time.monotonic()
    st, _, body = tx(url, {}, 5.5)
    if st == 429:
        time.sleep(0.75)
        st, _, body = tx(url, {}, 4.5)
    ms = round((time.monotonic() - t0) * 1000.0, 2)

    if st == 404:
        return {
            "ok": True,
            "http_status": 404,
            "latency_ms": ms,
            "tranco_rank": None,
            "tranco_trend_30d": {"status": "unranked", "direction": "unranked", "points": 0},
        }
    if st != 200:
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "error": body[:160],
            "tranco_rank": None,
            "tranco_trend_30d": {"status": f"degraded_{st}", "direction": "unavailable", "points": 0},
        }
    try:
        data = json.loads(body)
        raw_ranks = data.get("ranks") if isinstance(data, dict) else []
        pts = sorted(
            [
                {"date": str(r["date"]), "rank": int(r["rank"])}
                for r in (raw_ranks or [])
                if isinstance(r, dict) and r.get("date") and r.get("rank") is not None
            ],
            key=lambda x: x["date"],
            reverse=True,
        )
        if not pts:
            return {
                "ok": True,
                "http_status": 200,
                "latency_ms": ms,
                "tranco_rank": None,
                "tranco_trend_30d": {"status": "unranked", "direction": "unranked", "points": 0},
            }
        latest = pts[0]
        latest_dt = datetime.strptime(latest["date"], "%Y-%m-%d").date()
        window_pts = [p for p in pts if (latest_dt - datetime.strptime(p["date"], "%Y-%m-%d").date()).days <= 30]
        if not window_pts:
            window_pts = pts[:30]
        oldest = window_pts[-1]
        delta = int(oldest["rank"]) - int(latest["rank"])
        direction = "improving" if delta > 0 else ("declining" if delta < 0 else "stable")
        return {
            "ok": True,
            "http_status": 200,
            "latency_ms": ms,
            "tranco_rank": int(latest["rank"]),
            "tranco_trend_30d": {
                "status": "ranked",
                "latest_rank": int(latest["rank"]),
                "latest_date": latest["date"],
                "oldest_rank": int(oldest["rank"]),
                "oldest_date": oldest["date"],
                "rank_delta_30d": delta,
                "direction": direction,
                "points": len(window_pts),
            },
        }
    except Exception as exc:
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "error": str(exc)[:160],
            "tranco_rank": None,
            "tranco_trend_30d": {"status": "parse_error", "direction": "unavailable", "points": 0},
        }


def _probe_commoncrawl(domain: str, tx: TransportFn, db_path: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    latest_idx, cdx_api, _, _, meta = _get_latest_cc_index(db_path, tx)
    if not latest_idx or not cdx_api:
        return {
            "ok": False,
            "http_status": meta.get("http_status", 0),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "cc_latest_index": None,
            "cc_sample_count": None,
            "collinfo": meta,
        }

    q_dom = urllib.parse.quote(domain)
    url = f"{cdx_api}?url={q_dom}&matchType=host&output=json&fl=url,timestamp,status&limit=25"
    t_req = time.monotonic()
    st, _, body = tx(url, {}, 10.5)
    if st == 503 and (time.monotonic() - t_req) < 3.0:
        time.sleep(0.5)
        url_exact = f"{cdx_api}?url=https://{q_dom}/&output=json&fl=url,timestamp,status&limit=10"
        st, _, body = tx(url_exact, {}, 7.5)
    ms = round((time.monotonic() - t0) * 1000.0, 2)

    if st == 404:
        return {
            "ok": True,
            "http_status": 404,
            "latency_ms": ms,
            "cc_latest_index": latest_idx,
            "cc_sample_count": 0,
            "cc_status_200_samples": 0,
            "collinfo": meta,
        }
    if st != 200:
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "cc_latest_index": latest_idx,
            "cc_sample_count": None,
            "error": f"cdx_http_{st}",
            "collinfo": meta,
        }

    rows: list[dict[str, Any]] = []
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("<"):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                rows.append(obj)
        except ValueError:
            continue
    status_200 = sum(1 for r in rows if str(r.get("status") or "") == "200")
    return {
        "ok": True,
        "http_status": 200,
        "latency_ms": ms,
        "cc_latest_index": latest_idx,
        "cc_sample_count": len(rows),
        "cc_status_200_samples": status_200,
        "sample_urls": [str(r.get("url") or "") for r in rows[:5] if r.get("url")],
        "collinfo": meta,
    }


def _format_cdx_timestamp(ts: str) -> str | None:
    digits = "".join(ch for ch in str(ts or "") if ch.isdigit())
    if len(digits) < 8:
        return None
    digits = (digits + "000000")[:14]
    try:
        dt = datetime.strptime(digits, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _probe_wayback(domain: str, tx: TransportFn) -> dict[str, Any]:
    t0 = time.monotonic()

    def _query(target_host: str) -> tuple[int, list[list[str]], str]:
        u = (
            f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(target_host)}"
            "&output=json&fl=timestamp,statuscode&collapse=timestamp:6&limit=500"
        )
        st_code, _, raw_body = tx(u, {}, 6.5)
        if st_code != 200:
            return st_code, [], raw_body[:160]
        parsed = json.loads(raw_body) if raw_body.strip() else []
        if isinstance(parsed, list) and len(parsed) > 1:
            return 200, parsed[1:], ""
        return 200, [], ""

    try:
        st, rows, err = _query(domain)
        queried_host = domain
        if st == 200 and not rows and not domain.startswith("www."):
            st2, rows2, err2 = _query(f"www.{domain}")
            if st2 == 200 and rows2:
                rows = rows2
                queried_host = f"www.{domain}"
            elif st2 != 200 and err2:
                err = err2
        ms = round((time.monotonic() - t0) * 1000.0, 2)
        if st != 200:
            return {
                "ok": False,
                "http_status": st,
                "latency_ms": ms,
                "wayback_first_seen": None,
                "wayback_snapshots": None,
                "error": err,
            }
        first_seen = _format_cdx_timestamp(rows[0][0]) if rows else None
        latest_seen = _format_cdx_timestamp(rows[-1][0]) if rows else None
        return {
            "ok": True,
            "http_status": 200,
            "latency_ms": ms,
            "queried_host": queried_host,
            "wayback_first_seen": first_seen,
            "wayback_latest_seen": latest_seen,
            "wayback_snapshots": len(rows),
            "count_granularity": "monthly_collapsed_cap_500",
        }
    except Exception as exc:
        return {
            "ok": False,
            "http_status": 0,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "wayback_first_seen": None,
            "wayback_snapshots": None,
            "error": str(exc)[:160],
        }


def _probe_hn(domain: str, tx: TransportFn) -> dict[str, Any]:
    t0 = time.monotonic()
    q = urllib.parse.quote(domain)
    url = f"https://hn.algolia.com/api/v1/search?query={q}&restrictSearchableAttributes=url&hitsPerPage=5"
    st, _, body = tx(url, {}, 6.5)
    ms = round((time.monotonic() - t0) * 1000.0, 2)
    if st != 200:
        return {"ok": False, "http_status": st, "latency_ms": ms, "hn_mentions": None, "error": body[:160]}
    try:
        data = json.loads(body)
        hits = data.get("hits") if isinstance(data, dict) else []
        top_hits = [
            {"title": str(h.get("title") or ""), "points": int(h.get("points") or 0), "objectID": str(h.get("objectID") or "")}
            for h in (hits or [])[:3]
            if isinstance(h, dict)
        ]
        return {
            "ok": True,
            "http_status": 200,
            "latency_ms": ms,
            "hn_mentions": int(data.get("nbHits") or 0),
            "top_hits": top_hits,
        }
    except Exception as exc:
        return {"ok": False, "http_status": st, "latency_ms": ms, "hn_mentions": None, "error": str(exc)[:160]}


def _probe_github(domain: str, tx: TransportFn) -> dict[str, Any]:
    t0 = time.monotonic()
    q = urllib.parse.quote(domain)
    url = f"https://api.github.com/search/repositories?q={q}&per_page=5"
    hdrs: dict[str, str] = {"Accept": "application/vnd.github+json"}
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        hdrs["Authorization"] = f"Bearer {gh_tok}"
    st, resp_hdrs, body = tx(url, hdrs, 6.5)
    ms = round((time.monotonic() - t0) * 1000.0, 2)
    if st in (403, 429):
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "github_repo_mentions": None,
            "rate_limited": True,
            "rate_limit_reset": resp_hdrs.get("x-ratelimit-reset", ""),
        }
    if st != 200:
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "github_repo_mentions": None,
            "error": body[:160],
        }
    try:
        data = json.loads(body)
        items = data.get("items") if isinstance(data, dict) else []
        top_repos = [
            {"full_name": str(it.get("full_name") or ""), "stars": int(it.get("stargazers_count") or 0)}
            for it in (items or [])[:3]
            if isinstance(it, dict)
        ]
        return {
            "ok": True,
            "http_status": 200,
            "latency_ms": ms,
            "github_repo_mentions": int(data.get("total_count") or 0),
            "rate_limit_remaining": resp_hdrs.get("x-ratelimit-remaining", ""),
            "top_repos": top_repos,
        }
    except Exception as exc:
        return {
            "ok": False,
            "http_status": st,
            "latency_ms": ms,
            "github_repo_mentions": None,
            "error": str(exc)[:160],
        }


def _sign_ed25519(evidence_sha256: str, key_dir: Path) -> dict[str, Any]:
    priv = key_dir / "wish90_ed25519.pem"
    pub = key_dir / "wish90_ed25519_pub.pem"
    try:
        has_keys = priv.is_file() and pub.is_file()
    except OSError:
        has_keys = False
    if not has_keys:
        return {"signed": False, "reason": "ed25519_key_unavailable"}
    try:
        with tempfile.TemporaryDirectory(prefix="cc_tranco_sig_") as td:
            msg_p = Path(td) / "digest.txt"
            sig_p = Path(td) / "digest.sig"
            msg_p.write_bytes(evidence_sha256.encode("ascii"))
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
                check=True,
                capture_output=True,
                timeout=5,
            )
            ver = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub),
                    "-rawin",
                    "-in",
                    str(msg_p),
                    "-sigfile",
                    str(sig_p),
                ],
                capture_output=True,
                timeout=5,
            )
            if ver.returncode != 0:
                return {"signed": False, "reason": "ed25519_self_verify_failed"}
            sig_b64 = base64.b64encode(sig_p.read_bytes()).decode("ascii")
        return {
            "signed": True,
            "algorithm": "Ed25519",
            "payload_sha256": evidence_sha256,
            "signature_b64": sig_b64,
            "pubkey_pem": pub.read_text(encoding="utf-8").strip(),
            "self_verified": True,
        }
    except Exception as exc:
        return {"signed": False, "reason": str(exc)[:120]}


def _compute_authority_score(
    *,
    tranco_rank: int | None,
    cc_sample_count: int | None,
    wayback_snapshots: int | None,
    hn_mentions: int | None,
    github_repo_mentions: int | None,
) -> float:
    score = 0.0
    if tranco_rank is not None and tranco_rank >= 1:
        # Rank 1 -> ~45 pts, Rank 1000 -> ~27 pts, Rank 100k -> ~15 pts, Rank 1M -> ~9 pts
        score += max(5.0, min(45.0, 45.0 - 6.0 * math.log10(float(tranco_rank))))
    if (wayback_snapshots or 0) > 0:
        score += min(20.0, 4.0 * math.log10(float(wayback_snapshots or 0) + 1.0) * 2.0)
    if (cc_sample_count or 0) > 0:
        score += min(10.0, 2.5 * math.log10(float(cc_sample_count or 0) + 1.0) * 2.5)
    if (hn_mentions or 0) > 0:
        score += min(12.5, 4.0 * math.log10(float(hn_mentions or 0) + 1.0))
    if (github_repo_mentions or 0) > 0:
        score += min(12.5, 4.0 * math.log10(float(github_repo_mentions or 0) + 1.0))
    return round(min(100.0, score), 2)


def _error_result(
    *,
    error: str,
    detail: str,
    domain: str = "",
    ttl_days: int = DEFAULT_CACHE_TTL_DAYS,
    elapsed_ms: float = 0.0,
) -> dict[str, Any]:
    return {
        "ok": False,
        "outcome": "fail",
        "card_id": CARD_ID,
        "domain": domain,
        "error": error,
        "detail": detail,
        "tranco_rank": None,
        "tranco_trend_30d": {"status": "error", "points": 0},
        "cc_latest_index": None,
        "cc_sample_count": None,
        "wayback_first_seen": None,
        "wayback_snapshots": None,
        "hn_mentions": None,
        "github_repo_mentions": None,
        "cache_hit": False,
        "archive_cache_ttl_days": ttl_days,
        "archive_cache_discount_pct": 0,
        "paid_micros": 0,
        "price_usd": "$0.0000",
        "elapsed_ms": elapsed_ms,
        "evidence_sha256": "",
    }


def handle(
    inputs: dict[str, Any],
    ctx: dict[str, Any] | None = None,
    *,
    transport: TransportFn | None = None,
    dns_resolver: DnsResolverFn | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    req = dict(inputs or {})
    unknown_keys = sorted(k for k in req.keys() if k not in _ALLOWED_INPUT_KEYS)
    if unknown_keys:
        return _error_result(
            error="UNSUPPORTED_INPUT_KEYS",
            detail=f"Unsupported keys: {unknown_keys}",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    raw_ttl = req.get("cache_ttl_days", DEFAULT_CACHE_TTL_DAYS)
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
        ttl_days = DEFAULT_CACHE_TTL_DAYS
    else:
        ttl_days = max(MIN_CACHE_TTL_DAYS, min(MAX_CACHE_TTL_DAYS, int(raw_ttl)))

    bypass_cache = bool(req.get("bypass_cache", False))
    include_ed25519 = bool(req.get("include_ed25519", True))

    try:
        domain = normalize_domain(req.get("domain"), dns_resolver=dns_resolver)
    except ValueError as exc:
        return _error_result(
            error="INVALID_OR_BLOCKED_DOMAIN",
            detail=str(exc),
            domain=str(req.get("domain") or ""),
            ttl_days=ttl_days,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    db_path = _resolve_cache_db_path(ctx)
    if not bypass_cache:
        cached_hit = _cache_get_domain(db_path, domain, ttl_days)
        if cached_hit is not None:
            cached_payload, cached_at_utc = cached_hit
            out = dict(cached_payload)
            out["cache_hit"] = True
            out["archive_cache_ttl_days"] = ttl_days
            out["archive_cache_discount_pct"] = REPEAT_DISCOUNT_PCT
            out["cached_at_utc"] = cached_at_utc
            out["paid_micros"] = REPEAT_PRICE_MICROS
            out["price_usd"] = f"${REPEAT_PRICE_MICROS / 1_000_000:.4f}"
            out["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            out["did"] = f"ArchiveCache hit ({cached_at_utc}, 90% discount) for {domain}"
            return out

    tx = transport or _default_transport
    with ThreadPoolExecutor(max_workers=5, thread_name_prefix="cc-tranco") as pool:
        fut_tranco = pool.submit(_probe_tranco, domain, tx)
        fut_cc = pool.submit(_probe_commoncrawl, domain, tx, db_path)
        fut_wb = pool.submit(_probe_wayback, domain, tx)
        fut_hn = pool.submit(_probe_hn, domain, tx)
        fut_gh = pool.submit(_probe_github, domain, tx)

        res_tranco = fut_tranco.result()
        res_cc = fut_cc.result()
        res_wb = fut_wb.result()
        res_hn = fut_hn.result()
        res_gh = fut_gh.result()

    sources = {
        "tranco": res_tranco,
        "commoncrawl": res_cc,
        "wayback": res_wb,
        "hn_algolia": res_hn,
        "github": res_gh,
    }
    sources_succeeded = sum(1 for s in sources.values() if s.get("ok"))

    tranco_rank = res_tranco.get("tranco_rank")
    tranco_trend_30d = res_tranco.get("tranco_trend_30d") or {"status": "unavailable", "points": 0}
    cc_latest_index = res_cc.get("cc_latest_index")
    cc_sample_count = res_cc.get("cc_sample_count")
    wayback_first_seen = res_wb.get("wayback_first_seen")
    wayback_snapshots = res_wb.get("wayback_snapshots")
    hn_mentions = res_hn.get("hn_mentions")
    github_repo_mentions = res_gh.get("github_repo_mentions")

    has_any_signal = any(
        [
            tranco_rank is not None,
            (cc_sample_count or 0) > 0,
            (wayback_snapshots or 0) > 0,
            (hn_mentions or 0) > 0,
            (github_repo_mentions or 0) > 0,
        ]
    )

    if sources_succeeded == 0 or not has_any_signal:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "domain": domain,
            "error": "NO_VERIFIED_DOMAIN_SIGNAL",
            "detail": f"sources_succeeded={sources_succeeded}, has_any_signal={has_any_signal}",
            "tranco_rank": tranco_rank,
            "tranco_trend_30d": tranco_trend_30d,
            "cc_latest_index": cc_latest_index,
            "cc_sample_count": cc_sample_count,
            "wayback_first_seen": wayback_first_seen,
            "wayback_snapshots": wayback_snapshots,
            "hn_mentions": hn_mentions,
            "github_repo_mentions": github_repo_mentions,
            "cache_hit": False,
            "archive_cache_ttl_days": ttl_days,
            "archive_cache_discount_pct": 0,
            "paid_micros": 0,
            "price_usd": "$0.0000",
            "sources": sources,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "evidence_sha256": "",
        }

    now_epoch = time.time()
    cached_at_utc = utc_now_iso(now_epoch)
    authority_score = _compute_authority_score(
        tranco_rank=tranco_rank,
        cc_sample_count=cc_sample_count,
        wayback_snapshots=wayback_snapshots,
        hn_mentions=hn_mentions,
        github_repo_mentions=github_repo_mentions,
    )

    evidence_core = {
        "domain": domain,
        "tranco_rank": tranco_rank,
        "tranco_trend_30d": tranco_trend_30d,
        "cc_latest_index": cc_latest_index,
        "cc_sample_count": cc_sample_count,
        "wayback_first_seen": wayback_first_seen,
        "wayback_snapshots": wayback_snapshots,
        "hn_mentions": hn_mentions,
        "github_repo_mentions": github_repo_mentions,
        "authority_score_0_100": authority_score,
        "cached_at_utc": cached_at_utc,
    }
    evidence_sha256 = hashlib.sha256(canonical_json_bytes(evidence_core)).hexdigest()

    key_dir = Path(
        str((ctx or {}).get("ed25519_key_dir") or os.environ.get("WISH90_KEY_DIR") or DEFAULT_WISH90_KEY_DIR)
    )
    ed25519_witness = _sign_ed25519(evidence_sha256, key_dir) if include_ed25519 else {"signed": False, "skipped": True}

    result: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "domain": domain,
        "tranco_rank": tranco_rank,
        "tranco_trend_30d": tranco_trend_30d,
        "cc_latest_index": cc_latest_index,
        "cc_sample_count": cc_sample_count,
        "wayback_first_seen": wayback_first_seen,
        "wayback_latest_seen": res_wb.get("wayback_latest_seen"),
        "wayback_snapshots": wayback_snapshots,
        "hn_mentions": hn_mentions,
        "github_repo_mentions": github_repo_mentions,
        "authority_score_0_100": authority_score,
        "cache_hit": False,
        "archive_cache_ttl_days": ttl_days,
        "archive_cache_discount_pct": 0,
        "cached_at_utc": cached_at_utc,
        "paid_micros": COLD_PRICE_MICROS,
        "price_usd": f"${COLD_PRICE_MICROS / 1_000_000:.4f}",
        "sources_succeeded": sources_succeeded,
        "sources": sources,
        "evidence_sha256": evidence_sha256,
        "ed25519_witness": ed25519_witness,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "did": (
            f"Verified $0-upstream authority for {domain} "
            f"(tranco={tranco_rank}, wb={wayback_snapshots}, cc={cc_sample_count}, "
            f"hn={hn_mentions}, gh={github_repo_mentions})"
        ),
    }

    if sources_succeeded >= 2:
        _cache_put_domain(db_path, domain, now_epoch, cached_at_utc, evidence_sha256, result)

    return result
