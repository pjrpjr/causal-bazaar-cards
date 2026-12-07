"""Zero-Dependency Pure-Stdlib Core Engine for `bazaar.people.*` & Outcome Blackbox.

Implements:
1. Cross-tenant SQLite WAL `PeopleArchiveCache` (append-only triggers, pre-auth
   credential stripping, verified-only caching, 100% first / 10% repeat billing).
2. `L0_leaf` Recipe 1: SSRF-hardened Domain Infrastructure (`DoH` MX / Null-MX RFC 7505 /
   SPF / DMARC, Clearbit, MSFT Entra realm, Verisign RDAP).
3. `L0_leaf` Recipe 2: First-Party Team / Leadership / Security.txt / Sitemap / GitHub
   Org Discovery & Corporate Pattern Permutation.
4. `L0_leaf` Recipe 3: Zero-Markup BYOK (`treg`, `hunter`, `apollo`) + Causal Bazaar
   Wholesale Fallback (`treg:` / `monid:`) with Strict Domain Matching & Secret Redaction.
5. Non-Negotiable Verification Gate (`verify_email_strict`): RFC syntax, disposable /
   freemail / role / strict-domain filtering, DoH MX + Null-MX check, RFC 5321 SMTP
   nonexistent-canary probe BEFORE target `RCPT TO`, plus first-party & OpenPGP VKS
   corroboration for catch-all domains — returning `paid_micros=0` (`outcome="fail"`)
   whenever an email cannot be verified.
6. Live Decision-Maker + Buying Trigger (`ATS` Greenhouse/Lever/Ashby, `HN`, `SEC EDGAR`,
   `GitHub`, sibling `sec_form_d_funding_and_ats_trigger_quark` + `us_zero_ram_web_markdown_fetch_live`
   + `us_tls_dnssec_dmarc_witness_live`) + CAN-SPAM Safe AgentMail Dispatch Blackbox.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import smtplib
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------------------
# Constants & Safety Rules
# ---------------------------------------------------------------------------

CORE_VERSION = "1.0.0"
DEFAULT_STORE_URL = "https://store-v2.206.189.67.53.sslip.io"
DEFAULT_L1_PRICE_MICROS = 25_000  # $0.025 (first verified query; 10% repeat = 2,500)
DEFAULT_L2_PRICE_MICROS = 200_000  # $0.200 (full outcome blackbox; 10% cached = 20,000)
REPEAT_DISCOUNT_PCT = 10
DEFAULT_ARCHIVE_TTL_SEC = 7 * 86_400
DEFAULT_OUTCOME_TTL_SEC = 24 * 3_600
USER_AGENT = "CausalBazaar-PeopleEngine/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")
_EMAIL_EXTRACT_RE = re.compile(r"\b([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})\b")
_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
_JSONLD_RE = re.compile(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', re.I | re.S)
_LINK_RE = re.compile(r'href=["\']([^"\']+)["\']', re.I)

_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp", ".localdomain")

# Infrastructure hosts pinned by exact hostname for zero-friction DoH/public feeds
_INFRA_HOST_ALLOWLIST = frozenset(
    {
        "cloudflare-dns.com",
        "dns.google",
        "login.microsoftonline.com",
        "rdap.verisign.com",
        "autocomplete.clearbit.com",
        "api.github.com",
        "hn.algolia.com",
        "data.sec.gov",
        "efts.sec.gov",
        "boards-api.greenhouse.io",
        "api.lever.co",
        "api.ashbyhq.com",
        "keys.openpgp.org",
        "api.hunter.io",
        "api.apollo.io",
        "registry.npmjs.org",
        "pypi.org",
        "store-v2.206.189.67.53.sslip.io",
        "bazaar.fastmesh.dev",
    }
)

_DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "10minutemail.com",
        "temp-mail.org",
        "tempmail.com",
        "yopmail.com",
        "throwawaymail.com",
        "trashmail.com",
        "sharklasers.com",
        "getnada.com",
        "maildrop.cc",
    }
)

_FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "icloud.com",
        "me.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "qq.com",
        "163.com",
        "126.com",
        "foxmail.com",
        "gmx.com",
        "yandex.com",
    }
)

_ROLE_LOCAL_PARTS = frozenset(
    {
        "info",
        "support",
        "help",
        "hello",
        "hi",
        "contact",
        "sales",
        "marketing",
        "team",
        "jobs",
        "careers",
        "press",
        "media",
        "billing",
        "finance",
        "legal",
        "privacy",
        "abuse",
        "postmaster",
        "hostmaster",
        "webmaster",
        "noreply",
        "no-reply",
        "donotreply",
        "admin",
        "office",
    }
)

_SENIORITY_WEIGHTS: tuple[tuple[re.Pattern[str], int, str], ...] = (
    (re.compile(r"\b(?:ceo|chief executive|founder|co-founder|cofounder|president)\b", re.I), 100, "executive"),
    (re.compile(r"\b(?:cto|chief technology|chief architect|vp eng|vp of engineering)\b", re.I), 94, "technical_exec"),
    (re.compile(r"\b(?:ciso|chief security|vp security|head of security|security lead)\b", re.I), 90, "security"),
    (re.compile(r"\b(?:cro|cmo|coo|cfo|chief revenue|chief operating|chief product)\b", re.I), 88, "executive"),
    (re.compile(r"\b(?:vp|vice president|head of|director)\b", re.I), 78, "director_vp"),
    (re.compile(r"\b(?:principal|staff|lead|manager)\b", re.I), 64, "lead"),
)

# Pre-auth canonical hashing strips secrets, tracing, and dispatch-only overrides.
_CACHE_STRIP_KEYS = frozenset(
    {
        "byok_keys",
        "byok_store_token",
        "api_key",
        "hunter_api_key",
        "apollo_api_key",
        "treg_token",
        "trace_id",
        "_trace_id",
        "_run_id",
        "_idem_key",
        "_buyer_id",
        "_caller_id",
        "_card_id",
        "_hand_id",
        "_max_price_micros",
        "bypass_cache",
        "force_refresh",
        "send_outreach",
        "outreach_mode",
        "outreach_to",
        "test_recipient",
        "compliance_ack",
        "physical_address",
        "sender_name",
        "sender_title",
        "sender_company",
        "mint_reply_subaddress",
        "reply_tag",
    }
)

_ALLOWED_BUYER_KEY_PATHS = (
    Path("/root/ainaive-work/bazaar-hand-runner/state/.buyer_key"),
    Path("/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key"),
    Path.home() / ".causal-store-v2" / "buyer_key",
    Path.home() / ".causal-store-v2" / "grok_bot_buyer_key",
)

# ---------------------------------------------------------------------------
# Helpers & Security Guards
# ---------------------------------------------------------------------------

HttpGetFn = Callable[[str, dict[str, str] | None, float], tuple[int, str, dict[str, str]]]
HttpJsonFn = Callable[[str, str, dict[str, Any] | None, dict[str, str] | None, float], tuple[int, dict[str, Any]]]
DohFn = Callable[[str, str, float], list[str]]
SmtpProbeFn = Callable[[str, str, str, float], dict[str, Any]]
BazaarInvokeFn = Callable[[str, dict[str, Any], str, int], dict[str, Any]]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_domain(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        text = parsed.hostname or ""
    else:
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in text:
            text = text.rsplit("@", 1)[-1]
        if ":" in text:
            text = text.split(":", 1)[0]
    text = text.strip().rstrip(".")
    if text.startswith("www.") and len(text) > 4:
        text = text[4:]
    return text


def _is_unsafe_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        # Allow benchmark range 198.18.0.0/15 only when proxy fake-ip is active;
        # all RFC1918/loopback/metadata/ULA addresses remain hard-blocked.
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("198.18.0.0/15"):
            return False
        return True
    return False


def validate_public_domain(
    raw_domain: str,
    *,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
) -> str:
    dom = normalize_domain(raw_domain)
    if not dom or len(dom) > 253 or not _HOST_RE.match(dom):
        raise ValueError(f"Invalid public domain format: {raw_domain!r}")
    if dom == "localhost" or dom.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal/reserved domain suffix: {dom!r}")
    try:
        ipaddress.ip_address(dom)
        raise ValueError("Direct IP addresses are rejected for SSRF safety")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(dom, 443)
    except OSError:
        # Allow HTTP fallback / DoH validation when local port-443 A-lookup transiently fails,
        # provided it still isn't resolved to a private IP.
        infos = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_unsafe_ip(ip_obj):
            raise ValueError(f"Non-public IP blocked for SSRF protection: {ip_str}")
    return dom


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
) -> str:
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be 1..2048 characters")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URL are rejected")
    if parsed.port not in (None, 80, 443):
        raise ValueError(f"Disallowed port in URL: {parsed.port}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in _INFRA_HOST_ALLOWLIST:
        validate_public_domain(host, dns_resolver=dns_resolver)
    return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def redact_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if any(tok in kl for tok in ("key", "token", "secret", "password", "auth", "cookie")):
                if k in ("api_keys_used", "required_output_keys", "key_type", "cache_key", "keys_redacted"):
                    cleaned[k] = redact_secrets(v)
                else:
                    cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def _resolve_default_cache_db() -> Path:
    preferred = Path("/root/ainaive-work/bazaar-hand-runner/state")
    try:
        if preferred.is_dir() and os.access(preferred, os.W_OK):
            return preferred / "people_archive_cache.sqlite3"
    except OSError:
        pass
    return Path(tempfile.gettempdir()) / "bazaar_people_archive.sqlite3"


_SSL_CONTEXT = ssl.create_default_context()


def _https_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=_SSL_CONTEXT),
    )


def default_http_get(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> tuple[int, str, dict[str, str]]:
    safe_url = validate_public_url(url)
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json,text/html,text/plain;q=0.8"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(safe_url, headers=hdrs, method="GET")
    opener = _https_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            body = resp.read(524_288).decode("utf-8", errors="replace")
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return status, body, resp_hdrs
    except urllib.error.HTTPError as exc:
        body = exc.read(65_536).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), body, {}
    except Exception as exc:
        return 0, f"{type(exc).__name__}: {exc}", {}


def default_http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    safe_url = validate_public_url(url)
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data: bytes | None = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(safe_url, data=data, headers=hdrs, method=method.upper())
    opener = _https_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(1_048_576).decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return int(getattr(resp, "status", 200)), parsed if isinstance(parsed, dict) else {"raw": parsed}
    except urllib.error.HTTPError as exc:
        raw = exc.read(65_536).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            parsed = json.loads(raw) if raw.strip() else {"error": raw}
        except Exception:
            parsed = {"error": raw}
        return int(exc.code), parsed if isinstance(parsed, dict) else {"raw": parsed}
    except Exception as exc:
        return 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def read_allowlisted_buyer_token(explicit_token: str = "") -> str:
    if explicit_token and explicit_token.strip():
        return explicit_token.strip()
    env_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip()
    if env_tok:
        return env_tok
    for path in _ALLOWED_BUYER_KEY_PATHS:
        try:
            if path.is_file():
                text = path.read_text(encoding="utf-8").strip()
                if text:
                    return text
        except OSError:
            continue
    return ""


# ---------------------------------------------------------------------------
# Cross-Tenant ArchiveCache (100% first query / 10% repeat query, Verified-Only)
# ---------------------------------------------------------------------------


def compute_repeat_hit_price_micros(
    list_price_micros: int,
    *,
    discount_pct: int = REPEAT_DISCOUNT_PCT,
) -> int:
    price = max(0, int(list_price_micros))
    if price == 0:
        return 0
    return max(1, (price * max(1, min(int(discount_pct), 100)) + 99) // 100)


class PeopleArchiveCache:
    """Append-only SQLite WAL cache for strictly verified people/domain/outcome data."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else _resolve_default_cache_db()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS archive_entries (
                    entry_id TEXT PRIMARY KEY,
                    cache_key TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    verified INTEGER NOT NULL DEFAULT 1,
                    response_json TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL,
                    ttl_sec INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_people_archive_key_exp
                    ON archive_entries(cache_key, expires_at DESC);
                CREATE TABLE IF NOT EXISTS archive_index (
                    cache_key TEXT PRIMARY KEY,
                    latest_entry_id TEXT NOT NULL,
                    card_id TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS trg_people_archive_no_update
                    BEFORE UPDATE ON archive_entries
                    BEGIN
                        SELECT RAISE(ABORT, 'archive_entries is append-only');
                    END;
                CREATE TRIGGER IF NOT EXISTS trg_people_archive_no_delete
                    BEFORE DELETE ON archive_entries
                    BEGIN
                        SELECT RAISE(ABORT, 'archive_entries is append-only');
                    END;
                """
            )
            conn.commit()

    @staticmethod
    def build_cache_key(card_id: str, version: str, inputs: dict[str, Any]) -> str:
        """Strip credentials, BYOK keys, and ephemeral flags before canonical hashing."""
        clean: dict[str, Any] = {}
        for k, v in sorted((inputs or {}).items()):
            if k in _CACHE_STRIP_KEYS or k.startswith("_"):
                continue
            if isinstance(v, str):
                nv = v.strip()
                if k in ("domain", "email", "company", "action"):
                    nv = nv.lower()
                clean[k] = nv
            else:
                clean[k] = v
        basis = {"card_id": card_id, "version": version, "inputs": clean}
        return sha256_hex(canonical_json(basis))

    def lookup(
        self,
        cache_key: str,
        *,
        list_price_micros: int = DEFAULT_L1_PRICE_MICROS,
        now_ts: int | None = None,
    ) -> dict[str, Any] | None:
        ts = int(time.time()) if now_ts is None else int(now_ts)
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT i.cache_key, i.hit_count, e.entry_id, e.response_json, e.evidence_sha256,
                       e.created_at, e.expires_at
                FROM archive_index i
                JOIN archive_entries e ON e.entry_id = i.latest_entry_id
                WHERE i.cache_key = ? AND i.expires_at > ? AND e.verified = 1
                LIMIT 1
                """,
                (cache_key, ts),
            ).fetchone()
            if row is None:
                return None
            new_hits = int(row["hit_count"] or 0) + 1
            conn.execute(
                "UPDATE archive_index SET hit_count = ?, updated_at = ? WHERE cache_key = ?",
                (new_hits, ts, cache_key),
            )
            conn.commit()
            payload = json.loads(row["response_json"])
            repeat_micros = compute_repeat_hit_price_micros(list_price_micros)
            return {
                "entry_id": row["entry_id"],
                "cache_key": cache_key,
                "hit_count": new_hits,
                "created_at": int(row["created_at"]),
                "expires_at": int(row["expires_at"]),
                "evidence_sha256": row["evidence_sha256"],
                "paid_micros": repeat_micros,
                "payload": payload,
            }

    def store_verified(
        self,
        *,
        cache_key: str,
        card_id: str,
        domain: str,
        payload: dict[str, Any],
        ttl_sec: int = DEFAULT_ARCHIVE_TTL_SEC,
        now_ts: int | None = None,
    ) -> str | None:
        # Non-negotiable ArchiveCache rule: NEVER cache unverified / failed results.
        if not bool(payload.get("ok")):
            return None
        ts = int(time.time()) if now_ts is None else int(now_ts)
        exp = ts + max(60, int(ttl_sec))
        sanitized = redact_secrets(payload)
        raw_json = canonical_json(sanitized)
        ev_sha = sha256_hex(raw_json)
        entry_id = f"pa_{sha256_hex(f'{cache_key}:{ts}:{ev_sha}')[:20]}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO archive_entries
                (entry_id, cache_key, card_id, domain, verified, response_json, evidence_sha256, ttl_sec, created_at, expires_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (entry_id, cache_key, card_id, domain, raw_json, ev_sha, int(ttl_sec), ts, exp),
            )
            conn.execute(
                """
                INSERT INTO archive_index (cache_key, latest_entry_id, card_id, domain, expires_at, hit_count, updated_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    latest_entry_id = excluded.latest_entry_id,
                    domain = excluded.domain,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                (cache_key, entry_id, card_id, domain, exp, ts),
            )
            conn.commit()
        return entry_id


# ---------------------------------------------------------------------------
# L0_leaf Recipe 1: Domain DNS / MX / Null-MX / SPF / DMARC / Entra / RDAP
# ---------------------------------------------------------------------------


def default_doh_query(domain: str, rrtype: str, timeout: float = 5.0) -> list[str]:
    dom = normalize_domain(domain)
    if not dom:
        return []
    qname = urllib.parse.quote(dom)
    qtype = urllib.parse.quote(rrtype.upper())
    endpoints = (
        f"https://cloudflare-dns.com/dns-query?name={qname}&type={qtype}",
        f"https://dns.google/resolve?name={qname}&type={qtype}",
    )
    for ep in endpoints:
        st, body, _ = default_http_get(ep, {"Accept": "application/dns-json"}, timeout)
        if st != 200 or not body.strip():
            continue
        try:
            data = json.loads(body)
        except Exception:
            continue
        answers = data.get("Answer") or []
        out: list[str] = []
        for ans in answers:
            if not isinstance(ans, dict):
                continue
            val = str(ans.get("data") or "").strip()
            if val:
                out.append(val)
        if out or data.get("Status") in (0, 3):
            return out
    return []


def _parse_mx_records(raw_mx: list[str]) -> tuple[list[dict[str, Any]], bool]:
    mxs: list[dict[str, Any]] = []
    null_mx = False
    for entry in raw_mx:
        parts = entry.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            pref = int(parts[0])
            host = parts[1].strip().rstrip(".").lower()
        else:
            pref = 10
            host = entry.strip().rstrip(".").lower()
        if pref == 0 and host in ("", "."):
            null_mx = True
        elif host and host != ".":
            mxs.append({"priority": pref, "host": host})
    mxs.sort(key=lambda x: (x["priority"], x["host"]))
    return mxs, null_mx


def _classify_mx_provider(mx_hosts: list[dict[str, Any]], null_mx: bool) -> str:
    if null_mx:
        return "null_mx_rfc7505"
    joined = " ".join(m["host"] for m in mx_hosts)
    if not joined:
        return "no_mx"
    if "google.com" in joined or "googlemail.com" in joined or "smtp.google.com" in joined:
        return "google_workspace"
    if "outlook.com" in joined or "protection.outlook.com" in joined:
        return "microsoft_365"
    if "protonmail" in joined or "proton.ch" in joined:
        return "proton"
    if "mimecast" in joined:
        return "mimecast"
    if "pphosted" in joined or "proofpoint" in joined:
        return "proofpoint"
    if "messagingengine" in joined or "fastmail" in joined:
        return "fastmail"
    if "zoho" in joined:
        return "zoho"
    return "custom_smtp"


def resolve_company_domain_autocomplete(
    company: str,
    *,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 5.0,
) -> tuple[str, str]:
    q = " ".join(str(company or "").strip().split())
    if not q:
        return "", ""
    url = f"https://autocomplete.clearbit.com/v1/companies/suggest?query={urllib.parse.quote(q)}"
    st, body, _ = http_get(url, None, timeout)
    if st == 200 and body.strip():
        try:
            items = json.loads(body)
            if isinstance(items, list) and items:
                first = items[0]
                if isinstance(first, dict):
                    dom = normalize_domain(str(first.get("domain") or ""))
                    name = str(first.get("name") or q).strip()
                    if dom:
                        return dom, name
        except Exception:
            pass
    slug = re.sub(r"[^a-z0-9]", "", q.lower())
    return (f"{slug}.com" if slug else ""), q


def resolve_and_verify_domain(
    domain_or_company: str,
    *,
    company_hint: str = "",
    doh_query: DohFn = default_doh_query,
    http_get: HttpGetFn = default_http_get,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """L0_leaf Recipe 1: Verify corporate domain & email deliverability infra."""
    raw = str(domain_or_company or "").strip()
    inferred_name = company_hint.strip()
    if "." not in raw and raw:
        dom, inferred = resolve_company_domain_autocomplete(raw, http_get=http_get, timeout=timeout)
        if not inferred_name:
            inferred_name = inferred
    else:
        dom = normalize_domain(raw)

    try:
        dom = validate_public_domain(dom, dns_resolver=dns_resolver)
    except ValueError as exc:
        return {
            "ok": False,
            "outcome": "fail",
            "error": "INVALID_OR_SSRF_DOMAIN",
            "detail": str(exc),
            "domain": dom,
        }

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_mx = pool.submit(doh_query, dom, "MX", timeout)
        f_txt = pool.submit(doh_query, dom, "TXT", timeout)
        f_dmarc = pool.submit(doh_query, f"_dmarc.{dom}", "TXT", timeout)
        f_entra = pool.submit(
            http_get,
            f"https://login.microsoftonline.com/getuserrealm.srf?login=probe@{urllib.parse.quote(dom)}&json=1",
            None,
            timeout,
        )
        raw_mx = f_mx.result()
        raw_txt = f_txt.result()
        raw_dmarc = f_dmarc.result()
        st_entra, body_entra, _ = f_entra.result()

    mx_records, null_mx = _parse_mx_records(raw_mx)
    mx_provider = _classify_mx_provider(mx_records, null_mx)
    spf_records = [t.strip('"') for t in raw_txt if "v=spf1" in t.lower()]
    dmarc_records = [t.strip('"') for t in raw_dmarc if "v=dmarc1" in t.lower()]
    dmarc_policy = "none"
    for rec in dmarc_records:
        m = re.search(r"\bp=(none|quarantine|reject)\b", rec, re.I)
        if m:
            dmarc_policy = m.group(1).lower()
            break

    entra_brand = ""
    entra_namespace = ""
    if st_entra == 200 and body_entra.strip():
        try:
            edata = json.loads(body_entra)
            entra_brand = str(edata.get("FederationBrandName") or "").strip()
            entra_namespace = str(edata.get("NameSpaceType") or "").strip()
        except Exception:
            pass

    accepts_mail = bool(mx_records) and not null_mx
    result = {
        "ok": True,
        "domain": dom,
        "company_name": inferred_name or entra_brand or dom.split(".")[0].capitalize(),
        "accepts_mail": accepts_mail,
        "null_mx": null_mx,
        "mx_provider": mx_provider,
        "mx_records": mx_records,
        "has_spf": bool(spf_records),
        "spf_records": spf_records[:2],
        "has_dmarc": bool(dmarc_records),
        "dmarc_policy": dmarc_policy if dmarc_records else "missing",
        "entra_namespace": entra_namespace,
        "entra_brand": entra_brand,
        "checked_at": utc_now_iso(),
    }
    result["evidence_sha256"] = sha256_hex(canonical_json(result))
    return result


# ---------------------------------------------------------------------------
# L0_leaf Recipe 4 / Live Buying Signals + Verification Engine (`verify_email_strict`)
# ---------------------------------------------------------------------------


def default_smtp_probe(mx_host: str, canary_email: str, target_email: str, timeout: float = 5.0) -> dict[str, Any]:
    """Probe MX host with nonexistent canary first, then target RCPT TO."""
    out: dict[str, Any] = {
        "mx_host": mx_host,
        "smtp_reachable": False,
        "canary_code": 0,
        "canary_msg": "",
        "catch_all": False,
        "target_code": 0,
        "target_msg": "",
        "error": "",
    }
    srv: smtplib.SMTP | None = None
    try:
        srv = smtplib.SMTP(mx_host, 25, timeout=timeout)
        srv.ehlo("verify.causal-bazaar.local")
        m_code, _ = srv.mail("<>")
        if m_code < 200 or m_code >= 400:
            out["error"] = f"MAIL FROM rejected: {m_code}"
            return out
        out["smtp_reachable"] = True
        c_code, c_msg = srv.rcpt(canary_email)
        c_text = c_msg.decode("utf-8", errors="replace") if isinstance(c_msg, bytes) else str(c_msg)
        out["canary_code"] = int(c_code)
        out["canary_msg"] = c_text[:160]
        if 200 <= int(c_code) < 300:
            out["catch_all"] = True
        t_code, t_msg = srv.rcpt(target_email)
        t_text = t_msg.decode("utf-8", errors="replace") if isinstance(t_msg, bytes) else str(t_msg)
        out["target_code"] = int(t_code)
        out["target_msg"] = t_text[:160]
        return out
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    finally:
        if srv is not None:
            try:
                srv.quit()
            except Exception:
                try:
                    srv.close()
                except Exception:
                    pass


def check_openpgp_vks_attestation(
    email: str,
    *,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 4.0,
) -> dict[str, Any]:
    url = f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(email)}"
    st, body, _ = http_get(url, {"Accept": "application/pgp-keys"}, timeout)
    has_key = st == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in body
    return {
        "source": "openpgp_vks",
        "attested": has_key,
        "http_status": st,
        "evidence_url": url if has_key else "",
    }


def verify_email_strict(
    email: str,
    *,
    expected_domain: str = "",
    strict_domain: bool = True,
    allow_freemail: bool = False,
    allow_role_emails: bool = False,
    allow_catch_all: bool = False,
    smtp_probe: bool = True,
    corroborated_urls: list[str] | None = None,
    doh_query: DohFn = default_doh_query,
    smtp_fn: SmtpProbeFn = default_smtp_probe,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Non-negotiable verification gate. Unverified hits NEVER trigger buyer charges."""
    cand = str(email or "").strip().lower()
    if not cand or len(cand) > 254 or not _EMAIL_RE.match(cand):
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "verification_status": "invalid_syntax",
            "reason": "Malformed RFC 5322 email syntax",
        }

    local_part, dom = cand.split("@", 1)
    exp_dom = normalize_domain(expected_domain)
    if strict_domain and exp_dom and dom != exp_dom and not dom.endswith("." + exp_dom):
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "expected_domain": exp_dom,
            "verification_status": "off_domain_rejected",
            "reason": f"Strict domain enforcement rejected {dom!r} != {exp_dom!r} (anti-treg off-domain leakage)",
        }
    if dom in _DISPOSABLE_DOMAINS:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "verification_status": "disposable_rejected",
            "reason": f"Disposable domain {dom!r} rejected",
        }
    if not allow_freemail and dom in _FREEMAIL_DOMAINS:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "verification_status": "freemail_rejected",
            "reason": f"Consumer freemail domain {dom!r} rejected",
        }
    if not allow_role_emails and local_part in _ROLE_LOCAL_PARTS:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "verification_status": "role_inbox_rejected",
            "reason": f"Generic role address {local_part!r}@ rejected when allow_role_emails=false",
        }

    try:
        validate_public_domain(dom)
    except ValueError as exc:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "verification_status": "invalid_domain",
            "reason": str(exc),
        }

    raw_mx = doh_query(dom, "MX", timeout)
    mxs, null_mx = _parse_mx_records(raw_mx)
    if null_mx or not mxs:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "null_mx": null_mx,
            "mx_records": mxs,
            "verification_status": "null_mx_or_no_mx",
            "reason": "Domain publishes RFC 7505 Null-MX or has zero active MX hosts",
        }

    corroborations = [str(u) for u in (corroborated_urls or []) if u]
    vks = check_openpgp_vks_attestation(cand, http_get=http_get, timeout=min(4.0, timeout))
    if vks["attested"] and vks["evidence_url"] not in corroborations:
        corroborations.append(vks["evidence_url"])

    smtp_res: dict[str, Any] = {
        "mx_host": mxs[0]["host"],
        "smtp_reachable": False,
        "catch_all": False,
        "canary_code": 0,
        "target_code": 0,
        "skipped": not smtp_probe,
    }
    if smtp_probe:
        canary_local = f"cx-canary-{sha256_hex(cand)[:10]}"
        smtp_res = smtp_fn(mxs[0]["host"], f"{canary_local}@{dom}", cand, timeout)

    tcode = int(smtp_res.get("target_code") or 0)
    ccode = int(smtp_res.get("canary_code") or 0)
    catch_all = bool(smtp_res.get("catch_all")) or (200 <= ccode < 300)

    # Hard rejection: SMTP explicitly returned 5xx permanent mailbox failure!
    if 500 <= tcode < 600:
        return {
            "ok": False,
            "verified": False,
            "email": cand,
            "domain": dom,
            "mx_records": mxs,
            "smtp": smtp_res,
            "catch_all": catch_all,
            "corroborated_urls": corroborations,
            "verification_status": "smtp_550_mailbox_nonexistent",
            "reason": f"Live SMTP RCPT TO returned permanent error {tcode}: {smtp_res.get('target_msg', '')}",
        }

    verified = False
    status = "unverified"
    confidence = 0

    if not smtp_probe:
        if corroborations:
            verified = True
            status = "verified_corroborated_mx"
            confidence = 86
        else:
            status = "unverified_without_smtp_or_corroboration"
    elif smtp_res.get("smtp_reachable"):
        if not catch_all and 200 <= tcode < 300:
            verified = True
            status = "verified_smtp_non_catchall"
            confidence = 97
        elif catch_all:
            if corroborations:
                verified = True
                status = "verified_catchall_first_party_corroborated"
                confidence = 89
            elif allow_catch_all:
                verified = True
                status = "verified_catchall_opt_in"
                confidence = 65
            else:
                verified = False
                status = "catchall_uncorroborated_rejected"
                confidence = 28
        else:
            # Greylisted / 4xx soft failure / blocked relay
            if corroborations and tcode == 0:
                verified = True
                status = "verified_corroborated_mx_smtp_blocked"
                confidence = 82
            else:
                verified = False
                status = f"smtp_inconclusive_{tcode or 'err'}"
                confidence = 20
    else:
        # Port 25 timeout/unreachable (e.g. local workstation without port 25 egress)
        if corroborations:
            verified = True
            status = "verified_corroborated_mx_port25_blocked"
            confidence = 84
        else:
            verified = False
            status = "smtp_unreachable_and_uncorroborated"
            confidence = 15

    return {
        "ok": verified,
        "verified": verified,
        "email": cand,
        "domain": dom,
        "mx_provider": _classify_mx_provider(mxs, False),
        "mx_records": mxs,
        "catch_all": catch_all,
        "smtp": smtp_res,
        "corroborated_urls": corroborations,
        "verification_status": status,
        "confidence": confidence,
        "reason": "" if verified else f"Failed non-negotiable verification gate ({status})",
    }


# ---------------------------------------------------------------------------
# L0_leaf Recipe 2: First-Party Team / Sitemap / GitHub / Pattern Engine
# ---------------------------------------------------------------------------


def _clean_text(raw: str) -> str:
    txt = _SCRIPT_STYLE_RE.sub(" ", raw or "")
    txt = _TAG_RE.sub(" ", txt)
    txt = html.unescape(txt)
    return " ".join(txt.split())


def _score_role(title: str) -> tuple[int, str]:
    t = str(title or "").strip()
    if not t:
        return 40, "general"
    for pat, weight, bucket in _SENIORITY_WEIGHTS:
        if pat.search(t):
            return weight, bucket
    return 45, "contributor"


def _detect_email_pattern(emails: list[str], domain: str) -> str:
    dom = normalize_domain(domain)
    counts = {"{first}.{last}": 0, "{f}{last}": 0, "{first}": 0, "{first}_{last}": 0}
    for em in emails:
        if "@" not in em:
            continue
        loc, edom = em.lower().split("@", 1)
        if edom != dom or loc in _ROLE_LOCAL_PARTS:
            continue
        if "." in loc:
            counts["{first}.{last}"] += 1
        elif "_" in loc:
            counts["{first}_{last}"] += 1
        elif len(loc) <= 9 and loc.isalpha():
            counts["{first}"] += 1
        else:
            counts["{f}{last}"] += 1
    best = max(counts.items(), key=lambda kv: kv[1])
    return best[0] if best[1] > 0 else "{first}.{last}"


def permute_corporate_emails(first_name: str, last_name: str, domain: str, preferred_pattern: str = "{first}.{last}") -> list[str]:
    f = re.sub(r"[^a-z0-9]", "", (first_name or "").strip().lower())
    l = re.sub(r"[^a-z0-9]", "", (last_name or "").strip().lower())
    dom = normalize_domain(domain)
    if not f or not dom:
        return []
    candidates: list[str] = []
    if l:
        pattern_map = {
            "{first}.{last}": f"{f}.{l}@{dom}",
            "{first}": f"{f}@{dom}",
            "{f}{last}": f"{f[0]}{l}@{dom}",
            "{first}{l}": f"{f}{l[0]}@{dom}",
            "{first}_{last}": f"{f}_{l}@{dom}",
            "{last}.{first}": f"{l}.{f}@{dom}",
            "{f}.{last}": f"{f[0]}.{l}@{dom}",
        }
        order = [preferred_pattern, "{first}.{last}", "{first}", "{f}{last}", "{first}{l}", "{first}_{last}", "{f}.{last}"]
        for key in order:
            em = pattern_map.get(key)
            if em and em not in candidates:
                candidates.append(em)
    else:
        candidates.append(f"{f}@{dom}")
    return candidates


def _extract_jsonld_people(raw_html: str, source_url: str, domain: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for block in _JSONLD_RE.findall(raw_html or ""):
        try:
            obj = json.loads(html.unescape(block.strip()))
        except Exception:
            continue
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, list):
                stack.extend(cur)
                continue
            if not isinstance(cur, dict):
                continue
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
            tp = str(cur.get("@type") or "").lower()
            if tp == "person" or (isinstance(cur.get("@type"), list) and "person" in [str(x).lower() for x in cur["@type"]]):
                name = str(cur.get("name") or "").strip()
                title = str(cur.get("jobTitle") or "").strip()
                email = str(cur.get("email") or "").replace("mailto:", "").strip().lower()
                if name and len(name.split()) >= 2:
                    score, bucket = _score_role(title)
                    found.append(
                        {
                            "name": name,
                            "title": title,
                            "email": email if email.endswith("@" + domain) else "",
                            "seniority_score": score,
                            "role_bucket": bucket,
                            "source": "jsonld_person",
                            "source_url": source_url,
                        }
                    )
    return found


def discover_people_and_patterns(
    domain: str,
    *,
    role_filter: str = "",
    max_pages: int = 5,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """L0_leaf Recipe 2: First-party team/security crawl + GitHub org/commit signals."""
    dom = validate_public_domain(domain)
    paths = ("/", "/about", "/team", "/company", "/leadership", "/contact", "/security", "/.well-known/security.txt")
    urls = [f"https://{dom}{p}" for p in paths[: max(2, min(int(max_pages) + 3, len(paths)))]]

    published_emails: dict[str, list[str]] = {}
    people: dict[str, dict[str, Any]] = {}
    github_org_candidates: list[str] = [dom.split(".")[0]]
    page_titles: dict[str, str] = {}

    def _add_email(em: str, src_url: str) -> None:
        clean = em.strip().lower().rstrip(".")
        if not _EMAIL_RE.match(clean):
            return
        ed = clean.split("@", 1)[1]
        if ed != dom and not ed.endswith("." + dom):
            return
        published_emails.setdefault(clean, [])
        if src_url not in published_emails[clean]:
            published_emails[clean].append(src_url)

    def _add_person(entry: dict[str, Any]) -> None:
        name = " ".join(str(entry.get("name") or "").split())
        if not name or len(name) > 80:
            return
        key = name.lower()
        cur = people.get(key)
        if cur is None:
            people[key] = {
                "name": name,
                "title": str(entry.get("title") or "").strip(),
                "email": str(entry.get("email") or "").strip().lower(),
                "seniority_score": int(entry.get("seniority_score") or 50),
                "role_bucket": str(entry.get("role_bucket") or "contributor"),
                "sources": [str(entry.get("source") or "first_party")],
                "evidence_urls": [str(entry.get("source_url") or "")],
            }
        else:
            if not cur["title"] and entry.get("title"):
                cur["title"] = str(entry["title"]).strip()
            if not cur["email"] and entry.get("email"):
                cur["email"] = str(entry["email"]).strip().lower()
            cur["seniority_score"] = max(cur["seniority_score"], int(entry.get("seniority_score") or 50))
            src = str(entry.get("source") or "")
            if src and src not in cur["sources"]:
                cur["sources"].append(src)
            u = str(entry.get("source_url") or "")
            if u and u not in cur["evidence_urls"]:
                cur["evidence_urls"].append(u)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = {pool.submit(http_get, u, None, timeout): u for u in urls}
        for fut in as_completed(futs):
            u = futs[fut]
            st, body, _ = fut.result()
            if st != 200 or not body:
                continue
            tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if tm:
                page_titles[u] = _clean_text(tm.group(1))[:160]
            for raw_em in _EMAIL_EXTRACT_RE.findall(body):
                _add_email(raw_em, u)
            for p_entry in _extract_jsonld_people(body, u, dom):
                _add_person(p_entry)
            for href in _LINK_RE.findall(body):
                m_gh = re.search(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_-]{2,40})", href)
                if m_gh:
                    slug = m_gh.group(1).lower()
                    if slug not in ("orgs", "topics", "features", "marketplace", "sponsors") and slug not in github_org_candidates:
                        github_org_candidates.insert(0, slug)

    # Query top GitHub org for maintainers / commit corporate emails
    gh_headers = {"Accept": "application/vnd.github+json"}
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_token:
        gh_headers["Authorization"] = f"Bearer {gh_token}"

    gh_org_used = ""
    for slug in github_org_candidates[:2]:
        st_org, body_org, _ = http_get(f"https://api.github.com/orgs/{urllib.parse.quote(slug)}", gh_headers, min(5.0, timeout))
        if st_org == 200 and body_org.strip():
            try:
                org_data = json.loads(body_org)
                blog = normalize_domain(str(org_data.get("blog") or ""))
                if blog == dom or not blog or slug == dom.split(".")[0]:
                    gh_org_used = slug
                    org_email = str(org_data.get("email") or "").strip().lower()
                    if org_email:
                        _add_email(org_email, f"https://github.com/{slug}")
                    break
            except Exception:
                continue

    if gh_org_used:
        st_rep, body_rep, _ = http_get(
            f"https://api.github.com/orgs/{urllib.parse.quote(gh_org_used)}/repos?sort=pushed&per_page=3",
            gh_headers,
            min(5.0, timeout),
        )
        if st_rep == 200 and body_rep.strip():
            try:
                repos = json.loads(body_rep)
                if isinstance(repos, list):
                    for repo in repos[:2]:
                        if not isinstance(repo, dict):
                            continue
                        rname = str(repo.get("name") or "")
                        if not rname:
                            continue
                        c_url = f"https://api.github.com/repos/{gh_org_used}/{rname}/commits?per_page=8"
                        st_c, body_c, _ = http_get(c_url, gh_headers, min(4.0, timeout))
                        if st_c != 200 or not body_c.strip():
                            continue
                        commits = json.loads(body_c)
                        if isinstance(commits, list):
                            for cm in commits:
                                if not isinstance(cm, dict):
                                    continue
                                author = ((cm.get("commit") or {}).get("author") or {})
                                aname = str(author.get("name") or "").strip()
                                aemail = str(author.get("email") or "").strip().lower()
                                if "noreply" in aemail or not aemail:
                                    continue
                                if aemail.endswith("@" + dom):
                                    _add_email(aemail, f"https://github.com/{gh_org_used}/{rname}")
                                    if aname and len(aname.split()) >= 2:
                                        _add_person(
                                            {
                                                "name": aname,
                                                "title": "Engineering / Core Maintainer",
                                                "email": aemail,
                                                "seniority_score": 76,
                                                "role_bucket": "technical_lead",
                                                "source": "github_commit",
                                                "source_url": f"https://github.com/{gh_org_used}/{rname}",
                                            }
                                        )
            except Exception:
                pass

    # Link published personal corporate emails directly into people if missing
    for em, src_urls in published_emails.items():
        loc = em.split("@", 1)[0]
        if loc in _ROLE_LOCAL_PARTS:
            continue
        matched = False
        for p in people.values():
            if p.get("email") == em:
                matched = True
                break
        if matched:
            continue
        # Check NPM public package maintainers and PyPI package metadata ($0, zero rate-limit)
    org_slug = dom.split(".", 1)[0]
    for npm_url in (
        f"https://registry.npmjs.org/-/v1/search?text=scope:{urllib.parse.quote(org_slug)}&size=4",
        f"https://registry.npmjs.org/-/v1/search?text={urllib.parse.quote(org_slug)}&size=3",
    ):
        st_n, body_n, _ = http_get(npm_url, None, min(4.0, timeout))
        if st_n == 200 and body_n.strip():
            try:
                objs = json.loads(body_n).get("objects") or []
                for obj in objs[:4]:
                    pkg = (obj.get("package") or {}) if isinstance(obj, dict) else {}
                    pkg_name = str(pkg.get("name") or "")
                    for person in pkg.get("maintainers") or []:
                        if not isinstance(person, dict):
                            continue
                        pem = str(person.get("email") or "").strip().lower()
                        pname = str(person.get("name") or person.get("username") or "").strip()
                        if pem.endswith("@" + dom):
                            src_u = f"https://www.npmjs.com/package/{pkg_name}" if pkg_name else npm_url
                            _add_email(pem, src_u)
                            if pname:
                                _add_person(
                                    {
                                        "name": pname,
                                        "title": "Package Maintainer / Engineering",
                                        "email": pem,
                                        "seniority_score": 74,
                                        "role_bucket": "technical_lead",
                                        "source": "npm_maintainer",
                                        "source_url": src_u,
                                    }
                                )
            except Exception:
                pass
            if any(e.endswith("@" + dom) for e in published_emails):
                break

    st_p, body_p, _ = http_get(f"https://pypi.org/pypi/{urllib.parse.quote(org_slug)}/json", None, min(4.0, timeout))
    if st_p == 200 and body_p.strip():
        try:
            info = (json.loads(body_p).get("info") or {})
            for field in ("author_email", "maintainer_email"):
                raw_e = str(info.get(field) or "")
                for em in _EMAIL_EXTRACT_RE.findall(raw_e):
                    if em.lower().endswith("@" + dom):
                        src_u = f"https://pypi.org/project/{org_slug}/"
                        _add_email(em, src_u)
                        aname = str(info.get("author") or info.get("maintainer") or "").strip()
                        if aname:
                            _add_person(
                                {
                                    "name": aname,
                                    "title": "PyPI Maintainer / Engineering",
                                    "email": em.lower(),
                                    "seniority_score": 74,
                                    "role_bucket": "technical_lead",
                                    "source": "pypi_maintainer",
                                    "source_url": src_u,
                                }
                            )
        except Exception:
            pass

    # Link published personal corporate emails directly into people if missing
    for em, src_urls in published_emails.items():
        loc = em.split("@", 1)[0]
        if loc in _ROLE_LOCAL_PARTS:
            continue
        matched = False
        for p in people.values():
            if p.get("email") == em:
                matched = True
                break
        if not matched:
            parts = [re.sub(r"[^a-z]", "", tok) for tok in re.split(r"[._-]+", loc) if tok]
            disp_name = " ".join(x.capitalize() for x in parts) if len(parts) >= 2 else loc.capitalize()
            _add_person(
                {
                    "name": disp_name,
                    "title": "Published Corporate Contact",
                    "email": em,
                    "seniority_score": 68,
                    "role_bucket": "published_contact",
                    "source": "first_party_mailto",
                    "source_url": src_urls[0],
                }
            )

    ranked_people = sorted(people.values(), key=lambda x: (-x["seniority_score"], x["name"]))
    rf = str(role_filter or "").strip().lower()
    if rf:
        filtered = [p for p in ranked_people if rf in (p.get("title", "") + " " + p.get("role_bucket", "")).lower()]
        if filtered:
            ranked_people = filtered

    pattern = _detect_email_pattern(list(published_emails.keys()), dom)
    out = {
        "ok": True,
        "domain": dom,
        "detected_pattern": pattern,
        "published_emails": [{"email": em, "evidence_urls": u} for em, u in sorted(published_emails.items())],
        "people": ranked_people[:20],
        "github_org": gh_org_used,
        "pages_inspected": sorted(page_titles.keys()),
        "checked_at": utc_now_iso(),
    }
    out["evidence_sha256"] = sha256_hex(canonical_json(out))
    return out


# ---------------------------------------------------------------------------
# L0_leaf Recipe 3: Zero-Markup BYOK + Causal Bazaar Wholesale Fallback
# ---------------------------------------------------------------------------


def call_bazaar_card_sync(
    card_id: str,
    inputs: dict[str, Any],
    *,
    buyer_token: str,
    store_url: str = DEFAULT_STORE_URL,
    idem_key: str = "",
    max_price_micros: int = 100_000,
    http_json: HttpJsonFn = default_http_json,
    timeout: float = 45.0,
    retries: int = 3,
) -> dict[str, Any]:
    tok = read_allowlisted_buyer_token(buyer_token)
    if not tok:
        return {"ok": False, "outcome": "fail", "error": "MISSING_BUYER_TOKEN", "paid_micros": 0}
    ik = idem_key or f"bp_{sha256_hex(canonical_json({'c': card_id, 'i': inputs}))[:20]}"
    hdrs = {"Authorization": f"Bearer {tok}", "Idempotency-Key": ik}
    body = {"input": inputs, "idem_key": ik, "max_cost_micros": int(max_price_micros)}
    st, data = 0, {}
    max_attempts = max(1, int(retries))
    for attempt in range(max_attempts):
        st, data = http_json("POST", f"{store_url.rstrip('/')}/use/{urllib.parse.quote(card_id)}", body, hdrs, timeout)
        if st in (200, 201):
            return data
        if st in (0, 502, 503, 504) and attempt + 1 < max_attempts:
            time.sleep(1.5 * (attempt + 1))
            continue
        break
    return {
        "ok": False,
        "outcome": "fail",
        "http_status": st,
        "error": data.get("error") or f"HTTP_{st}",
        "paid_micros": int(data.get("paid_micros") or 0),
    }


def run_byok_or_wholesale_waterfall(
    *,
    domain: str,
    first_name: str = "",
    last_name: str = "",
    full_name: str = "",
    byok_keys: dict[str, str] | None = None,
    allow_wholesale: bool = False,
    buyer_token: str = "",
    store_url: str = DEFAULT_STORE_URL,
    http_json: HttpJsonFn = default_http_json,
    bazaar_invoke: BazaarInvokeFn | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """L0_leaf Recipe 3: 0%-markup BYOK (treg/hunter/apollo) -> optional Bazaar wholesale."""
    dom = validate_public_domain(domain)
    name = " ".join(str(full_name or f"{first_name} {last_name}").split())
    keys = dict(byok_keys or {})
    candidates: list[dict[str, Any]] = []
    channels_tried: list[str] = []
    wholesale_spend = 0

    hunter_key = str(keys.get("hunter") or "").strip()
    if hunter_key and (first_name or name):
        channels_tried.append("byok_hunter_0pct_markup")
        qs = urllib.parse.urlencode(
            {
                "domain": dom,
                "first_name": first_name,
                "last_name": last_name,
                "full_name": name,
                "api_key": hunter_key,
            }
        )
        st, data = http_json("GET", f"https://api.hunter.io/v2/email-finder?{qs}", None, None, timeout)
        if st == 200 and isinstance(data.get("data"), dict):
            em = str(data["data"].get("email") or "").strip().lower()
            if em:
                candidates.append(
                    {
                        "email": em,
                        "name": name,
                        "source": "byok_hunter",
                        "score": int(data["data"].get("score") or 70),
                        "markup_pct": 0,
                    }
                )

    apollo_key = str(keys.get("apollo") or "").strip()
    if not candidates and apollo_key:
        channels_tried.append("byok_apollo_0pct_markup")
        st, data = http_json(
            "POST",
            "https://api.apollo.io/api/v1/people/match",
            {"domain": dom, "first_name": first_name, "last_name": last_name, "name": name},
            {"X-Api-Key": apollo_key},
            timeout,
        )
        person = data.get("person") if isinstance(data, dict) else None
        if st == 200 and isinstance(person, dict):
            em = str(person.get("email") or "").strip().lower()
            if em:
                candidates.append(
                    {
                        "email": em,
                        "name": str(person.get("name") or name),
                        "title": str(person.get("title") or ""),
                        "source": "byok_apollo",
                        "score": 78,
                        "markup_pct": 0,
                    }
                )

    if not candidates and allow_wholesale and (buyer_token or bazaar_invoke):
        channels_tried.append("bazaar_wholesale_treg_strict_domain")
        inv_payload = {
            "domain": dom,
            "first_name": first_name,
            "last_name": last_name,
            "name": name,
            "X-Treg-Route-Domain-Match": "strict",
        }
        idem = f"bp_ws_{sha256_hex(canonical_json({'d': dom, 'n': name}))[:16]}"
        if bazaar_invoke is not None:
            res = bazaar_invoke("treg:treg.people.email.find", inv_payload, idem, 30_000)
        else:
            res = call_bazaar_card_sync(
                "treg:treg.people.email.find",
                inv_payload,
                buyer_token=buyer_token,
                store_url=store_url,
                idem_key=idem,
                max_price_micros=30_000,
                http_json=http_json,
                timeout=timeout,
            )
        wholesale_spend += int(res.get("paid_micros") or 0)
        out = res.get("output") if isinstance(res.get("output"), dict) else res
        if isinstance(out, dict):
            em = str(out.get("email") or (out.get("data") or {}).get("email") or "").strip().lower()
            if em:
                candidates.append(
                    {
                        "email": em,
                        "name": name,
                        "source": "bazaar_treg_wholesale",
                        "score": 72,
                        "markup_pct": 0,
                    }
                )

    return {
        "ok": True,
        "domain": dom,
        "channels_tried": channels_tried,
        "byok_markup_pct": 0,
        "wholesale_spend_micros": wholesale_spend,
        "candidates": candidates,
        "keys_redacted": True,
    }


# ---------------------------------------------------------------------------
# L1 Meta-Routed Super-Card Entry: `bazaar_people_routed_v1` ($0.025 / $0.0025 / $0 fail)
# ---------------------------------------------------------------------------


def execute_l1_routed(
    inputs: dict[str, Any],
    *,
    cache: PeopleArchiveCache | None = None,
    list_price_micros: int = DEFAULT_L1_PRICE_MICROS,
    doh_query: DohFn = default_doh_query,
    http_get: HttpGetFn = default_http_get,
    http_json: HttpJsonFn = default_http_json,
    smtp_fn: SmtpProbeFn = default_smtp_probe,
    bazaar_invoke: BazaarInvokeFn | None = None,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
) -> dict[str, Any]:
    req = dict(inputs or {})
    action = str(req.get("action") or "").strip().lower()
    if not action:
        if req.get("rows") or req.get("targets"):
            action = "table"
        elif req.get("email") and not (req.get("first_name") or req.get("full_name")):
            action = "verify_email"
        elif req.get("first_name") or req.get("last_name") or req.get("full_name") or req.get("name"):
            action = "find_email"
        else:
            action = "discover_company"

    bypass_cache = bool(req.get("bypass_cache") or req.get("force_refresh"))
    strict_domain = bool(req.get("strict_domain", True))
    allow_catch_all = bool(req.get("allow_catch_all", False))
    allow_role_emails = bool(req.get("allow_role_emails", False))
    smtp_probe = bool(req.get("smtp_probe", True))
    active_cache = cache or PeopleArchiveCache()

    if action == "table":
        rows = req.get("rows") or req.get("targets") or []
        if not isinstance(rows, list) or not rows or len(rows) > 10:
            return {
                "ok": False,
                "outcome": "fail",
                "error": "INVALID_TABLE_ROWS",
                "detail": "table action requires 1..10 target rows",
                "billing": _waived_billing(list_price_micros, "Invalid batch input"),
            }
        results: list[dict[str, Any]] = []
        total_paid = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            sub = execute_l1_routed(
                row,
                cache=active_cache,
                list_price_micros=list_price_micros,
                doh_query=doh_query,
                http_get=http_get,
                http_json=http_json,
                smtp_fn=smtp_fn,
                bazaar_invoke=bazaar_invoke,
                dns_resolver=dns_resolver,
            )
            results.append(sub)
            total_paid += int((sub.get("billing") or {}).get("paid_micros") or 0)
        ok_count = sum(1 for r in results if r.get("ok"))
        out = {
            "ok": ok_count > 0,
            "outcome": "ok" if ok_count > 0 else "fail",
            "action": "table",
            "card_id": "bazaar_people_routed_v1",
            "rows_requested": len(rows),
            "rows_verified": ok_count,
            "rows_waived_zero_cost": len(results) - ok_count,
            "results": results,
            "billing": {
                "model": "verified_only_archive_cache_100_10",
                "list_price_micros": list_price_micros * len(results),
                "paid_micros": total_paid,
                "charge_usd": round(total_paid / 1_000_000.0, 6),
                "verified_only_waived": ok_count == 0,
            },
        }
        out["evidence_sha256"] = sha256_hex(canonical_json(out))
        return out

    # Single lookup normalization
    raw_dom = str(req.get("domain") or req.get("company_domain") or req.get("company") or "").strip()
    target_email = str(req.get("email") or "").strip().lower()
    if not raw_dom and "@" in target_email:
        raw_dom = target_email.split("@", 1)[1]

    if action != "verify_email" and not raw_dom:
        return {
            "ok": False,
            "outcome": "fail",
            "action": action,
            "card_id": "bazaar_people_routed_v1",
            "error": "MISSING_DOMAIN_OR_COMPANY",
            "billing": _waived_billing(list_price_micros, "Missing domain or company input"),
        }

    # Check pre-auth stripped ArchiveCache first
    canon_inputs = dict(req)
    canon_inputs["action"] = action
    if raw_dom:
        canon_inputs["domain"] = normalize_domain(raw_dom) if "." in raw_dom else raw_dom.lower()
    cache_key = PeopleArchiveCache.build_cache_key("bazaar_people_routed_v1", CORE_VERSION, canon_inputs)

    if not bypass_cache:
        cached = active_cache.lookup(cache_key, list_price_micros=list_price_micros)
        if cached is not None:
            payload = dict(cached["payload"])
            payload["billing"] = {
                "model": "verified_only_archive_cache_100_10",
                "list_price_micros": list_price_micros,
                "paid_micros": cached["paid_micros"],
                "charge_usd": round(cached["paid_micros"] / 1_000_000.0, 6),
                "discount_pct": 90,
                "cache_hit": True,
                "cache_key": cache_key,
                "cache_hit_count": cached["hit_count"],
                "verified_only_waived": False,
            }
            payload["archive_cache"] = {
                "hit": True,
                "entry_id": cached["entry_id"],
                "hit_count": cached["hit_count"],
                "expires_at": cached["expires_at"],
            }
            return payload

    if action == "verify_email":
        exp_dom = normalize_domain(str(req.get("domain") or req.get("company_domain") or ""))
        corrob = req.get("corroborated_urls") if isinstance(req.get("corroborated_urls"), list) else []
        vres = verify_email_strict(
            target_email,
            expected_domain=exp_dom,
            strict_domain=strict_domain,
            allow_role_emails=allow_role_emails,
            allow_catch_all=allow_catch_all,
            smtp_probe=smtp_probe,
            corroborated_urls=corrob,
            doh_query=doh_query,
            smtp_fn=smtp_fn,
            http_get=http_get,
        )
        if not vres.get("verified"):
            return {
                "ok": False,
                "outcome": "fail",
                "action": "verify_email",
                "card_id": "bazaar_people_routed_v1",
                "verified": False,
                "email": vres.get("email", target_email),
                "verification": vres,
                "error": "EMAIL_VERIFICATION_FAILED",
                "billing": _waived_billing(list_price_micros, vres.get("reason", "Unverified contact")),
            }
        out = {
            "ok": True,
            "outcome": "ok",
            "action": "verify_email",
            "card_id": "bazaar_people_routed_v1",
            "verified": True,
            "email": vres["email"],
            "domain": vres["domain"],
            "verification": vres,
            "billing": _fresh_billing(list_price_micros, cache_key),
            "archive_cache": {"hit": False, "cache_key": cache_key},
        }
        out["evidence_sha256"] = sha256_hex(canonical_json(out))
        active_cache.store_verified(cache_key=cache_key, card_id="bazaar_people_routed_v1", domain=vres["domain"], payload=out)
        return out

    # Resolve & verify domain first
    infra = resolve_and_verify_domain(
        raw_dom,
        company_hint=str(req.get("company") or ""),
        doh_query=doh_query,
        http_get=http_get,
        dns_resolver=dns_resolver,
    )
    if not infra.get("ok"):
        return {
            "ok": False,
            "outcome": "fail",
            "action": action,
            "card_id": "bazaar_people_routed_v1",
            "verified": False,
            "error": infra.get("error", "DOMAIN_RESOLUTION_FAILED"),
            "detail": infra.get("detail", ""),
            "billing": _waived_billing(list_price_micros, infra.get("detail", "Invalid domain")),
        }

    dom = infra["domain"]
    if not infra.get("accepts_mail"):
        return {
            "ok": False,
            "outcome": "fail",
            "action": action,
            "card_id": "bazaar_people_routed_v1",
            "verified": False,
            "domain": dom,
            "infra": infra,
            "error": "DOMAIN_NULL_MX_OR_NO_MX",
            "billing": _waived_billing(list_price_micros, "Domain publishes Null-MX or has zero active MX"),
        }

    discovery = discover_people_and_patterns(
        dom,
        role_filter=str(req.get("role") or req.get("title") or ""),
        http_get=http_get,
    )

    first_name = str(req.get("first_name") or "").strip()
    last_name = str(req.get("last_name") or "").strip()
    full_name = str(req.get("full_name") or req.get("name") or "").strip()
    if full_name and not (first_name and last_name):
        parts = full_name.split()
        if len(parts) >= 2:
            first_name = first_name or parts[0]
            last_name = last_name or parts[-1]
        elif len(parts) == 1:
            first_name = first_name or parts[0]

    # Build candidate contacts: when a specific person is queried, prioritize matches for
    # that person first; otherwise rank published first-party corporate contacts first.
    candidate_emails: list[dict[str, Any]] = []
    published_map = {item["email"]: item["evidence_urls"] for item in discovery.get("published_emails", [])}

    if first_name or full_name:
        target_first = first_name.lower()
        target_last = last_name.lower()
        for p in discovery.get("people", []):
            pname_low = str(p.get("name") or "").lower()
            pem = str(p.get("email") or "").strip().lower()
            if pem and ((target_first and target_first in pname_low) or (target_last and target_last in pname_low) or (target_first and target_first in pem)):
                candidate_emails.append(
                    {
                        "email": pem,
                        "name": p.get("name", ""),
                        "title": p.get("title", ""),
                        "seniority_score": 95,
                        "source": ",".join(p.get("sources") or ["first_party"]),
                        "corroborated_urls": published_map.get(pem) or p.get("evidence_urls") or [],
                    }
                )
        for guess in permute_corporate_emails(first_name, last_name, dom, discovery["detected_pattern"]):
            candidate_emails.append(
                {
                    "email": guess,
                    "name": full_name or f"{first_name} {last_name}".strip(),
                    "title": str(req.get("role") or ""),
                    "seniority_score": 88,
                    "source": "requested_person_pattern",
                    "corroborated_urls": published_map.get(guess) or [],
                }
            )

    byok_keys = req.get("byok_keys") if isinstance(req.get("byok_keys"), dict) else {}
    allow_wholesale = bool(req.get("allow_wholesale", False))
    waterfall_meta = {"channels_tried": ["public_first_party_0usd"], "byok_markup_pct": 0, "wholesale_spend_micros": 0}
    has_corrob_requested = any(c["corroborated_urls"] for c in candidate_emails)
    if (byok_keys or allow_wholesale) and not has_corrob_requested:
        wf = run_byok_or_wholesale_waterfall(
            domain=dom,
            first_name=first_name,
            last_name=last_name,
            full_name=full_name,
            byok_keys=byok_keys,
            allow_wholesale=allow_wholesale,
            buyer_token=str(req.get("byok_store_token") or ""),
            http_json=http_json,
            bazaar_invoke=bazaar_invoke,
        )
        waterfall_meta["channels_tried"].extend(wf.get("channels_tried") or [])
        waterfall_meta["wholesale_spend_micros"] = int(wf.get("wholesale_spend_micros") or 0)
        for cand in wf.get("candidates") or []:
            candidate_emails.append(
                {
                    "email": cand["email"],
                    "name": cand.get("name", ""),
                    "title": cand.get("title", ""),
                    "seniority_score": cand.get("score", 78),
                    "source": cand.get("source", "byok_or_wholesale"),
                    "corroborated_urls": published_map.get(cand["email"]) or [],
                }
            )

    for p in discovery.get("people", []):
        em = str(p.get("email") or "").strip().lower()
        if em:
            candidate_emails.append(
                {
                    "email": em,
                    "name": p.get("name", ""),
                    "title": p.get("title", ""),
                    "seniority_score": p.get("seniority_score", 60),
                    "source": ",".join(p.get("sources") or ["first_party"]),
                    "corroborated_urls": published_map.get(em) or p.get("evidence_urls") or [],
                }
            )
        elif p.get("name") and len(p["name"].split()) >= 2:
            np = p["name"].split()
            for guess in permute_corporate_emails(np[0], np[-1], dom, discovery["detected_pattern"])[:3]:
                candidate_emails.append(
                    {
                        "email": guess,
                        "name": p["name"],
                        "title": p.get("title", ""),
                        "seniority_score": p.get("seniority_score", 55),
                        "source": "first_party_name_pattern",
                        "corroborated_urls": published_map.get(guess) or [],
                    }
                )

    # Deduplicate keeping richest corroboration
    dedup_cands: list[dict[str, Any]] = []
    seen_em: set[str] = set()
    for c in candidate_emails:
        em = c["email"]
        if not em or em in seen_em:
            continue
        seen_em.add(em)
        dedup_cands.append(c)

    verified_contacts: list[dict[str, Any]] = []
    rejected_attempts: list[dict[str, Any]] = []
    known_catch_all: bool | None = None

    for c in dedup_cands[:6]:
        if known_catch_all is True and not allow_catch_all and not c["corroborated_urls"]:
            rejected_attempts.append(
                {
                    "email": c["email"],
                    "status": "catchall_uncorroborated_rejected",
                    "reason": "Skipped redundant SMTP probe on known catch-all domain without corroboration",
                }
            )
            continue
        vr = verify_email_strict(
            c["email"],
            expected_domain=dom,
            strict_domain=strict_domain,
            allow_role_emails=allow_role_emails,
            allow_catch_all=allow_catch_all,
            smtp_probe=smtp_probe,
            corroborated_urls=c["corroborated_urls"],
            doh_query=doh_query,
            smtp_fn=smtp_fn,
            http_get=http_get,
        )
        if vr.get("catch_all") is True:
            known_catch_all = True
        if vr.get("verified"):
            verified_contacts.append(
                {
                    "email": vr["email"],
                    "name": c.get("name") or "",
                    "title": c.get("title") or "",
                    "seniority_score": c.get("seniority_score", 60),
                    "source": c.get("source", ""),
                    "verification_status": vr["verification_status"],
                    "confidence": vr["confidence"],
                    "catch_all": vr["catch_all"],
                    "corroborated_urls": vr["corroborated_urls"],
                    "smtp_target_code": (vr.get("smtp") or {}).get("target_code", 0),
                }
            )
            if action in ("find_email", "enrich_person") and len(verified_contacts) >= 2:
                break
        else:
            rejected_attempts.append({"email": c["email"], "status": vr.get("verification_status"), "reason": vr.get("reason")})

    # discover_company succeeds even if specific individual mailboxes need corroboration, PROVIDED
    # it found verified people OR verified published contacts, or action == discover_company
    if action in ("find_email", "enrich_person"):
        if not verified_contacts:
            return {
                "ok": False,
                "outcome": "fail",
                "action": action,
                "card_id": "bazaar_people_routed_v1",
                "verified": False,
                "domain": dom,
                "infra": infra,
                "rejected_attempts": rejected_attempts[:6],
                "error": "NO_VERIFIED_DECISION_MAKER_EMAIL",
                "detail": "Zero candidates passed strict MX/SMTP/canary/corroboration gate; buyer charged $0.00",
                "billing": _waived_billing(list_price_micros, "Unverified or catch-all uncorroborated candidate rejected"),
            }
    elif action == "discover_company":
        if not verified_contacts and not discovery.get("people") and not discovery.get("published_emails"):
            return {
                "ok": False,
                "outcome": "fail",
                "action": action,
                "card_id": "bazaar_people_routed_v1",
                "verified": False,
                "domain": dom,
                "infra": infra,
                "rejected_attempts": rejected_attempts[:6],
                "error": "NO_VERIFIED_COMPANY_PEOPLE",
                "billing": _waived_billing(list_price_micros, "Zero verified corporate contacts or public decision-makers"),
            }

    primary = verified_contacts[0] if verified_contacts else {}
    out = {
        "ok": True,
        "outcome": "ok",
        "action": action,
        "card_id": "bazaar_people_routed_v1",
        "verified": bool(verified_contacts),
        "domain": dom,
        "company_name": infra.get("company_name", dom),
        "primary_email": primary.get("email", ""),
        "primary_contact": primary,
        "verified_contacts": verified_contacts,
        "verified_contacts_count": len(verified_contacts),
        "detected_pattern": discovery.get("detected_pattern", "{first}.{last}"),
        "infra": infra,
        "people_discovered": discovery.get("people", [])[:12],
        "rejected_attempts_filtered_free": rejected_attempts[:6],
        "waterfall": waterfall_meta,
        "billing": _fresh_billing(list_price_micros, cache_key),
        "archive_cache": {"hit": False, "cache_key": cache_key},
        "checked_at": utc_now_iso(),
    }
    out["evidence_sha256"] = sha256_hex(canonical_json(out))
    if verified_contacts:
        active_cache.store_verified(cache_key=cache_key, card_id="bazaar_people_routed_v1", domain=dom, payload=out)
    return out


def _waived_billing(list_price_micros: int, reason: str) -> dict[str, Any]:
    return {
        "model": "verified_only_archive_cache_100_10",
        "list_price_micros": int(list_price_micros),
        "paid_micros": 0,
        "charge_usd": 0.0,
        "cache_hit": False,
        "verified_only_waived": True,
        "waiver_reason": reason,
    }


def _fresh_billing(list_price_micros: int, cache_key: str) -> dict[str, Any]:
    return {
        "model": "verified_only_archive_cache_100_10",
        "list_price_micros": int(list_price_micros),
        "paid_micros": int(list_price_micros),
        "charge_usd": round(int(list_price_micros) / 1_000_000.0, 6),
        "discount_pct": 0,
        "cache_hit": False,
        "cache_key": cache_key,
        "verified_only_waived": False,
    }


# ---------------------------------------------------------------------------
# L2 Sovereign Outcome Engine: Decision-Maker + Triggers + Witness + AgentMail
# ---------------------------------------------------------------------------


def collect_live_buying_triggers(
    domain: str,
    company_name: str,
    *,
    github_org: str = "",
    http_get: HttpGetFn = default_http_get,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Extract live hiring (Greenhouse/Lever/Ashby), HN velocity, & GitHub release triggers."""
    dom = normalize_domain(domain)
    slug = re.sub(r"[^a-z0-9-]", "", (github_org or dom.split(".")[0]).lower())
    triggers: list[dict[str, Any]] = []
    ats_open_roles = 0

    def _probe_gh_board() -> dict[str, Any] | None:
        u = f"https://boards-api.greenhouse.io/v1/boards/{urllib.parse.quote(slug)}/jobs"
        st, body, _ = http_get(u, None, timeout)
        if st == 200 and body.strip():
            try:
                jobs = json.loads(body).get("jobs") or []
                if isinstance(jobs, list) and jobs:
                    sample = [str(j.get("title") or "") for j in jobs[:4] if isinstance(j, dict)]
                    return {
                        "trigger_type": "ats_hiring_velocity_greenhouse",
                        "headline": f"{len(jobs)} active open roles on Greenhouse ({', '.join(sample[:2])})",
                        "evidence_url": u,
                        "detected_at": utc_now_iso(),
                        "confidence": 92,
                        "open_roles": len(jobs),
                    }
            except Exception:
                pass
        return None

    def _probe_ashby() -> dict[str, Any] | None:
        u = f"https://api.ashbyhq.com/posting-api/job-board/{urllib.parse.quote(slug)}"
        st, body, _ = http_get(u, None, timeout)
        if st == 200 and body.strip():
            try:
                jobs = json.loads(body).get("jobs") or []
                if isinstance(jobs, list) and jobs:
                    sample = [str(j.get("title") or "") for j in jobs[:4] if isinstance(j, dict)]
                    return {
                        "trigger_type": "ats_hiring_velocity_ashby",
                        "headline": f"{len(jobs)} active open roles on Ashby ({', '.join(sample[:2])})",
                        "evidence_url": u,
                        "detected_at": utc_now_iso(),
                        "confidence": 92,
                        "open_roles": len(jobs),
                    }
            except Exception:
                pass
        return None

    def _probe_lever() -> dict[str, Any] | None:
        u = f"https://api.lever.co/v0/postings/{urllib.parse.quote(slug)}?mode=json"
        st, body, _ = http_get(u, None, timeout)
        if st == 200 and body.strip():
            try:
                jobs = json.loads(body)
                if isinstance(jobs, list) and jobs:
                    sample = [str(j.get("text") or "") for j in jobs[:4] if isinstance(j, dict)]
                    return {
                        "trigger_type": "ats_hiring_velocity_lever",
                        "headline": f"{len(jobs)} active open roles on Lever ({', '.join(sample[:2])})",
                        "evidence_url": u,
                        "detected_at": utc_now_iso(),
                        "confidence": 90,
                        "open_roles": len(jobs),
                    }
            except Exception:
                pass
        return None

    def _probe_hn() -> dict[str, Any] | None:
        u = f"https://hn.algolia.com/api/v1/search_by_date?query={urllib.parse.quote(dom)}&tags=story&hitsPerPage=3"
        st, body, _ = http_get(u, None, timeout)
        if st == 200 and body.strip():
            try:
                hits = json.loads(body).get("hits") or []
                if isinstance(hits, list) and hits:
                    top = hits[0]
                    title = str(top.get("title") or "").strip()
                    obj_id = str(top.get("objectID") or "")
                    if title:
                        return {
                            "trigger_type": "hn_market_momentum",
                            "headline": f"Recent Hacker News mention ({top.get('points', 0)} pts): {title}",
                            "evidence_url": f"https://news.ycombinator.com/item?id={obj_id}" if obj_id else u,
                            "detected_at": str(top.get("created_at") or utc_now_iso()),
                            "confidence": 85,
                            "open_roles": 0,
                        }
            except Exception:
                pass
        return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_probe_gh_board), pool.submit(_probe_ashby), pool.submit(_probe_lever), pool.submit(_probe_hn)]
        for fut in as_completed(futs):
            item = fut.result()
            if item:
                ats_open_roles += int(item.pop("open_roles", 0))
                triggers.append(item)

    triggers.sort(key=lambda x: (-int(x.get("confidence") or 0), x.get("trigger_type", "")))
    return {
        "triggers": triggers,
        "ats_open_roles": ats_open_roles,
        "signal_count": len(triggers),
    }


def build_trigger_outreach_draft(
    *,
    company: str,
    domain: str,
    contact: dict[str, Any],
    triggers: list[dict[str, Any]],
    security_witness: dict[str, Any],
    value_prop: str = "",
    physical_address: str = "Causal Bazaar Inc., 548 Market St, San Francisco, CA 94104",
    sender_name: str = "Causal Bazaar Team",
) -> dict[str, str]:
    cname = company or domain
    cname_short = str(contact.get("name") or "").split()[0] if contact.get("name") else "Team"
    top_trig = triggers[0] if triggers else {}
    trig_line = str(top_trig.get("headline") or f"Recent activity on {domain}")
    dmarc = str(security_witness.get("dmarc_policy") or "unknown")
    offer = value_prop.strip() or (
        "we help engineering & revenue teams eliminate bounced dead emails and turn live hiring/launch signals "
        "into verified decision-maker workflows."
    )
    subject = f"{cname}: verified note re: {trig_line[:52]}"
    text = (
        f"Hi {cname_short},\n\n"
        f"Noticed via public records that {cname} ({domain}) shows: {trig_line}.\n"
        f"Also confirmed your domain mail security posture (DMARC: p={dmarc}).\n\n"
        f"Specifically for your team: {offer}\n\n"
        f"Best,\n{sender_name}\n\n"
        f"---\n"
        f"Compliance notice: Single contextual B2B message grounded in public company signals. "
        f"Reply STOP or opt-out anytime.\n"
        f"Physical address: {physical_address}\n"
    )
    return {"subject": subject[:120], "text": text}


def execute_l2_outcome_engine(
    inputs: dict[str, Any],
    *,
    cache: PeopleArchiveCache | None = None,
    list_price_micros: int = DEFAULT_L2_PRICE_MICROS,
    store_url: str = DEFAULT_STORE_URL,
    buyer_token: str = "",
    bazaar_invoke: BazaarInvokeFn | None = None,
    doh_query: DohFn = default_doh_query,
    http_get: HttpGetFn = default_http_get,
    http_json: HttpJsonFn = default_http_json,
    smtp_fn: SmtpProbeFn = default_smtp_probe,
) -> dict[str, Any]:
    """L2 Sovereign Organism: verified contact + triggers + markdown + TLS witness + AgentMail dispatch."""
    req = dict(inputs or {})
    raw_dom = str(req.get("domain") or req.get("company_domain") or req.get("company") or "").strip()
    if not raw_dom:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_people_outcome_v1",
            "error": "MISSING_DOMAIN_OR_COMPANY",
            "billing": _waived_billing(list_price_micros, "Missing domain or company"),
        }

    dom = normalize_domain(raw_dom) if "." in raw_dom else resolve_company_domain_autocomplete(raw_dom, http_get=http_get)[0]
    try:
        dom = validate_public_domain(dom)
    except ValueError as exc:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_people_outcome_v1",
            "error": "INVALID_OR_SSRF_DOMAIN",
            "detail": str(exc),
            "billing": _waived_billing(list_price_micros, str(exc)),
        }

    outreach_mode = str(req.get("outreach_mode") or ("send_live" if req.get("send_outreach") else "preview_only")).strip().lower()
    if outreach_mode not in ("preview_only", "send_verified_self_test", "send_live"):
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_people_outcome_v1",
            "error": "INVALID_OUTREACH_MODE",
            "billing": _waived_billing(list_price_micros, f"Unsupported outreach_mode={outreach_mode!r}"),
        }

    if outreach_mode == "send_live" and not bool(req.get("compliance_ack")):
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_people_outcome_v1",
            "error": "COMPLIANCE_ACK_REQUIRED",
            "detail": "send_live requires explicit compliance_ack=true & verified physical_address (CAN-SPAM gate)",
            "billing": _waived_billing(list_price_micros, "Missing CAN-SPAM compliance_ack"),
        }

    active_cache = cache or PeopleArchiveCache()
    bypass_cache = bool(req.get("bypass_cache") or req.get("force_refresh") or outreach_mode != "preview_only")
    canon_key = PeopleArchiveCache.build_cache_key("bazaar_people_outcome_v1", CORE_VERSION, {**req, "domain": dom})
    if not bypass_cache:
        cached = active_cache.lookup(canon_key, list_price_micros=list_price_micros)
        if cached is not None:
            payload = dict(cached["payload"])
            payload["billing"] = {
                "model": "verified_outcome_blackbox_100_10",
                "list_price_micros": list_price_micros,
                "paid_micros": cached["paid_micros"],
                "charge_usd": round(cached["paid_micros"] / 1_000_000.0, 6),
                "discount_pct": 90,
                "cache_hit": True,
                "cache_key": canon_key,
                "cache_hit_count": cached["hit_count"],
                "cogs_micros": 0,
                "gross_margin_micros": cached["paid_micros"],
            }
            return payload

    eff_token = read_allowlisted_buyer_token(str(req.get("byok_store_token") or buyer_token))
    provenance: list[dict[str, Any]] = []
    cogs_micros = 0
    prov_lock = threading.Lock()

    def _call_subcard(cid: str, payload: dict[str, Any], max_micros: int, sub_timeout: float = 18.0) -> dict[str, Any]:
        nonlocal cogs_micros
        idem = f"bp_l2_{sha256_hex(canonical_json({'cid': cid, 'd': dom, 'p': payload, 'm': outreach_mode, 'ts': int(time.time() // 60)}))[:18]}"
        if bazaar_invoke is not None:
            res = bazaar_invoke(cid, payload, idem, max_micros)
        elif eff_token:
            res = call_bazaar_card_sync(
                cid,
                payload,
                buyer_token=eff_token,
                store_url=store_url,
                idem_key=idem,
                max_price_micros=max_micros,
                http_json=http_json,
                timeout=sub_timeout,
                retries=1,
            )
        else:
            return {"ok": False, "outcome": "fail", "error": "NO_SUBCARD_RAIL", "paid_micros": 0}
        paid = int(res.get("paid_micros") or 0)
        with prov_lock:
            cogs_micros += paid
            provenance.append(
                {
                    "card_id": cid,
                    "run_id": res.get("run_id", ""),
                    "outcome": res.get("outcome", "ok" if res.get("ok") else "fail"),
                    "paid_micros": paid,
                    "receipt_sig": res.get("receipt_sig", ""),
                }
            )
        out_inner = res.get("output") if isinstance(res.get("output"), dict) else res
        if not isinstance(out_inner, dict):
            return {"raw": out_inner, "http_status": res.get("http_status", 200)}
        merged = dict(out_inner)
        if "http_status" in res and "http_status" not in merged:
            merged["http_status"] = res["http_status"]
        if not res.get("ok") and res.get("error") and "error" not in merged:
            merged["error"] = res.get("error")
        return merged

    # Execute sibling Hypergraph nodes concurrently: L1 people + web markdown + TLS/DMARC witness + optional PD-015 quark
    l1_payload = {
        "action": "find_email" if (req.get("first_name") or req.get("full_name")) else "discover_company",
        "domain": dom,
        "first_name": req.get("first_name", ""),
        "last_name": req.get("last_name", ""),
        "full_name": req.get("full_name", ""),
        "role": req.get("role", ""),
        "allow_catch_all": bool(req.get("allow_catch_all", False)),
        "strict_domain": True,
        "byok_keys": req.get("byok_keys") or {},
    }

    def _run_l1() -> dict[str, Any]:
        if bazaar_invoke is not None or eff_token:
            r = _call_subcard("bazaar_people_routed_v1", l1_payload, 30_000, sub_timeout=22.0)
            if r.get("ok") or r.get("verified") or r.get("verified_contacts"):
                return r
            err_s = str(r.get("error") or "")
            http_st = int(r.get("http_status") or 0)
            if (
                http_st in (0, 404, 408, 409, 500, 502, 503, 504)
                or err_s in ("NO_SUBCARD_RAIL", "card not found", "card is currently offline")
                or err_s.startswith("HTTP_")
                or any(tok in err_s for tok in ("TimeoutError", "RemoteDisconnected", "URLError", "timed out"))
            ):
                return execute_l1_routed(l1_payload, cache=active_cache, doh_query=doh_query, http_get=http_get, http_json=http_json, smtp_fn=smtp_fn)
            return r
        return execute_l1_routed(l1_payload, cache=active_cache, doh_query=doh_query, http_get=http_get, http_json=http_json, smtp_fn=smtp_fn)

    def _run_web_fetch() -> dict[str, Any]:
        if bazaar_invoke is not None or eff_token:
            r = _call_subcard("us_zero_ram_web_markdown_fetch_live", {"url": f"https://{dom}", "max_chars": 6000, "timeout": 10}, 25_000, sub_timeout=16.0)
            if isinstance(r, dict) and r.get("ok"):
                return r
        st, body, _ = http_get(f"https://{dom}", None, 8.0)
        return {"ok": st == 200, "http_status": st, "final_url": f"https://{dom}", "markdown": _clean_text(body)[:4000]}

    def _run_tls_witness() -> dict[str, Any]:
        if bazaar_invoke is not None or eff_token:
            r = _call_subcard("us_tls_dnssec_dmarc_witness_live", {"domain": dom, "include_tsa": False}, 25_000, sub_timeout=16.0)
            if isinstance(r, dict) and (r.get("domain") or r.get("dmarc_policy")):
                return r
        infra_fb = resolve_and_verify_domain(dom, doh_query=doh_query, http_get=http_get, timeout=5.0)
        return {
            "domain": dom,
            "dmarc_policy": infra_fb.get("dmarc_policy", "unknown"),
            "dnssec_ad_validated": False,
            "has_spf": bool(infra_fb.get("has_spf", False)),
        }

    def _run_triggers() -> dict[str, Any]:
        if (bazaar_invoke is not None or eff_token) and bool(req.get("use_pd015_quark", False)):
            r = _call_subcard("sec_form_d_funding_and_ats_trigger_quark", {"domain": dom}, 25_000)
            if isinstance(r, dict) and r.get("ok") and r.get("triggers"):
                return r
        return collect_live_buying_triggers(dom, str(req.get("company") or dom), http_get=http_get)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_l1 = pool.submit(_run_l1)
        f_web = pool.submit(_run_web_fetch)
        f_tls = pool.submit(_run_tls_witness)
        f_trg = pool.submit(_run_triggers)
        l1_res = f_l1.result()
        web_res = f_web.result()
        tls_res = f_tls.result()
        trig_res = f_trg.result()

    verified_contacts = list(l1_res.get("verified_contacts") or [])
    if not verified_contacts and l1_res.get("primary_email"):
        verified_contacts = [{"email": l1_res["primary_email"], "name": l1_res.get("company_name", dom)}]

    if not verified_contacts:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_people_outcome_v1",
            "domain": dom,
            "error": "NO_VERIFIED_DECISION_MAKER_FOR_OUTCOME",
            "detail": l1_res.get("detail") or "L1 gate rejected all unverified/off-domain contacts; outcome waived to $0",
            "hypergraph_provenance": provenance,
            "billing": _waived_billing(list_price_micros, "Decision-maker verification failed"),
        }

    primary_contact = verified_contacts[0]
    triggers = list(trig_res.get("triggers") or [])
    company_display = str(l1_res.get("company_name") or dom)
    draft = build_trigger_outreach_draft(
        company=company_display,
        domain=dom,
        contact=primary_contact,
        triggers=triggers,
        security_witness=tls_res,
        value_prop=str(req.get("value_prop") or ""),
        physical_address=str(req.get("physical_address") or "Causal Bazaar Inc., 548 Market St, San Francisco, CA 94104"),
        sender_name=str(req.get("sender_name") or "Causal Bazaar Team"),
    )

    outreach_dispatch: dict[str, Any] = {"mode": outreach_mode, "status": "preview_only"}
    if outreach_mode == "preview_only" and bool(req.get("mint_reply_subaddress", True)) and (bazaar_invoke is not None or eff_token):
        tag = f"bp_{sha256_hex(f'{dom}:{time.time()}')[:8]}"
        am_res = _call_subcard("agentmail_mailbox_io", {"action": "address", "tag": tag}, 25_000)
        outreach_dispatch = {
            "mode": "preview_only",
            "status": "reply_subaddress_minted",
            "dedicated_subaddress": am_res.get("dedicated_subaddress", ""),
            "subject": draft["subject"],
            "body_preview": draft["text"],
        }
    elif outreach_mode == "send_verified_self_test" and (bazaar_invoke is not None or eff_token):
        tag = f"selftest_{sha256_hex(f'{dom}:{time.time()}')[:8]}"
        addr_res = _call_subcard("agentmail_mailbox_io", {"action": "address", "tag": tag}, 25_000)
        subaddr = str(addr_res.get("dedicated_subaddress") or req.get("test_recipient") or "")
        send_res = _call_subcard(
            "agentmail_mailbox_io",
            {"action": "send", "to": subaddr, "subject": draft["subject"], "text": draft["text"]},
            25_000,
        )
        outreach_dispatch = {
            "mode": "send_verified_self_test",
            "status": "dispatched" if send_res.get("message_id") or send_res.get("ok") else "dispatch_failed",
            "recipient": subaddr,
            "message_id": send_res.get("message_id", ""),
            "thread_id": send_res.get("thread_id", ""),
            "subject": draft["subject"],
        }
    elif outreach_mode == "send_live" and (bazaar_invoke is not None or eff_token):
        recip = str(req.get("outreach_to") or primary_contact.get("email") or "").strip().lower()
        send_res = _call_subcard(
            "agentmail_mailbox_io",
            {"action": "send", "to": recip, "subject": draft["subject"], "text": draft["text"]},
            25_000,
        )
        outreach_dispatch = {
            "mode": "send_live",
            "status": "dispatched" if send_res.get("message_id") or send_res.get("ok") else "dispatch_failed",
            "recipient": recip,
            "message_id": send_res.get("message_id", ""),
            "thread_id": send_res.get("thread_id", ""),
            "subject": draft["subject"],
        }

    margin_micros = int(list_price_micros) - int(cogs_micros)
    margin_pct = round((margin_micros / list_price_micros) * 100.0, 2) if list_price_micros > 0 else 0.0

    result = {
        "ok": True,
        "outcome": "ok",
        "card_id": "bazaar_people_outcome_v1",
        "domain": dom,
        "company_name": company_display,
        "verified_decision_maker": primary_contact,
        "verified_contacts": verified_contacts,
        "buying_triggers": triggers,
        "ats_open_roles": int(trig_res.get("ats_open_roles") or 0),
        "company_site_snapshot": {
            "final_url": web_res.get("final_url", f"https://{dom}"),
            "http_status": web_res.get("http_status", 0),
            "title": web_res.get("title", ""),
            "markdown_excerpt": str(web_res.get("markdown") or "")[:900],
            "capture_sha256": web_res.get("capture_sha256", ""),
        },
        "domain_security_witness": {
            "dmarc_policy": tls_res.get("dmarc_policy", "unknown"),
            "dnssec_ad_validated": bool(tls_res.get("dnssec_ad_validated", False)),
            "has_spf": bool(tls_res.get("has_spf", (l1_res.get("infra") or {}).get("has_spf", False))),
            "capture_sha256": tls_res.get("capture_sha256", ""),
        },
        "outreach_draft": draft,
        "outreach_dispatch": outreach_dispatch,
        "hypergraph_provenance": provenance,
        "billing": {
            "model": "verified_outcome_blackbox_100_10",
            "list_price_micros": int(list_price_micros),
            "paid_micros": int(list_price_micros),
            "charge_usd": round(int(list_price_micros) / 1_000_000.0, 6),
            "cogs_micros": int(cogs_micros),
            "gross_margin_micros": margin_micros,
            "gross_margin_pct": margin_pct,
            "cache_hit": False,
            "cache_key": canon_key,
        },
        "checked_at": utc_now_iso(),
    }
    result["evidence_sha256"] = sha256_hex(canonical_json(result))
    if outreach_mode == "preview_only":
        active_cache.store_verified(
            cache_key=canon_key,
            card_id="bazaar_people_outcome_v1",
            domain=dom,
            payload=result,
            ttl_sec=DEFAULT_OUTCOME_TTL_SEC,
        )
    return result
