"""PD-014 Sovereign Molecule Causal Hand: Multi-Engine AI Visibility & Crawler Readiness Probe (GEO/SEO).

Card ID: ai_visibility_citation_gap_molecule
Hand ID: hand_pd014_ai_visibility_v1
Layer:   L1_meta_routed (curated) | Parent Meta: bazaar-seo-geo-dominator
Price:   $0.0080/call (8,000 micros, >12x cheaper than DataForSEO $0.103/call)
         ArchiveCache hit: $0.0008/call (800 micros, 10% repeat pricing, >128x cheaper)
         WAF/Cloudflare/Empty/Unreachable: $0.0000/call (fail-closed verified-only billing)

Pure Python 3.12+ standard library. Zero local Chrome RAM (0 MB).
Composes sibling live node `us_zero_ram_web_markdown_fetch_live` via RackNerd
`bazaar-hand-runner` loopback (with pure-stdlib zero-RAM fallback when offline).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import gzip
import hashlib
import html
from html.parser import HTMLParser
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

SCHEMA_VERSION = "pd014_ai_visibility.v1"
CARD_ID = "ai_visibility_citation_gap_molecule"
HAND_ID = "hand_pd014_ai_visibility_v1"
SIBLING_MARKDOWN_CARD_ID = "us_zero_ram_web_markdown_fetch_live"

LIST_PRICE_MICROS = 8_000          # $0.0080 (100% fresh live capture)
CACHE_HIT_PRICE_MICROS = 800       # $0.0008 (10% ArchiveCache repeat price)
DATAFORSEO_BASELINE_USD = 0.103    # DataForSEO AI visibility benchmark price/call
DEFAULT_CACHE_TTL_SEC = 86_400     # 24h default ArchiveCache TTL
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604_800        # 7d max TTL

PRIMARY_AI_BOTS: Tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
)
EXTENDED_AI_BOTS: Tuple[str, ...] = (
    "Applebot-Extended",
    "CCBot",
    "Bytespider",
)
ALL_AI_BOTS: Tuple[str, ...] = PRIMARY_AI_BOTS + EXTENDED_AI_BOTS

_HOST_RE = re.compile(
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
    ".example",
    ".invalid",
    ".test",
)
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_USER_AGENT = (
    "Mozilla/5.0 (compatible; CausalBazaar-AIVisibilityProbe/1.0; "
    "+https://bazaar.fastmesh.dev/card/ai_visibility_citation_gap_molecule)"
)
_MAX_RAW_BYTES = 1_500_000
_MAX_ROBOTS_BYTES = 512_000
_MAX_LLMS_BYTES = 512_000
_MAX_REDIRECTS = 4
_MAX_QUERIES = 5
_MAX_COMPETITORS = 5
_MAX_QUERY_LEN = 120

_ALLOWED_INPUT_KEYS = frozenset(
    {
        "domain",
        "queries",
        "competitors",
        "force_live",
        "cache_ttl_sec",
        "timeout_sec",
        "use_runner_markdown",
    }
)

_WAF_CHALLENGE_STATUSES = frozenset(
    {401, 403, 406, 429, 451, 503, 520, 521, 522, 523, 524, 525, 526, 529, 530}
)
_WAF_BODY_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare_just_a_moment", re.compile(r"<title>\s*Just a moment\.\.\.\s*</title>", re.I)),
    ("cloudflare_challenge_platform", re.compile(r"/cdn-cgi/challenge-platform/", re.I)),
    ("cloudflare_chl_opt", re.compile(r"window\._cf_chl_opt\b|cf-browser-verification", re.I)),
    ("cloudflare_attention_required", re.compile(r"Attention Required!\s*\|\s*Cloudflare", re.I)),
    ("cloudflare_ray_block", re.compile(r"Sorry, you have been blocked.*Cloudflare Ray ID", re.I | re.S)),
    ("enable_js_cookies_challenge", re.compile(r"Enable JavaScript and cookies to continue", re.I)),
    ("checking_connection_security", re.compile(r"Checking if the site connection is secure", re.I)),
    ("perimeterx_captcha", re.compile(r"px-captcha|PerimeterX|Press & Hold to confirm you are a human", re.I)),
    ("datadome_captcha", re.compile(r"geo\.captcha-delivery\.com|datadome", re.I)),
    ("imperva_incapsula", re.compile(r"_Incapsula_Resource|Incapsula incident ID", re.I)),
    ("akamai_access_denied", re.compile(r"<title>\s*Access Denied\s*</title>.*edgesuite|Reference #[0-9a-f.]+", re.I | re.S)),
    ("generic_human_verify", re.compile(r"Please verify you are a human|Verify you are human|Checking your browser before accessing", re.I)),
)

_CACHE_LOCK = threading.Lock()
def _resolve_default_cache_path() -> Path:
    env_p = os.environ.get("PD014_ARCHIVE_CACHE_DB", "").strip()
    if env_p:
        return Path(env_p)
    local_state = Path(__file__).resolve().parent / ".state"
    try:
        local_state.mkdir(parents=True, exist_ok=True)
        if os.access(local_state, os.W_OK):
            return local_state / "pd014_archive_cache.sqlite3"
    except Exception:
        pass
    return Path(tempfile.gettempdir()) / "pd014_archive_cache.sqlite3"


def _set_compact_thread_stack() -> None:
    """Use 512 KiB thread stacks (vs 8 MiB Linux glibc default) to stay far under RLIMIT_AS."""
    try:
        cur = threading.stack_size()
        if cur == 0 or cur > 512 * 1024:
            threading.stack_size(512 * 1024)
    except Exception:
        pass
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fail(
    domain: str,
    error: str,
    detail: str,
    *,
    http_status: int = 0,
    waf_signals: Sequence[str] = (),
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "outcome": "fail",
        "billable": False,
        "charged_micros": 0,
        "paid_micros": 0,
        "domain": domain,
        "error": error,
        "detail": detail[:500],
        "http_status": int(http_status),
        "waf_signals": list(waf_signals),
        "verified_at_utc": utc_now_iso(),
    }
    if extra:
        payload.update(extra)
    payload["evidence_sha256"] = _canonical_sha256(payload)
    return payload


def _is_global_public_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def normalize_public_domain(raw: Any) -> str:
    """Normalize a domain or URL string into a lowercase public hostname."""
    if not isinstance(raw, str):
        raise ValueError("domain must be a non-empty string")
    text = raw.strip()
    if not text or len(text) > 2048:
        raise ValueError("domain must be 1..2048 characters")
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ValueError(f"disallowed scheme: {scheme!r}")
        if parsed.username or parsed.password:
            raise ValueError("credentials in URL are rejected")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid port: {exc}") from exc
        if port not in _ALLOWED_PORTS:
            raise ValueError(f"disallowed port: {port}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        # Strip path/query/fragment if caller omitted scheme
        host_part = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host_part:
            raise ValueError("credentials in host are rejected")
        if ":" in host_part:
            h_only, p_str = host_part.rsplit(":", 1)
            if p_str not in ("80", "443"):
                raise ValueError(f"disallowed port: {p_str!r}")
            host_part = h_only
        host = host_part.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise ValueError(f"invalid hostname: {host!r}")
    # Normalize leading www. when apex has a TLD (e.g. www.stripe.com -> stripe.com)
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES) or not _HOST_RE.match(host):
        raise ValueError(f"disallowed or invalid public domain: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValueError("direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise
    return host


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Tuple[str, str, List[str]]:
    """Validate URL scheme/port/host and assert all DNS A/AAAA answers are globally routable."""
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be a non-empty string <= 2048 chars")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("embedded URL credentials are rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"disallowed URL port: {port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES) or not _HOST_RE.match(host):
        raise ValueError(f"disallowed target hostname: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValueError("direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, port or (443 if scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"no public IP records found for {host}")

    global_ips: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if not _is_global_public_ip(ip_str):
            raise ValueError(f"non-public resolved IP blocked for SSRF protection: {ip_str}")
        if ip_str not in global_ips:
            global_ips.append(ip_str)

    normalized = urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return normalized, host, global_ips[:8]


def _safe_http_fetch(
    url: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = _MAX_RAW_BYTES,
    headers: Optional[Dict[str, str]] = None,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Dict[str, Any]:
    """SSRF-hardened HTTP GET with manual per-hop redirect validation and zero leaked handles."""
    hop_count = 0
    current_url = url
    visited_ips: List[str] = []

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    t0 = time.monotonic()

    req_headers = {
        "User-Agent": _USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml,application/json,text/plain;q=0.9,*/*;q=0.5",
        "Accept-Encoding": "gzip",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        req_headers.update(headers)

    while True:
        norm_url, _host, ips = validate_public_url(current_url, dns_resolver=dns_resolver)
        visited_ips = ips
        req = urllib.request.Request(norm_url, headers=req_headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes + 1)
                truncated = len(raw) > max_bytes
                if truncated:
                    raw = raw[:max_bytes]
                ce = str(resp.headers.get("Content-Encoding") or "").lower()
                if "gzip" in ce and raw[:2] == b"\x1f\x8b":
                    try:
                        raw = gzip.decompress(raw)[:max_bytes]
                    except Exception:
                        pass
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return {
                    "ok": True,
                    "status": int(resp.status),
                    "final_url": norm_url,
                    "headers": hdrs,
                    "content_type": hdrs.get("content-type", ""),
                    "raw_bytes": raw,
                    "truncated": truncated,
                    "redirects": hop_count,
                    "resolved_ips": visited_ips,
                    "fetch_ms": int((time.monotonic() - t0) * 1000),
                }
        except urllib.error.HTTPError as exc:
            try:
                status_code = int(exc.code)
                hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                if status_code in (301, 302, 303, 307, 308):
                    loc = hdrs.get("location", "")
                    if not loc:
                        return {
                            "ok": False,
                            "status": status_code,
                            "final_url": norm_url,
                            "headers": hdrs,
                            "content_type": hdrs.get("content-type", ""),
                            "raw_bytes": b"",
                            "error": f"redirect_{status_code}_missing_location",
                            "redirects": hop_count,
                            "resolved_ips": visited_ips,
                            "fetch_ms": int((time.monotonic() - t0) * 1000),
                        }
                    hop_count += 1
                    if hop_count > _MAX_REDIRECTS:
                        return {
                            "ok": False,
                            "status": status_code,
                            "final_url": norm_url,
                            "headers": hdrs,
                            "content_type": hdrs.get("content-type", ""),
                            "raw_bytes": b"",
                            "error": f"too_many_redirects_{hop_count}",
                            "redirects": hop_count,
                            "resolved_ips": visited_ips,
                            "fetch_ms": int((time.monotonic() - t0) * 1000),
                        }
                    current_url = urllib.parse.urljoin(norm_url, loc)
                    continue
                raw_err = exc.read(65_536) if exc.fp is not None else b""
                ce = hdrs.get("content-encoding", "").lower()
                if "gzip" in ce and raw_err[:2] == b"\x1f\x8b":
                    try:
                        raw_err = gzip.decompress(raw_err)[:65_536]
                    except Exception:
                        pass
                return {
                    "ok": False,
                    "status": status_code,
                    "final_url": norm_url,
                    "headers": hdrs,
                    "content_type": hdrs.get("content-type", ""),
                    "raw_bytes": raw_err,
                    "truncated": False,
                    "redirects": hop_count,
                    "resolved_ips": visited_ips,
                    "fetch_ms": int((time.monotonic() - t0) * 1000),
                    "error": f"http_{status_code}",
                }
            finally:
                exc.close()
        except Exception as exc:
            return {
                "ok": False,
                "status": 0,
                "final_url": norm_url,
                "headers": {},
                "content_type": "",
                "raw_bytes": b"",
                "truncated": False,
                "redirects": hop_count,
                "resolved_ips": visited_ips,
                "fetch_ms": int((time.monotonic() - t0) * 1000),
                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
            }


# ---------------------------------------------------------------------------
# Pillar A: RFC 9309 robots.txt AI Crawler Matrix Parser
# ---------------------------------------------------------------------------


def _robots_pattern_matches(pattern: str, path: str) -> bool:
    if pattern == "":
        return False
    end_anchor = pattern.endswith("$")
    core = pattern[:-1] if end_anchor else pattern
    parts = [re.escape(seg) for seg in core.split("*")]
    regex_str = "^" + ".*".join(parts) + ("$" if end_anchor else "")
    return re.match(regex_str, path) is not None


def parse_robots_txt(robots_text: str) -> Dict[str, Any]:
    """Parse robots.txt into RFC 9309 groups, sitemaps, and evaluate AI bots."""
    groups: List[Dict[str, Any]] = []
    sitemaps: List[str] = []
    current_agents: List[str] = []
    current_rules: List[Tuple[str, str]] = []
    current_delay: Optional[float] = None
    seen_rule = False

    def _flush() -> None:
        nonlocal current_agents, current_rules, current_delay, seen_rule
        if current_agents:
            groups.append(
                {
                    "agents": [a.lower() for a in current_agents],
                    "rules": list(current_rules),
                    "crawl_delay": current_delay,
                }
            )
        current_agents = []
        current_rules = []
        current_delay = None
        seen_rule = False

    clean_text = robots_text.lstrip("\ufeff")
    for raw_line in clean_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            if seen_rule:
                _flush()
            continue
        if ":" not in line:
            continue
        field, value = line.split(":", 1)
        key = field.strip().lower()
        val = value.strip()
        if key == "user-agent":
            if seen_rule:
                _flush()
            if val:
                current_agents.append(val)
        elif key in ("disallow", "allow"):
            seen_rule = True
            current_rules.append((key, val))
        elif key == "crawl-delay":
            seen_rule = True
            try:
                current_delay = float(val)
            except ValueError:
                pass
        elif key == "sitemap":
            if val and val not in sitemaps and len(sitemaps) < 20:
                sitemaps.append(val)
    _flush()

    def _eval_bot(bot_name: str, test_path: str = "/") -> Dict[str, Any]:
        bot_low = bot_name.lower()
        specific_groups = [g for g in groups if any(a != "*" and (a == bot_low or bot_low.startswith(a)) for a in g["agents"])]
        if specific_groups:
            matched_groups = specific_groups
            rule_source = "specific_agent"
        else:
            wildcard_groups = [g for g in groups if "*" in g["agents"]]
            matched_groups = wildcard_groups
            rule_source = "wildcard" if wildcard_groups else "implicit_allow"

        allow_paths: List[str] = []
        disallow_paths: List[str] = []
        crawl_delay: Optional[float] = None
        best_match: Optional[Tuple[int, int, str, str]] = None  # (pattern_len, allow_priority, directive, pattern)

        for grp in matched_groups:
            if grp["crawl_delay"] is not None and crawl_delay is None:
                crawl_delay = grp["crawl_delay"]
            for directive, pattern in grp["rules"]:
                if directive == "allow" and pattern:
                    if pattern not in allow_paths and len(allow_paths) < 20:
                        allow_paths.append(pattern)
                elif directive == "disallow" and pattern:
                    if pattern not in disallow_paths and len(disallow_paths) < 20:
                        disallow_paths.append(pattern)
                if directive == "disallow" and pattern == "":
                    # RFC 9309: empty Disallow means allow all
                    continue
                if _robots_pattern_matches(pattern, test_path):
                    prio = 1 if directive == "allow" else 0
                    cand = (len(pattern), prio, directive, pattern)
                    if best_match is None or (cand[0], cand[1]) > (best_match[0], best_match[1]):
                        best_match = cand

        if best_match is None:
            allowed = True
            matched_rule = "implicit_allow"
        else:
            allowed = best_match[2] == "allow"
            matched_rule = f"{best_match[2].title()}: {best_match[3]}"

        return {
            "allowed": allowed,
            "root_blocked": not allowed,
            "rule_source": rule_source,
            "matched_rule": matched_rule,
            "crawl_delay": crawl_delay,
            "disallow_paths": disallow_paths[:10],
            "allow_paths": allow_paths[:10],
        }

    matrix = {bot: _eval_bot(bot, "/") for bot in ALL_AI_BOTS}
    return {"matrix": matrix, "sitemaps": sitemaps, "groups_count": len(groups)}


def _is_html_soft_404(content_type: str, text: str) -> bool:
    ct = (content_type or "").lower()
    head = text.lstrip()[:600].lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    if head.startswith(("<!doctype html", "<html", "<head", "<body")):
        return True
    if "</html>" in text[-1000:].lower() and ("<script" in text.lower() or "<div" in text.lower()):
        return True
    return False


# ---------------------------------------------------------------------------
# Pillar B: /llms.txt & /llms-full.txt Quality Evaluator
# ---------------------------------------------------------------------------


def evaluate_llms_txt(
    llms_resp: Dict[str, Any],
    llms_full_resp: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate /llms.txt & /llms-full.txt with strict anti-soft-404 HTML guard."""
    def _inspect_one(resp: Dict[str, Any]) -> Dict[str, Any]:
        status = int(resp.get("status") or 0)
        raw = resp.get("raw_bytes") or b""
        ct = str(resp.get("content_type") or "")
        text = raw.decode("utf-8", errors="replace")
        if status != 200:
            return {
                "exists": False,
                "http_status": status,
                "url": str(resp.get("final_url") or ""),
                "soft_404": False,
                "bytes": len(raw),
                "word_count": 0,
                "sha256": "",
                "text": "",
            }
        if _is_html_soft_404(ct, text):
            return {
                "exists": False,
                "http_status": status,
                "url": str(resp.get("final_url") or ""),
                "soft_404": True,
                "reason": "html_soft_404_rejected",
                "bytes": len(raw),
                "word_count": 0,
                "sha256": "",
                "text": "",
            }
        stripped = text.strip()
        if len(stripped) < 20:
            return {
                "exists": False,
                "http_status": status,
                "url": str(resp.get("final_url") or ""),
                "soft_404": False,
                "reason": "empty_or_trivial_body",
                "bytes": len(raw),
                "word_count": len(stripped.split()),
                "sha256": _sha256_bytes(raw),
                "text": "",
            }
        return {
            "exists": True,
            "http_status": status,
            "url": str(resp.get("final_url") or ""),
            "soft_404": False,
            "bytes": len(raw),
            "word_count": len(stripped.split()),
            "line_count": len(stripped.splitlines()),
            "sha256": _sha256_bytes(raw),
            "text": stripped,
        }

    main = _inspect_one(llms_resp)
    full = _inspect_one(llms_full_resp)

    has_h1 = False
    has_blockquote = False
    has_h2_sections = False
    md_links_count = 0
    quality_score = 0

    if main["exists"]:
        t = main["text"]
        has_h1 = bool(re.search(r"(?m)^#\s+\S+", t))
        has_blockquote = bool(re.search(r"(?m)^>\s+\S+", t))
        has_h2_sections = bool(re.search(r"(?m)^##\s+\S+", t))
        md_links_count = len(re.findall(r"\[[^\]]+\]\(https?://[^)\s]+\)", t))

        quality_score += 25
        if has_h1:
            quality_score += 15
        if has_blockquote:
            quality_score += 15
        if has_h2_sections:
            quality_score += 15
        if md_links_count >= 3:
            quality_score += 15
        elif md_links_count >= 1:
            quality_score += 8

    if full["exists"] and full["bytes"] >= 200:
        quality_score += 15

    return {
        "llms_txt_exists": main["exists"],
        "llms_txt_http_status": main["http_status"],
        "llms_txt_url": main["url"],
        "llms_txt_soft_404": main["soft_404"],
        "llms_txt_bytes": main["bytes"],
        "llms_txt_word_count": main["word_count"],
        "llms_txt_sha256": main["sha256"],
        "has_h1_title": has_h1,
        "has_blockquote_summary": has_blockquote,
        "has_h2_sections": has_h2_sections,
        "markdown_links_count": md_links_count,
        "llms_full_txt_exists": full["exists"],
        "llms_full_txt_http_status": full["http_status"],
        "llms_full_txt_url": full["url"],
        "llms_full_txt_soft_404": full["soft_404"],
        "llms_full_txt_bytes": full["bytes"],
        "llms_full_txt_word_count": full["word_count"],
        "llms_full_txt_sha256": full["sha256"],
        "quality_score": min(100, quality_score),
    }


# ---------------------------------------------------------------------------
# Pillar C: Single-Pass HTML Structure, JSON-LD, Zero-RAM Markdown & WAF Gate
# ---------------------------------------------------------------------------


class _PageStructureParser(HTMLParser):
    """Zero-RAM single-pass HTML parser extracting JSON-LD, meta, headings, visible text & clean markdown."""

    _SKIP_VISIBLE = frozenset({"script", "style", "noscript", "svg", "iframe", "template", "object", "embed"})
    _HEADING_TAGS = {"h1": "# ", "h2": "## ", "h3": "### ", "h4": "#### ", "h5": "##### ", "h6": "###### "}

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._in_jsonld = False
        self._jsonld_buf: List[str] = []
        self._in_heading: Optional[str] = None
        self._heading_buf: List[str] = []
        self._link_href: Optional[str] = None
        self._link_text: List[str] = []

        self.title_parts: List[str] = []
        self.meta_description = ""
        self.meta_robots: List[str] = []
        self.canonical_url = ""
        self.jsonld_raw_blocks: List[str] = []
        self.headings: List[str] = []
        self.visible_chunks: List[str] = []
        self.md_chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            stype = amap.get("type", "").split(";", 1)[0].strip().lower()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_buf = []
            self._skip_depth += 1
            return
        if t in self._SKIP_VISIBLE:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
        elif t == "meta":
            name = amap.get("name", "").strip().lower()
            content = amap.get("content", "").strip()
            if name == "description" and content and not self.meta_description:
                self.meta_description = content[:500]
            elif name in ("robots", "googlebot", "gptbot", "claudebot", "perplexitybot") and content:
                self.meta_robots.append(f"{name}:{content[:120]}")
        elif t == "link":
            rel = amap.get("rel", "").strip().lower()
            href = amap.get("href", "").strip()
            if rel == "canonical" and href and not self.canonical_url:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href)[:500]
        elif t in self._HEADING_TAGS:
            self._in_heading = t
            self._heading_buf = []
            self.md_chunks.append(f"\n\n{self._HEADING_TAGS[t]}")
        elif t in ("p", "div", "section", "article", "tr", "main", "header", "footer"):
            self.visible_chunks.append(" ")
            self.md_chunks.append("\n\n")
        elif t == "br":
            self.visible_chunks.append(" ")
            self.md_chunks.append("\n")
        elif t == "li":
            self.visible_chunks.append(" ")
            self.md_chunks.append("\n- ")
        elif t == "a":
            href = amap.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "mailto:", "#")):
                self._link_href = urllib.parse.urljoin(self.base_url, href)
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            if self._in_jsonld:
                blob = "".join(self._jsonld_buf).strip()
                if blob:
                    self.jsonld_raw_blocks.append(blob)
                self._in_jsonld = False
                self._jsonld_buf = []
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if t in self._SKIP_VISIBLE:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
        elif t in self._HEADING_TAGS:
            if self._in_heading == t:
                htxt = " ".join("".join(self._heading_buf).split()).strip()
                if htxt and len(self.headings) < 40:
                    self.headings.append(htxt[:180])
                self._in_heading = None
                self._heading_buf = []
            self.md_chunks.append("\n")
        elif t == "a" and self._link_href is not None:
            label = " ".join("".join(self._link_text).split()).strip()
            if label:
                self.visible_chunks.append(f" {label} ")
                self.md_chunks.append(f"[{label}]({self._link_href})")
            self._link_href = None
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._in_heading is not None:
            self._heading_buf.append(data)
        if self._link_href is not None:
            self._link_text.append(data)
            return
        cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
        if cleaned:
            self.visible_chunks.append(cleaned)
            self.md_chunks.append(cleaned)

    def render(self) -> Dict[str, Any]:
        title = " ".join("".join(self.title_parts).split()).strip()[:300]
        visible = " ".join(html.unescape("".join(self.visible_chunks)).split()).strip()
        raw_md = html.unescape("".join(self.md_chunks))
        collapsed: List[str] = []
        blank_run = 0
        for ln in (line.rstrip() for line in raw_md.splitlines()):
            if not ln.strip():
                blank_run += 1
                if blank_run <= 1:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(ln)
        md = "\n".join(collapsed).strip()
        return {
            "title": title,
            "meta_description": self.meta_description,
            "meta_robots": self.meta_robots,
            "canonical_url": self.canonical_url,
            "headings": self.headings,
            "jsonld_raw_blocks": self.jsonld_raw_blocks,
            "visible_text": visible,
            "markdown": md,
        }


def detect_waf_or_block(resp: Dict[str, Any], html_text: str) -> List[str]:
    """Detect Cloudflare/Akamai/PerimeterX/DataDome/Imperva/WAF blocks including fake-200 challenges."""
    signals: List[str] = []
    status = int(resp.get("status") or 0)
    hdrs = {k.lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    server = hdrs.get("server", "").lower()

    if hdrs.get("cf-mitigated", "").lower() == "challenge":
        signals.append("header:cf-mitigated=challenge")
    if hdrs.get("x-amzn-waf-action", "").lower() in ("challenge", "captcha", "block"):
        signals.append(f"header:x-amzn-waf-action={hdrs.get('x-amzn-waf-action')}")
    if "x-datadome" in hdrs and status in _WAF_CHALLENGE_STATUSES:
        signals.append("header:x-datadome")

    if status in _WAF_CHALLENGE_STATUSES:
        signals.append(f"http_status:{status}")
        if "cloudflare" in server:
            signals.append("server:cloudflare_block")
        elif "akamai" in server:
            signals.append("server:akamai_block")

    sample = html_text[:40_000]
    for sig_name, pat in _WAF_BODY_PATTERNS:
        if pat.search(sample):
            signals.append(f"body:{sig_name}")

    # Short Access Denied page on 200/403
    if len(html_text) < 16_000 and re.search(r"<title>\s*(Access Denied|403 Forbidden|Just a moment|Bot Verification)\s*</title>", sample, re.I):
        if "body:short_block_title" not in signals:
            signals.append("body:short_block_title")

    return signals


def extract_jsonld_audit(raw_blocks: Sequence[str]) -> Tuple[List[str], Dict[str, Any]]:
    """Extract all Schema.org @type values and Rich Results completeness metrics."""
    types_set: set[str] = set()
    same_as_links: List[str] = []
    valid_blocks = 0
    invalid_blocks = 0

    def _clean_type(val: str) -> str:
        s = val.strip()
        for prefix in ("https://schema.org/", "http://schema.org/", "schema:"):
            if s.lower().startswith(prefix):
                s = s[len(prefix):]
        return s.strip()

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if not isinstance(node, dict):
            return
        raw_type = node.get("@type")
        if isinstance(raw_type, str):
            ct = _clean_type(raw_type)
            if ct:
                types_set.add(ct)
        elif isinstance(raw_type, list):
            for item in raw_type:
                if isinstance(item, str):
                    ct = _clean_type(item)
                    if ct:
                        types_set.add(ct)
        same_as = node.get("sameAs")
        if isinstance(same_as, str) and same_as.startswith(("http://", "https://")):
            if same_as not in same_as_links and len(same_as_links) < 15:
                same_as_links.append(same_as[:300])
        elif isinstance(same_as, list):
            for s in same_as:
                if isinstance(s, str) and s.startswith(("http://", "https://")):
                    if s not in same_as_links and len(same_as_links) < 15:
                        same_as_links.append(s[:300])
        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk(v)

    for blob in raw_blocks:
        try:
            parsed = json.loads(blob)
            valid_blocks += 1
            _walk(parsed)
        except Exception:
            invalid_blocks += 1

    types_sorted = sorted(types_set)
    types_low = {t.lower() for t in types_sorted}
    has_org = bool(types_low & {"organization", "corporation", "localbusiness", "onlinebusiness", "person"})
    has_website = bool(types_low & {"website", "webpage", "aboutpage", "collectionpage"})
    has_product = bool(types_low & {"product", "softwareapplication", "webapplication", "service", "offer"})
    has_faq_article = bool(
        types_low & {"faqpage", "howto", "article", "newsarticle", "blogposting", "techarticle", "breadcrumblist"}
    )
    has_same_as = len(same_as_links) > 0

    score = 0
    if valid_blocks > 0:
        score += 25
    if has_org:
        score += 20
    if has_website:
        score += 15
    if has_same_as:
        score += 15
    if has_product:
        score += 15
    if has_faq_article:
        score += 10
    if invalid_blocks > 0:
        score = max(0, score - 10)

    audit = {
        "blocks_found": len(raw_blocks),
        "valid_blocks": valid_blocks,
        "invalid_blocks": invalid_blocks,
        "has_organization_or_brand": has_org,
        "has_website_or_webpage": has_website,
        "has_product_or_software": has_product,
        "has_faq_howto_or_article": has_faq_article,
        "has_same_as_kg_links": has_same_as,
        "same_as_sample": same_as_links[:8],
        "rich_results_score": min(100, score),
    }
    return types_sorted, audit


def _invoke_sibling_markdown_runner(url: str, *, timeout: float = 10.0) -> Optional[Dict[str, Any]]:
    """Invoke sibling live node `us_zero_ram_web_markdown_fetch_live` via RackNerd bazaar-hand-runner loopback."""
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip()
    if not tok:
        for cand in _RUNNER_TOKEN_CANDIDATES:
            if cand and os.path.isfile(cand):
                try:
                    tok = Path(cand).read_text(encoding="utf-8").strip()
                    if tok:
                        break
                except Exception:
                    pass
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{SIBLING_MARKDOWN_CARD_ID}"
    body = json.dumps({"inputs": {"url": url, "max_chars": 16_000, "timeout": min(12, max(4, int(timeout)))}}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            if int(resp.status) != 200:
                return None
            doc = json.loads(resp.read(512_000).decode("utf-8", errors="replace"))
            if isinstance(doc, dict) and doc.get("ok") and isinstance(doc.get("result"), dict):
                res = doc["result"]
                if res.get("ok"):
                    return {
                        "source": f"bazaar_hand_runner:{SIBLING_MARKDOWN_CARD_ID}",
                        "card_id": SIBLING_MARKDOWN_CARD_ID,
                        "runner_cache_hit": bool(doc.get("cache_hit")),
                        "markdown": str(res.get("markdown") or ""),
                        "title": str(res.get("title") or ""),
                        "word_count": int(res.get("word_count") or 0),
                        "capture_sha256": str(res.get("capture_sha256") or ""),
                        "browser_ram_mb": int(res.get("browser_ram_mb") or 0),
                    }
    except Exception:
        return None
    return None


def _tokenize_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]{3,}", text.lower()) if not w.isdigit()}


def compute_markdown_parity(
    *,
    html_bytes: int,
    visible_text: str,
    local_markdown: str,
    headings_count: int,
    title: str,
    meta_description: str,
    sibling_md_result: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare HTML visible content against Clean-Markdown output from sibling zero-RAM node."""
    if sibling_md_result and sibling_md_result.get("markdown"):
        md_text = str(sibling_md_result["markdown"])
        md_source = str(sibling_md_result.get("source") or f"bazaar_hand_runner:{SIBLING_MARKDOWN_CARD_ID}")
        md_capture_sha = str(sibling_md_result.get("capture_sha256") or _sha256_bytes(md_text.encode("utf-8")))
        sibling_used = True
    else:
        md_text = local_markdown[:16_000]
        md_source = "stdlib_zero_ram_extractor"
        md_capture_sha = _sha256_bytes(md_text.encode("utf-8"))
        sibling_used = False

    html_tokens = _tokenize_words(visible_text[:30_000])
    md_tokens = _tokenize_words(md_text[:30_000])
    overlap = len(html_tokens & md_tokens)
    union = len(html_tokens | md_tokens)
    token_retention = round(overlap / max(1, len(html_tokens)), 4) if html_tokens else 0.0
    jaccard = round(overlap / max(1, union), 4) if union else 0.0
    snr = round(len(md_text) / max(1, html_bytes), 4)

    # Semantic fidelity score (0..100)
    fidelity = 0.0
    fidelity += min(50.0, token_retention * 55.0)
    fidelity += min(20.0, jaccard * 25.0)
    if headings_count >= 2:
        fidelity += 10.0
    elif headings_count == 1:
        fidelity += 5.0
    if title:
        fidelity += 10.0
    if meta_description:
        fidelity += 10.0

    return {
        "html_bytes": int(html_bytes),
        "visible_text_chars": len(visible_text),
        "visible_word_count": len(visible_text.split()),
        "markdown_chars": len(md_text),
        "markdown_word_count": len(md_text.split()),
        "headings_count": int(headings_count),
        "token_retention_ratio": token_retention,
        "token_jaccard_ratio": jaccard,
        "signal_to_noise_ratio": snr,
        "semantic_fidelity_score": round(min(100.0, fidelity), 2),
        "markdown_source": md_source,
        "sibling_node_invoked": sibling_used,
        "sibling_card_id": SIBLING_MARKDOWN_CARD_ID,
        "markdown_capture_sha256": md_capture_sha,
        "browser_ram_mb": 0,
    }


# ---------------------------------------------------------------------------
# Pillar D: Live Multi-Engine Public Citation & Competitor Share Engine
# ---------------------------------------------------------------------------


def _brand_from_domain(domain: str) -> str:
    parts = domain.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
        label = parts[-3]
    elif len(parts) >= 2:
        label = parts[-2]
    else:
        label = parts[0]
    return re.sub(r"[-_]+", " ", label).strip() or domain


def _domain_matches_url(domain: str, url: str) -> bool:
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        return host == domain or host.endswith("." + domain)
    except Exception:
        return False


def _domain_mentioned_in_text(domain: str, brand: str, text: str) -> bool:
    low = text.lower()
    if domain in low:
        return True
    if len(brand) >= 4 and re.search(rf"\b{re.escape(brand.lower())}\b", low):
        return True
    return False


def _probe_bing_rss_query(
    query: str,
    entities: Sequence[str],
    *,
    http_fetcher: Callable[..., Dict[str, Any]],
    timeout: float = 8.0,
) -> Dict[str, Any]:
    url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(query)}&format=rss"
    resp = http_fetcher(url, timeout=timeout, max_bytes=262_144)
    status = int(resp.get("status") or 0)
    raw = resp.get("raw_bytes") or b""
    items_out: List[Dict[str, Any]] = []
    entity_hits: Dict[str, List[int]] = {e: [] for e in entities}
    entity_urls: Dict[str, List[str]] = {e: [] for e in entities}
    brands = {e: _brand_from_domain(e) for e in entities}

    if status == 200 and raw:
        try:
            root = ET.fromstring(raw)
            for idx, item in enumerate(root.findall("./channel/item")[:10], start=1):
                title = (item.findtext("title") or "").strip()[:160]
                link = (item.findtext("link") or "").strip()[:400]
                desc = (item.findtext("description") or "").strip()[:260]
                items_out.append({"rank": idx, "title": title, "url": link})
                combined = f"{title} {desc}"
                for ent in entities:
                    if _domain_matches_url(ent, link) or _domain_mentioned_in_text(ent, brands[ent], combined):
                        entity_hits[ent].append(idx)
                        if link and link not in entity_urls[ent] and len(entity_urls[ent]) < 3:
                            entity_urls[ent].append(link)
        except Exception:
            pass

    return {
        "query": query,
        "engine": "bing_rss",
        "http_status": status,
        "ok": status == 200 and len(items_out) > 0,
        "results_count": len(items_out),
        "top_results": items_out[:5],
        "entity_ranks": entity_hits,
        "entity_urls": entity_urls,
        "sha256": _sha256_bytes(raw) if raw else "",
    }


def _build_grounding_requests(domain: str) -> Dict[str, Tuple[str, Optional[Dict[str, str]]]]:
    """Build the 5 free public grounding API requests for an entity."""
    brand = _brand_from_domain(domain)
    gh_headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        gh_headers["Authorization"] = f"Bearer {gh_tok}"
    return {
        "hn": (f"https://hn.algolia.com/api/v1/search?query={urllib.parse.quote_plus(domain)}&hitsPerPage=3", None),
        "wikipedia": (
            f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={urllib.parse.quote_plus(domain)}&format=json&srlimit=3",
            None,
        ),
        "wikidata": (
            f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={urllib.parse.quote_plus(brand)}&language=en&format=json&limit=3",
            None,
        ),
        "stackexchange": (
            f"https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q={urllib.parse.quote_plus(domain)}&site=stackoverflow&pagesize=5",
            None,
        ),
        "github": (
            f"https://api.github.com/search/repositories?q={urllib.parse.quote_plus(domain)}&per_page=3",
            gh_headers,
        ),
    }


def _apply_grounding_response(out: Dict[str, Any], src: str, resp: Dict[str, Any]) -> None:
    """Merge a single grounding HTTP response into an entity grounding record."""
    brand = str(out.get("brand") or "")
    status = int(resp.get("status") or 0)
    raw = resp.get("raw_bytes") or b""
    if status != 200 or not raw:
        out["sources_degraded"].append(f"{src}:http_{status}")
        return
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        out["sources_degraded"].append(f"{src}:bad_json")
        return

    if src == "hn" and isinstance(doc, dict):
        out["hn_hits"] = int(doc.get("nbHits") or 0)
        stories = []
        for h in (doc.get("hits") or [])[:3]:
            if isinstance(h, dict):
                stories.append(
                    {
                        "title": str(h.get("title") or h.get("story_title") or "")[:120],
                        "url": str(h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}")[:240],
                        "points": int(h.get("points") or 0),
                    }
                )
        out["hn_top_stories"] = stories
        out["sources_ok"].append("hn")
    elif src == "wikipedia" and isinstance(doc, dict):
        qinfo = (doc.get("query") or {}).get("searchinfo") or {}
        out["wikipedia_hits"] = int(qinfo.get("totalhits") or 0)
        out["sources_ok"].append("wikipedia")
    elif src == "wikidata" and isinstance(doc, dict):
        hits = doc.get("search") or []
        if isinstance(hits, list) and hits:
            picked = hits[0]
            for cand in hits:
                if str(cand.get("label") or "").strip().lower() == brand.lower():
                    picked = cand
                    break
            out["wikidata_qid"] = str(picked.get("id") or "")
            out["wikidata_label"] = str(picked.get("label") or "")[:80]
        out["sources_ok"].append("wikidata")
    elif src == "stackexchange" and isinstance(doc, dict):
        items = doc.get("items") or []
        out["stackexchange_hits"] = int(doc.get("total") or len(items))
        out["sources_ok"].append("stackexchange")
    elif src == "github" and isinstance(doc, dict):
        out["github_repos"] = int(doc.get("total_count") or 0)
        out["sources_ok"].append("github")


def _new_grounding_record(domain: str) -> Dict[str, Any]:
    return {
        "domain": domain,
        "brand": _brand_from_domain(domain),
        "hn_hits": 0,
        "hn_top_stories": [],
        "wikipedia_hits": 0,
        "wikidata_qid": "",
        "wikidata_label": "",
        "stackexchange_hits": 0,
        "github_repos": 0,
        "sources_ok": [],
        "sources_degraded": [],
    }


def _probe_entity_grounding(
    domain: str,
    *,
    http_fetcher: Callable[..., Dict[str, Any]],
    timeout: float = 7.0,
) -> Dict[str, Any]:
    """Query live free public grounding sources for a single entity without nested thread pools."""
    out = _new_grounding_record(domain)
    for src, (url, hdrs) in _build_grounding_requests(domain).items():
        try:
            resp = http_fetcher(url, timeout=timeout, max_bytes=131_072, headers=hdrs)
            _apply_grounding_response(out, src, resp)
        except Exception:
            out["sources_degraded"].append(src)
    out["sources_ok"].sort()
    out["sources_degraded"].sort()
    return out


def compute_citation_share(
    domain: str,
    competitors: Sequence[str],
    query_results: Sequence[Dict[str, Any]],
    grounding_by_entity: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute auditable citation_share_pct, competitor leaderboard & citation_gaps."""
    entities = [domain] + list(competitors)

    # 1. Organic SERP rank-weighted points (rank 1 -> 10 pts .. rank 10 -> 1 pt)
    serp_pts: Dict[str, float] = {e: 0.0 for e in entities}
    serp_query_hits: Dict[str, int] = {e: 0 for e in entities}
    citation_gaps: List[Dict[str, Any]] = []
    live_queries_ok = 0

    for qr in query_results:
        if qr.get("ok"):
            live_queries_ok += 1
        eranks = qr.get("entity_ranks") or {}
        eurls = qr.get("entity_urls") or {}
        for ent in entities:
            ranks = eranks.get(ent) or []
            if ranks:
                serp_query_hits[ent] += 1
                serp_pts[ent] += sum(max(1, 11 - int(r)) for r in ranks)
        target_cited = bool(eranks.get(domain))
        comp_cited = [c for c in competitors if eranks.get(c)]
        if comp_cited and not target_cited:
            citation_gaps.append(
                {
                    "query": qr.get("query", ""),
                    "target_cited": False,
                    "competitors_cited": comp_cited,
                    "competitor_ranks": {c: eranks[c] for c in comp_cited},
                    "top_competitor_urls": [u for c in comp_cited for u in (eurls.get(c) or [])[:1]],
                }
            )

    # 2. Multi-engine grounding score per entity
    gnd_pts: Dict[str, float] = {}
    for ent in entities:
        g = grounding_by_entity.get(ent) or {}
        pts = (
            math.log1p(max(0, int(g.get("hn_hits") or 0))) * 3.0
            + math.log1p(max(0, int(g.get("wikipedia_hits") or 0))) * 2.0
            + (15.0 if g.get("wikidata_qid") else 0.0)
            + math.log1p(max(0, int(g.get("github_repos") or 0))) * 2.0
            + math.log1p(max(0, int(g.get("stackexchange_hits") or 0))) * 1.5
        )
        gnd_pts[ent] = round(pts, 4)

    shares: Dict[str, float] = {}
    if competitors:
        total_serp = sum(serp_pts.values())
        total_gnd = sum(gnd_pts.values())
        for ent in entities:
            s_share = (serp_pts[ent] / total_serp * 100.0) if total_serp > 0 else None
            g_share = (gnd_pts[ent] / total_gnd * 100.0) if total_gnd > 0 else None
            if s_share is not None and g_share is not None:
                val = 0.55 * s_share + 0.45 * g_share
            elif s_share is not None:
                val = s_share
            elif g_share is not None:
                val = g_share
            else:
                val = 0.0
            shares[ent] = round(val, 2)
        citation_share_pct = shares[domain]
    else:
        # Standalone mode: target's own capture rate across live queries + grounding coverage
        max_serp_pts = max(1, len(query_results)) * 25.0
        serp_cov = min(100.0, (serp_pts[domain] / max_serp_pts) * 100.0) if live_queries_ok > 0 else None
        gnd_cov = min(100.0, (gnd_pts[domain] / 55.0) * 100.0)
        if serp_cov is not None:
            citation_share_pct = round(0.55 * serp_cov + 0.45 * gnd_cov, 2)
        else:
            citation_share_pct = round(gnd_cov, 2)
        shares[domain] = citation_share_pct

    return {
        "citation_share_pct": citation_share_pct,
        "mode": "competitive_share_of_voice" if competitors else "standalone_visibility_index",
        "entity_shares_pct": shares,
        "competitor_shares_pct": {c: shares[c] for c in competitors},
        "serp_rank_points": {e: round(serp_pts[e], 2) for e in entities},
        "serp_queries_cited": serp_query_hits,
        "grounding_index_points": gnd_pts,
        "live_queries_succeeded": live_queries_ok,
        "queries_total": len(query_results),
        "citation_gaps": citation_gaps,
    }


# ---------------------------------------------------------------------------
# ArchiveCache (SQLite WAL, 100% / 10% Repeat Pricing, Zero ResourceWarnings)
# ---------------------------------------------------------------------------


def _ensure_cache_schema(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pd014_archive_cache (
                cache_key TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                expires_at REAL NOT NULL,
                captured_at_utc TEXT NOT NULL,
                original_capture_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _make_cache_key(domain: str, queries: Sequence[str], competitors: Sequence[str]) -> str:
    canonical = {
        "v": SCHEMA_VERSION,
        "domain": domain,
        "queries": sorted(q.strip().lower() for q in queries),
        "competitors": sorted(competitors),
    }
    return _canonical_sha256(canonical)


def _cache_get(db_path: Path, cache_key: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        if not db_path.is_file():
            return None
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            row = conn.execute(
                """
                SELECT expires_at, captured_at_utc, original_capture_sha256, payload_json, hits, created_at
                FROM pd014_archive_cache WHERE cache_key = ?
                """,
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            expires_at, captured_at_utc, orig_sha, payload_json, hits, created_at = row
            if float(expires_at) <= now:
                conn.execute("DELETE FROM pd014_archive_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            new_hits = int(hits) + 1
            conn.execute("UPDATE pd014_archive_cache SET hits = ? WHERE cache_key = ?", (new_hits, cache_key))
            conn.commit()
            return {
                "payload": json.loads(payload_json),
                "captured_at_utc": str(captured_at_utc),
                "original_capture_sha256": str(orig_sha),
                "hit_count": new_hits,
                "cache_age_sec": max(0, int(now - float(created_at))),
                "ttl_remaining_sec": max(0, int(float(expires_at) - now)),
            }
        finally:
            conn.close()


def _cache_put(
    db_path: Path,
    cache_key: str,
    domain: str,
    ttl_sec: int,
    captured_at_utc: str,
    original_capture_sha256: str,
    payload: Dict[str, Any],
) -> None:
    if ttl_sec <= 0:
        return
    now = time.time()
    raw_json = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    if len(raw_json.encode("utf-8")) > 512_000:
        return
    with _CACHE_LOCK:
        _ensure_cache_schema(db_path)
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO pd014_archive_cache
                    (cache_key, domain, expires_at, captured_at_utc, original_capture_sha256, payload_json, hits, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (cache_key, domain, now + ttl_sec, captured_at_utc, original_capture_sha256, raw_json, now),
            )
            conn.commit()
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Readiness Composite Scorer & Remediation Compiler
# ---------------------------------------------------------------------------


def compute_readiness_score(
    *,
    ai_crawler_matrix: Dict[str, Dict[str, Any]],
    llms_txt_status: Dict[str, Any],
    schema_audit: Dict[str, Any],
    markdown_parity: Dict[str, Any],
    citation_share_pct: float,
    target_grounding: Dict[str, Any],
    x_robots_tag: str,
    meta_robots: Sequence[str],
) -> Tuple[float, Dict[str, float], List[Dict[str, str]]]:
    """Compute transparent 0..100 readiness_score across 5 weighted pillars + remediation list."""
    # Pillar 1: AI Crawler Access (25 pts across 5 primary AI bots, penalized if noai/noindex)
    allowed_primary = sum(1 for b in PRIMARY_AI_BOTS if (ai_crawler_matrix.get(b) or {}).get("allowed"))
    crawler_pts = (allowed_primary / len(PRIMARY_AI_BOTS)) * 25.0
    x_low = (x_robots_tag or "").lower()
    meta_low = " ".join(meta_robots).lower()
    if "noai" in x_low or "noai" in meta_low or "noindex" in x_low or "noindex" in meta_low:
        crawler_pts = max(0.0, crawler_pts - 8.0)

    # Pillar 2: /llms.txt & /llms-full.txt (20 pts)
    llms_pts = (float(llms_txt_status.get("quality_score") or 0) / 100.0) * 20.0

    # Pillar 3: JSON-LD Rich Results (20 pts)
    schema_pts = (float(schema_audit.get("rich_results_score") or 0) / 100.0) * 20.0

    # Pillar 4: Clean-Markdown Parity (15 pts)
    md_pts = (float(markdown_parity.get("semantic_fidelity_score") or 0) / 100.0) * 15.0

    # Pillar 5: Live Citation & KG Visibility (20 pts)
    kg_bonus = 4.0 if target_grounding.get("wikidata_qid") else 0.0
    cit_pts = min(20.0, (min(100.0, max(0.0, citation_share_pct)) / 100.0) * 16.0 + kg_bonus)

    total = round(min(100.0, crawler_pts + llms_pts + schema_pts + md_pts + cit_pts), 2)
    breakdown = {
        "ai_crawler_access_25": round(crawler_pts, 2),
        "llms_txt_standard_20": round(llms_pts, 2),
        "jsonld_rich_results_20": round(schema_pts, 2),
        "markdown_parity_15": round(md_pts, 2),
        "citation_visibility_20": round(cit_pts, 2),
    }

    actions: List[Dict[str, str]] = []
    blocked_primary = [b for b in PRIMARY_AI_BOTS if not (ai_crawler_matrix.get(b) or {}).get("allowed")]
    if blocked_primary:
        actions.append(
            {
                "priority": "P0",
                "pillar": "ai_crawler_matrix",
                "action": f"Allow blocked AI search crawlers in robots.txt: {', '.join(blocked_primary)}",
            }
        )
    if not llms_txt_status.get("llms_txt_exists"):
        actions.append(
            {
                "priority": "P0",
                "pillar": "llms_txt_status",
                "action": "Publish standards-compliant /llms.txt (H1 title, > blockquote summary, ## H2 sections, canonical doc links) and avoid HTML soft-404.",
            }
        )
    elif not llms_txt_status.get("llms_full_txt_exists"):
        actions.append(
            {
                "priority": "P1",
                "pillar": "llms_txt_status",
                "action": "Add /llms-full.txt with full concatenated markdown docs for one-shot LLM ingestion.",
            }
        )
    if not schema_audit.get("valid_blocks"):
        actions.append(
            {
                "priority": "P0",
                "pillar": "jsonld_types",
                "action": "Embed valid application/ld+json Schema.org blocks (Organization + sameAs, WebSite, Product/SoftwareApplication, FAQPage).",
            }
        )
    elif not schema_audit.get("has_same_as_kg_links"):
        actions.append(
            {
                "priority": "P1",
                "pillar": "jsonld_types",
                "action": "Add sameAs links (Wikidata, GitHub, Wikipedia, official socials) to Organization JSON-LD to strengthen entity grounding.",
            }
        )
    if float(markdown_parity.get("token_retention_ratio") or 0.0) < 0.65:
        actions.append(
            {
                "priority": "P1",
                "pillar": "markdown_parity",
                "action": "Improve server-side semantic HTML (main/article/h1-h3) so non-JS AI crawlers capture core copy without JS execution.",
            }
        )
    if not target_grounding.get("wikidata_qid"):
        actions.append(
            {
                "priority": "P2",
                "pillar": "citation_visibility",
                "action": "Establish verifiable third-party Knowledge Graph & technical community citations (Wikidata, GitHub, HN, comparative benchmarks).",
            }
        )

    return total, breakdown, actions


# ---------------------------------------------------------------------------
# Main Stateless Entrypoint (`handle(inputs, ctx=None) -> dict`)
# ---------------------------------------------------------------------------


def probe_ai_visibility(
    inputs: Dict[str, Any],
    *,
    http_fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
    runner_invoker: Optional[Callable[[str, float], Optional[Dict[str, Any]]]] = None,
    cache_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute PD-014 AI Visibility & Crawler Readiness Probe with ArchiveCache + Verified-Only Billing."""
    t_start = time.monotonic()
    if not isinstance(inputs, dict):
        return _fail("", "INVALID_INPUT_MUST_BE_JSON_OBJECT", f"Expected JSON object, got {type(inputs).__name__}.")

    unknown_keys = sorted(k for k in inputs.keys() if not str(k).startswith("_") and k not in _ALLOWED_INPUT_KEYS)
    if unknown_keys:
        return _fail("", "UNKNOWN_INPUT_KEYS", f"Unsupported input keys: {unknown_keys}")

    raw_domain = inputs.get("domain")
    if not raw_domain:
        return _fail("", "MISSING_DOMAIN", "Input requires non-empty public 'domain' string (e.g. 'stripe.com').")
    try:
        domain = normalize_public_domain(raw_domain)
    except ValueError as exc:
        return _fail(str(raw_domain)[:120], "INVALID_OR_SSRF_DOMAIN", str(exc))

    # Validate competitors
    raw_comps = inputs.get("competitors")
    competitors: List[str] = []
    if raw_comps is not None:
        if not isinstance(raw_comps, list):
            return _fail(domain, "INVALID_COMPETITORS", "'competitors' must be a list of public domain strings.")
        if len(raw_comps) > _MAX_COMPETITORS:
            return _fail(domain, "TOO_MANY_COMPETITORS", f"At most {_MAX_COMPETITORS} competitors allowed.")
        for rc in raw_comps:
            try:
                cd = normalize_public_domain(rc)
            except ValueError as exc:
                return _fail(domain, "INVALID_COMPETITOR_DOMAIN", f"Invalid competitor {rc!r}: {exc}")
            if cd != domain and cd not in competitors:
                competitors.append(cd)

    # Validate or synthesize queries
    raw_queries = inputs.get("queries")
    queries: List[str] = []
    if raw_queries is not None:
        if not isinstance(raw_queries, list):
            return _fail(domain, "INVALID_QUERIES", "'queries' must be a list of non-empty query strings.")
        if len(raw_queries) > _MAX_QUERIES:
            return _fail(domain, "TOO_MANY_QUERIES", f"At most {_MAX_QUERIES} queries allowed.")
        for rq in raw_queries:
            if not isinstance(rq, str) or not rq.strip():
                return _fail(domain, "INVALID_QUERY_ITEM", "Each query must be a non-empty string.")
            q_clean = " ".join(rq.strip().split())[:_MAX_QUERY_LEN]
            if q_clean not in queries:
                queries.append(q_clean)

    brand = _brand_from_domain(domain)
    if not queries:
        queries = [f"{brand} documentation", f"{brand} {domain}"]
        if competitors:
            comp_brand = _brand_from_domain(competitors[0])
            queries[1] = f"{brand} vs {comp_brand}"

    force_live = bool(inputs.get("force_live", False))
    try:
        raw_ttl = inputs.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC)
        if isinstance(raw_ttl, bool):
            raise ValueError("cache_ttl_sec must be integer")
        cache_ttl_sec = int(raw_ttl)
        if cache_ttl_sec != 0:
            cache_ttl_sec = max(MIN_CACHE_TTL_SEC, min(MAX_CACHE_TTL_SEC, cache_ttl_sec))
    except Exception:
        return _fail(domain, "INVALID_CACHE_TTL", "cache_ttl_sec must be 0 or an integer in 60..604800.")

    try:
        timeout_sec = max(4.0, min(20.0, float(inputs.get("timeout_sec", 10.0))))
    except Exception:
        return _fail(domain, "INVALID_TIMEOUT", "timeout_sec must be a number between 4 and 20.")

    use_runner_md = bool(inputs.get("use_runner_markdown", True))
    db_path = cache_db_path or _resolve_default_cache_path()
    cache_key = _make_cache_key(domain, queries, competitors)

    # 1. ArchiveCache lookup (10% repeat pricing on verified hit!)
    if not force_live:
        cached = _cache_get(db_path, cache_key)
        if cached is not None:
            result = json.loads(json.dumps(cached["payload"]))
            orig_sha = cached["original_capture_sha256"]
            result["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "archive_cache",
                "ttl_sec": cache_ttl_sec,
                "cache_age_sec": cached["cache_age_sec"],
                "ttl_remaining_sec": cached["ttl_remaining_sec"],
                "hit_count": cached["hit_count"],
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "billing_tier": "archive_cache_10pct",
                "discount_pct": 90,
                "original_capture_sha256": orig_sha,
                "captured_at_utc": cached["captured_at_utc"],
                "dataforseo_baseline_usd": DATAFORSEO_BASELINE_USD,
                "savings_vs_dataforseo_x": round(DATAFORSEO_BASELINE_USD / (CACHE_HIT_PRICE_MICROS / 1_000_000), 2),
            }
            result["billing"] = {
                "verified_only": True,
                "billable": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "discount_pct": 90,
                "tier": "archive_cache_10pct",
            }
            result["paid_micros"] = CACHE_HIT_PRICE_MICROS
            result["latency_ms"] = int((time.monotonic() - t_start) * 1000)
            return result

    # 2. Construct SSRF-validated fetcher closure
    def _fetch(url: str, *, timeout: float = timeout_sec, max_bytes: int = _MAX_RAW_BYTES, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if http_fetcher is not None:
            return http_fetcher(url, timeout=timeout, max_bytes=max_bytes, headers=headers)
        return _safe_http_fetch(url, timeout=timeout, max_bytes=max_bytes, headers=headers, dns_resolver=dns_resolver)

    # Pre-check target domain DNS/SSRF before launching concurrent pool
    homepage_url = f"https://{domain}/"
    if http_fetcher is None:
        try:
            validate_public_url(homepage_url, dns_resolver=dns_resolver)
        except ValueError as exc:
            return _fail(domain, "TARGET_DNS_OR_SSRF_REJECTED", str(exc))

    # 3. Stage 1: Fetch homepage first (canonical origin discovery + Verified-Only WAF/Empty Gate!)
    home_resp = _fetch(homepage_url, timeout=timeout_sec, max_bytes=_MAX_RAW_BYTES)
    home_status = int(home_resp.get("status") or 0)
    home_raw = home_resp.get("raw_bytes") or b""
    if isinstance(home_raw, str):
        home_raw = home_raw.encode("utf-8", errors="replace")
    home_html = home_raw.decode("utf-8", errors="replace")

    if home_status == 0:
        return _fail(
            domain,
            "TARGET_UNREACHABLE",
            f"Unable to reach {homepage_url}: {home_resp.get('error') or 'connection_failed'} ($0 buyer charge).",
            http_status=0,
        )

    waf_signals = detect_waf_or_block(home_resp, home_html)
    if waf_signals or not (200 <= home_status < 400):
        err_code = "WAF_OR_BOT_CHALLENGE_BLOCKED" if waf_signals else f"TARGET_HTTP_{home_status}"
        return _fail(
            domain,
            err_code,
            f"Verified-only billing fail-closed: target {domain} returned HTTP {home_status} with block/WAF signals {waf_signals} ($0 buyer charge).",
            http_status=home_status,
            waf_signals=waf_signals,
        )

    final_url = str(home_resp.get("final_url") or homepage_url)
    final_parsed = urllib.parse.urlsplit(final_url)
    canonical_origin = f"{final_parsed.scheme or 'https'}://{final_parsed.netloc or domain}"

    # Single-pass HTML structure, JSON-LD, headings, visible text & local zero-RAM markdown
    parser = _PageStructureParser(final_url)
    parser.feed(home_html)
    parser.close()
    parsed_home = parser.render()
    visible_text = parsed_home["visible_text"]
    local_md = parsed_home["markdown"]

    # 4. Stage 2: Concurrent crawl of robots.txt, /llms.txt, /llms-full.txt, sibling zero-RAM Markdown,
    #             Bing RSS search queries, and multi-engine entity grounding!
    robots_url = f"{canonical_origin}/robots.txt"
    llms_url = f"{canonical_origin}/llms.txt"
    llms_full_url = f"{canonical_origin}/llms-full.txt"
    entities = [domain] + competitors

    robots_resp: Dict[str, Any] = {"status": 0, "raw_bytes": b"", "final_url": robots_url}
    llms_resp: Dict[str, Any] = {"status": 0, "raw_bytes": b"", "final_url": llms_url}
    llms_full_resp: Dict[str, Any] = {"status": 0, "raw_bytes": b"", "final_url": llms_full_url}
    sibling_md_result: Optional[Dict[str, Any]] = None
    query_results_map: Dict[int, Dict[str, Any]] = {}
    grounding_by_entity: Dict[str, Dict[str, Any]] = {}

    def _run_sibling_md() -> Optional[Dict[str, Any]]:
        if not use_runner_md:
            return None
        if runner_invoker is not None:
            return runner_invoker(final_url, timeout_sec)
        return _invoke_sibling_markdown_runner(final_url, timeout=min(10.0, timeout_sec))

    # Flat single-pool execution with 512 KiB thread stacks (<=3 MiB virtual stack total;
    # zero nested ThreadPoolExecutors -> immune to RLIMIT_AS thread-creation limits).
    _set_compact_thread_stack()
    grounding_by_entity = {ent: _new_grounding_record(ent) for ent in entities}
    with ThreadPoolExecutor(max_workers=6, thread_name_prefix="pd014-probe") as pool:
        fut_robots = pool.submit(_fetch, robots_url, timeout=min(8.0, timeout_sec), max_bytes=_MAX_ROBOTS_BYTES)
        fut_llms = pool.submit(_fetch, llms_url, timeout=min(8.0, timeout_sec), max_bytes=_MAX_LLMS_BYTES)
        fut_llms_full = pool.submit(_fetch, llms_full_url, timeout=min(8.0, timeout_sec), max_bytes=_MAX_LLMS_BYTES)
        fut_sibling_md = pool.submit(_run_sibling_md)
        fut_queries = {
            pool.submit(_probe_bing_rss_query, q, entities, http_fetcher=_fetch, timeout=min(8.0, timeout_sec)): idx
            for idx, q in enumerate(queries)
        }
        fut_gnd_tasks: Dict[Any, Tuple[str, str]] = {}
        for ent in entities:
            for src, (g_url, g_hdrs) in _build_grounding_requests(ent).items():
                f = pool.submit(_fetch, g_url, timeout=min(7.0, timeout_sec), max_bytes=131_072, headers=g_hdrs)
                fut_gnd_tasks[f] = (ent, src)

        try:
            robots_resp = fut_robots.result()
        except Exception:
            pass
        try:
            llms_resp = fut_llms.result()
        except Exception:
            pass
        try:
            llms_full_resp = fut_llms_full.result()
        except Exception:
            pass
        try:
            sibling_md_result = fut_sibling_md.result()
        except Exception:
            sibling_md_result = None

        for fut, idx in fut_queries.items():
            try:
                query_results_map[idx] = fut.result()
            except Exception:
                query_results_map[idx] = {
                    "query": queries[idx],
                    "engine": "bing_rss",
                    "http_status": 0,
                    "ok": False,
                    "results_count": 0,
                    "top_results": [],
                    "entity_ranks": {e: [] for e in entities},
                    "entity_urls": {e: [] for e in entities},
                    "sha256": "",
                }

        for fut, (ent, src) in fut_gnd_tasks.items():
            rec = grounding_by_entity[ent]
            try:
                resp = fut.result()
                _apply_grounding_response(rec, src, resp)
            except Exception:
                rec["sources_degraded"].append(src)

        for rec in grounding_by_entity.values():
            rec["sources_ok"].sort()
            rec["sources_degraded"].sort()

    # Check Empty / JS-only blank shell AFTER sibling Markdown fetch (Verified-Only Billing Gate!)
    sibling_md_text = str((sibling_md_result or {}).get("markdown") or "")
    effective_md_words = len((sibling_md_text or local_md).split())
    effective_vis_words = len(visible_text.split())
    if max(effective_vis_words, effective_md_words) < 12 and max(len(visible_text), len(sibling_md_text or local_md)) < 80:
        return _fail(
            domain,
            "EMPTY_OR_JS_SHELL_BODY",
            (
                f"Verified-only billing fail-closed: {domain} returned an empty or JS-only shell "
                f"(visible_words={effective_vis_words}, markdown_words={effective_md_words}; $0 buyer charge)."
            ),
            http_status=home_status,
            waf_signals=["empty_or_js_only_body"],
        )

    # Pillar A: robots.txt AI crawler matrix
    robots_raw = robots_resp.get("raw_bytes") or b""
    if isinstance(robots_raw, str):
        robots_raw = robots_raw.encode("utf-8", errors="replace")
    robots_status = int(robots_resp.get("status") or 0)
    robots_text = robots_raw.decode("utf-8", errors="replace")
    robots_valid = robots_status == 200 and not _is_html_soft_404(str(robots_resp.get("content_type") or ""), robots_text)
    parsed_robots = parse_robots_txt(robots_text if robots_valid else "")
    ai_crawler_matrix = parsed_robots["matrix"]
    x_robots_tag = str((home_resp.get("headers") or {}).get("x-robots-tag") or "")

    # Pillar B: /llms.txt & /llms-full.txt
    llms_txt_status = evaluate_llms_txt(llms_resp, llms_full_resp)

    # Pillar C: JSON-LD + Clean-Markdown Parity
    jsonld_types, schema_audit = extract_jsonld_audit(parsed_home["jsonld_raw_blocks"])
    markdown_parity = compute_markdown_parity(
        html_bytes=len(home_raw),
        visible_text=visible_text,
        local_markdown=local_md,
        headings_count=len(parsed_home["headings"]),
        title=parsed_home["title"],
        meta_description=parsed_home["meta_description"],
        sibling_md_result=sibling_md_result,
    )

    # Pillar D: Live Citation Share & Competitor Gap
    query_results = [query_results_map[i] for i in range(len(queries))]
    citation_summary = compute_citation_share(domain, competitors, query_results, grounding_by_entity)
    citation_share_pct = float(citation_summary["citation_share_pct"])

    # Pillar E: Readiness Score & Evidence Chain
    readiness_score, readiness_breakdown, remediation_actions = compute_readiness_score(
        ai_crawler_matrix=ai_crawler_matrix,
        llms_txt_status=llms_txt_status,
        schema_audit=schema_audit,
        markdown_parity=markdown_parity,
        citation_share_pct=citation_share_pct,
        target_grounding=grounding_by_entity.get(domain) or {},
        x_robots_tag=x_robots_tag,
        meta_robots=parsed_home["meta_robots"],
    )

    captured_at_utc = utc_now_iso()
    evidence_witness = {
        "schema_version": SCHEMA_VERSION,
        "domain": domain,
        "final_url": final_url,
        "homepage_sha256": _sha256_bytes(home_raw),
        "robots_txt_sha256": _sha256_bytes(robots_raw) if robots_valid else "",
        "llms_txt_sha256": llms_txt_status["llms_txt_sha256"],
        "llms_full_txt_sha256": llms_txt_status["llms_full_txt_sha256"],
        "markdown_capture_sha256": markdown_parity["markdown_capture_sha256"],
        "query_evidence_sha256s": [qr.get("sha256", "") for qr in query_results],
        "ai_crawler_matrix": ai_crawler_matrix,
        "jsonld_types": jsonld_types,
        "citation_share_pct": citation_share_pct,
        "readiness_score": readiness_score,
    }
    evidence_sha256 = _canonical_sha256(evidence_witness)

    composed_nodes = [SIBLING_MARKDOWN_CARD_ID] if markdown_parity["sibling_node_invoked"] else []

    result: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": True,
        "domain": domain,
        "final_url": final_url,
        "queries_evaluated": queries,
        "competitors_evaluated": competitors,
        "ai_crawler_matrix": ai_crawler_matrix,
        "robots_txt_meta": {
            "url": str(robots_resp.get("final_url") or robots_url),
            "http_status": robots_status,
            "exists": robots_valid,
            "sitemaps": parsed_robots["sitemaps"],
            "x_robots_tag": x_robots_tag,
            "meta_robots": parsed_home["meta_robots"],
            "robots_txt_sha256": _sha256_bytes(robots_raw) if robots_valid else "",
        },
        "llms_txt_status": llms_txt_status,
        "jsonld_types": jsonld_types,
        "schema_audit": schema_audit,
        "markdown_parity": markdown_parity,
        "citation_share_pct": citation_share_pct,
        "citation_telemetry": {
            "mode": citation_summary["mode"],
            "entity_shares_pct": citation_summary["entity_shares_pct"],
            "competitor_shares_pct": citation_summary["competitor_shares_pct"],
            "serp_rank_points": citation_summary["serp_rank_points"],
            "serp_queries_cited": citation_summary["serp_queries_cited"],
            "grounding_index_points": citation_summary["grounding_index_points"],
            "live_queries_succeeded": citation_summary["live_queries_succeeded"],
            "queries_total": citation_summary["queries_total"],
            "query_breakdown": query_results,
            "entity_grounding": grounding_by_entity,
        },
        "citation_gaps": citation_summary["citation_gaps"],
        "readiness_score": readiness_score,
        "readiness_breakdown": readiness_breakdown,
        "remediation_actions": remediation_actions,
        "composed_nodes": composed_nodes,
        "archive_cache": {
            "enabled": cache_ttl_sec > 0,
            "cache_hit": False,
            "hit_source": "live",
            "ttl_sec": cache_ttl_sec,
            "cache_age_sec": 0,
            "ttl_remaining_sec": cache_ttl_sec,
            "hit_count": 0,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "billing_tier": "live_100pct",
            "discount_pct": 0,
            "original_capture_sha256": evidence_sha256,
            "captured_at_utc": captured_at_utc,
            "dataforseo_baseline_usd": DATAFORSEO_BASELINE_USD,
            "savings_vs_dataforseo_x": round(DATAFORSEO_BASELINE_USD / (LIST_PRICE_MICROS / 1_000_000), 2),
        },
        "billing": {
            "verified_only": True,
            "billable": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "paid_micros": LIST_PRICE_MICROS,
            "discount_pct": 0,
            "tier": "live_100pct",
        },
        "paid_micros": LIST_PRICE_MICROS,
        "evidence_sha256": evidence_sha256,
        "captured_at_utc": captured_at_utc,
        "latency_ms": int((time.monotonic() - t_start) * 1000),
    }

    if cache_ttl_sec > 0:
        _cache_put(db_path, cache_key, domain, cache_ttl_sec, captured_at_utc, evidence_sha256, result)

    return result


def handle(inputs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """SPEC-004 stateless Causal Hand entrypoint."""
    _ = ctx
    return probe_ai_visibility(inputs)


def _cli_main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="PD-014 AI Visibility & Crawler Readiness Probe CLI")
    ap.add_argument("domain", help="Public domain or URL (e.g. stripe.com)")
    ap.add_argument("--query", "-q", action="append", default=[], help="Search query (repeatable, max 5)")
    ap.add_argument("--competitor", "-c", action="append", default=[], help="Competitor domain (repeatable, max 5)")
    ap.add_argument("--force-live", action="store_true", help="Bypass ArchiveCache and force live capture")
    ap.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_SEC, help="ArchiveCache TTL seconds")
    args = ap.parse_args(list(argv) if argv is not None else None)

    payload: Dict[str, Any] = {
        "domain": args.domain,
        "force_live": bool(args.force_live),
        "cache_ttl_sec": int(args.cache_ttl),
    }
    if args.query:
        payload["queries"] = args.query
    if args.competitor:
        payload["competitors"] = args.competitor
    res = handle(payload)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
