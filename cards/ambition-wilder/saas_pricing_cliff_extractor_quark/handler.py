#!/usr/bin/env python3
"""PD-008 Quark Core: SaaS Pricing Cliff, Per-Seat Lock-In Tax & Exact-Fraction Idiot-Index Extractor.

Zero third-party Python dependencies (pure Python 3.12+ stdlib + fractions.Fraction).
Zero local Chrome RAM (0 MB).

Key invariants:
  1. SSRF-hardened URL validation (http/https only, ports 80/443, rejects private/loopback/link-local/
     metadata/CGNAT/reserved/multicast IPs, rejects embedded credentials & IP literals, validates every
     redirect hop).
  2. Recursive Causal Bazaar composition: when `pricing_url` is passed, prefers sibling live node
     `us_zero_ram_web_markdown_fetch_live` (via `caller`, RackNerd `bazaar-hand-runner` loopback, or
     `store-v2` `/use/...` with idempotency & receipt reconciliation), falling back to bounded SSRF-safe
     HTML parsing only when truncated/incomplete (e.g. >32 KB nav-heavy pricing pages like Datadog).
  3. Strips decoy / strikethrough tiers (`<del>`, `<s>`, `<strike>`, CSS `line-through`, Markdown `~~...~~`).
  4. Normalizes USD / EUR / GBP currencies and monthly / annual / quarterly / weekly billing intervals
     using exact `fractions.Fraction` arithmetic (0 float drift) vs $6/mo ($72/yr) self-hosted baseline.
  5. Detects billing cliffs across `per_seat`, `per_mau`, `per_host`, `per_gb`, `per_custom_metric`, `flat`.
  6. SQLite WAL 7-day ArchiveCache (100% live $0.008 / 10% repeat $0.0008) & strict Verified-Only billing
     ($0 fail-closed on invalid/SSRF URL, WAF/HTTP error, or 0 paid tiers extracted).
"""

from __future__ import annotations

import argparse
import contextlib
from decimal import Decimal
from fractions import Fraction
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
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

SCHEMA_VERSION = "saas-pricing-cliff-quark/1.0.0"
CARD_ID = "saas_pricing_cliff_extractor_quark"
HAND_ID = "h_sov_saas_pricing_cliff_v1"
SIBLING_MARKDOWN_CARD_ID = "us_zero_ram_web_markdown_fetch_live"
PD005_CARD_ID = "verifiable_savings_x402_invoice_molecule"

LIST_PRICE_MICROS = 8_000        # $0.0080 fresh live extraction
CACHE_HIT_PRICE_MICROS = 800     # $0.0008 (10% 7d ArchiveCache repeat)
DEFAULT_CACHE_TTL_SEC = 604_800  # 7 days
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604_800

DEFAULT_SEAT_COUNT = 50
MAX_SEAT_COUNT = 1_000_000
DEFAULT_SELFHOST_MONTHLY_USD = Fraction(6, 1)  # $6/mo = $72/yr baseline
DEFAULT_PAY_TO = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
DEFAULT_CLEARING_FEE_BPS = 1000

DEFAULT_FX_RATES: Dict[str, Fraction] = {
    "USD": Fraction(1, 1),
    "EUR": Fraction("1.08"),
    "GBP": Fraction("1.27"),
}

DEFAULT_STORE_URL = "https://store-v2.206.189.67.53.sslip.io"
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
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
_EXTRA_BLOCKED_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_RESTRICTED_HOSTS = frozenset(
    {
        ipaddress.IPv4Address(bytes((206, 189, 67, 53))),  # Causal Bazaar origin
    }
)

_USER_AGENT = "CausalBazaar-SaaSPricingCliffQuark/1.0 (+https://bazaar.fastmesh.dev/card/saas_pricing_cliff_extractor_quark)"
_MAX_HTML_BYTES = 2_600_000
_MAX_REDIRECTS = 4

_WAF_STATUSES = frozenset({401, 403, 406, 429, 451, 503, 520, 521, 522, 523, 524, 525, 526, 529, 530})
_WAF_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"<title>\s*Just a moment\.\.\.\s*</title>", re.I),
    re.compile(r"/cdn-cgi/challenge-platform/", re.I),
    re.compile(r"window\._cf_chl_opt\b|cf-browser-verification", re.I),
    re.compile(r"Attention Required!\s*\|\s*Cloudflare", re.I),
    re.compile(r"px-captcha|PerimeterX|geo\.captcha-delivery\.com|datadome", re.I),
    re.compile(r"_Incapsula_Resource|Please verify you are a human|Verify you are human", re.I),
)

ALLOWED_INPUT_KEYS = frozenset(
    {
        "pricing_url",
        "pricing_html",
        "pricing_markdown",
        "markdown",
        "pricing_json",
        "seat_count",
        "unit_count",
        "scale_unit_cliffs_by_seats",
        "incumbent_name",
        "selfhost_monthly_usd",
        "fx_rates",
        "force_live",
        "bypass_cache",
        "cache_ttl_sec",
        "fetch_mode",
        "compose_x402_invoice",
        "clearing_fee_bps",
        "pay_to",
        "timeout_sec",
    }
)

_CACHE_LOCK = threading.Lock()
_EXTRACTOR_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]

CallerFn = Callable[[str, Dict[str, Any], int, str], Dict[str, Any]]
HttpFetchFn = Callable[[str, float], Dict[str, Any]]


class ValidationFailure(ValueError):
    """Fail-closed validation or extraction failure ($0 buyer charge)."""

    def __init__(self, code: str, detail: str, extra: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.extra = extra or {}


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_fraction(val: Any, name: str, *, allow_zero: bool = True) -> Fraction:
    if isinstance(val, bool) or val is None:
        raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' must be numeric")
    if isinstance(val, Fraction):
        frac = val
    elif isinstance(val, int):
        frac = Fraction(val)
    elif isinstance(val, Decimal):
        if not val.is_finite():
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        frac = Fraction(val)
    elif isinstance(val, float):
        if not math.isfinite(val):
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        frac = Fraction(str(val))
    elif isinstance(val, str):
        s = val.strip().replace(",", "")
        if not s or any(ch.isspace() for ch in s):
            raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' has invalid format: {val!r}")
        if s.lower() in ("nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        try:
            frac = Fraction(s)
        except Exception as exc:
            raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' cannot parse as rational: {val!r}") from exc
    else:
        raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' unsupported type {type(val).__name__}")

    if allow_zero and frac < 0:
        raise ValidationFailure("NEGATIVE_VALUE_FORBIDDEN", f"Field '{name}' must be >= 0")
    if not allow_zero and frac <= 0:
        raise ValidationFailure("NON_POSITIVE_VALUE_FORBIDDEN", f"Field '{name}' must be > 0")
    return frac


def _parse_int(val: Any, name: str, *, min_val: int = 1, max_val: int = MAX_SEAT_COUNT) -> int:
    if isinstance(val, bool) or val is None:
        raise ValidationFailure("INVALID_INTEGER", f"Field '{name}' must be an integer")
    if isinstance(val, int):
        n = val
    elif isinstance(val, str) and re.fullmatch(r"[+-]?[0-9]+", val.strip()):
        n = int(val.strip())
    else:
        raise ValidationFailure("INVALID_INTEGER", f"Field '{name}' must be a strict integer, got {val!r}")
    if n < min_val or n > max_val:
        raise ValidationFailure("OUT_OF_RANGE", f"Field '{name}' must be in [{min_val}, {max_val}], got {n}")
    return n


def _frac_to_decimal_str(frac: Fraction, *, max_decimals: int = 6) -> str:
    """Exact rational-to-decimal string formatter with zero IEEE-754 float drift."""
    neg = frac < 0
    f = abs(frac)
    scale = 10**max_decimals
    # Half-up rounding in exact integer arithmetic
    q, r = divmod(f.numerator * scale * 2 + f.denominator, 2 * f.denominator)
    _ = r
    int_part, frac_part = divmod(q, scale)
    if max_decimals == 0 or frac_part == 0:
        out = str(int_part)
    else:
        frac_str = f"{frac_part:0{max_decimals}d}".rstrip("0")
        out = f"{int_part}.{frac_str}" if frac_str else str(int_part)
    return f"-{out}" if neg and out != "0" else out


def _frac_entry(frac: Fraction, *, max_decimals: int = 6) -> Dict[str, str]:
    return {
        "fraction": f"{frac.numerator}/{frac.denominator}",
        "decimal": _frac_to_decimal_str(frac, max_decimals=max_decimals),
    }


def _frac_float(frac: Fraction, *, decimals: int = 4) -> float:
    return float(_frac_to_decimal_str(frac, max_decimals=decimals))


# ---------------------------------------------------------------------------
# SSRF-Hardened URL Validator & Per-Hop Fetcher
# ---------------------------------------------------------------------------


def _is_global_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip_obj in _RESTRICTED_HOSTS:
        return False
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in _EXTRA_BLOCKED_NETS:
            if ip_obj in net:
                return False
    return True


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Tuple[str, str, List[str]]:
    """Strictly validate public http(s) URL on port 80/443 and verify every DNS IP is global."""
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValidationFailure("SSRF_OR_INVALID_URL", "URL must be a non-empty string <= 2048 chars")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValidationFailure("SSRF_OR_INVALID_URL", f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValidationFailure("SSRF_OR_INVALID_URL", "Embedded URL credentials are rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationFailure("SSRF_OR_INVALID_URL", f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValidationFailure("SSRF_OR_INVALID_URL", f"Disallowed URL port: {port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES) or not _HOST_RE.match(host):
        raise ValidationFailure("SSRF_OR_INVALID_URL", f"Disallowed or invalid target hostname: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValidationFailure("SSRF_OR_INVALID_URL", "Direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if isinstance(exc, ValidationFailure):
            raise

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, port or (443 if scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValidationFailure("DNS_RESOLUTION_FAILED", f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValidationFailure("DNS_RESOLUTION_FAILED", f"No IP records resolved for {host}")

    global_ips: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if not _is_global_public_ip(ip_str):
            raise ValidationFailure("SSRF_OR_INVALID_URL", f"Non-public resolved IP blocked: {ip_str}")
        if ip_str not in global_ips:
            global_ips.append(ip_str)

    normalized = urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return normalized, host, global_ips[:8]


def _safe_http_get_html(
    url: str,
    *,
    timeout: float = 15.0,
    max_bytes: int = _MAX_HTML_BYTES,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Dict[str, Any]:
    """SSRF-hardened HTTP(S) GET with manual per-hop redirect validation and closed handles."""
    hop_count = 0
    current_url = url
    visited_ips: List[str] = []

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
    t0 = time.monotonic()
    while True:
        norm_url, host, ips = validate_public_url(current_url, dns_resolver=dns_resolver)
        visited_ips = ips
        req = urllib.request.Request(
            norm_url,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "gzip",
            },
            method="GET",
        )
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
                return {
                    "ok": True,
                    "http_status": int(resp.status),
                    "final_url": norm_url,
                    "host": host,
                    "resolved_ips": visited_ips,
                    "content_type": str(resp.headers.get("Content-Type") or ""),
                    "html": raw.decode("utf-8", errors="replace"),
                    "raw_body_sha256": hashlib.sha256(raw).hexdigest(),
                    "truncated": truncated,
                    "redirects": hop_count,
                    "fetch_ms": int((time.monotonic() - t0) * 1000),
                }
        except urllib.error.HTTPError as exc:
            try:
                st = int(exc.code)
                hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                if st in (301, 302, 303, 307, 308):
                    loc = hdrs.get("location", "")
                    if not loc:
                        return {"ok": False, "http_status": st, "final_url": norm_url, "error": f"REDIRECT_{st}_NO_LOCATION"}
                    hop_count += 1
                    if hop_count > _MAX_REDIRECTS:
                        return {"ok": False, "http_status": st, "final_url": norm_url, "error": f"TOO_MANY_REDIRECTS_{hop_count}"}
                    current_url = urllib.parse.urljoin(norm_url, loc)
                    continue
                err_raw = exc.read(65_536) if exc.fp is not None else b""
                return {
                    "ok": False,
                    "http_status": st,
                    "final_url": norm_url,
                    "host": host,
                    "resolved_ips": visited_ips,
                    "html": err_raw.decode("utf-8", errors="replace"),
                    "error": f"HTTP_{st}",
                }
            finally:
                exc.close()
        except ValidationFailure:
            raise
        except Exception as exc:
            return {
                "ok": False,
                "http_status": 0,
                "final_url": norm_url,
                "host": host,
                "resolved_ips": visited_ips,
                "error": f"FETCH_ERROR:{type(exc).__name__}:{str(exc)[:180]}",
            }


# ---------------------------------------------------------------------------
# Sibling Composition: us_zero_ram_web_markdown_fetch_live
# ---------------------------------------------------------------------------


def _read_runner_token() -> str:
    for cand in _RUNNER_TOKEN_CANDIDATES:
        if cand and Path(cand).is_file():
            tok = Path(cand).read_text(encoding="utf-8").strip()
            if tok:
                return tok
    return ""


def _read_buyer_key() -> str:
    env_key = os.environ.get("SOVEREIGN_HYPERGRAPH_BUYER_KEY", "").strip()
    if env_key:
        return env_key
    candidates = (
        os.environ.get("SOVEREIGN_HYPERGRAPH_BUYER_KEY_FILE", "").strip(),
        str(Path(__file__).resolve().parents[2] / ".hypergraph_buyer_key"),
        "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
        str(Path.home() / ".causal-store-v2" / "buyer_key"),
    )
    for path_str in candidates:
        if not path_str:
            continue
        p = Path(path_str)
        if p.is_file():
            val = p.read_text(encoding="utf-8").strip()
            if val:
                return val
    return ""


def _invoke_runner_markdown_fetch(url: str, *, timeout: float = 15.0) -> Optional[Dict[str, Any]]:
    tok = _read_runner_token()
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{SIBLING_MARKDOWN_CARD_ID}"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps({"inputs": {"url": url, "max_chars": 32_000, "timeout": int(min(22, max(5, timeout)))}}).encode("utf-8"),
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout + 4.0) as resp:
            env = json.loads(resp.read().decode("utf-8"))
        res = env.get("result") if isinstance(env.get("result"), dict) else {}
        if not env.get("ok") and not res:
            return None
        return {
            "ok": bool(env.get("ok") and res.get("ok")),
            "card_id": SIBLING_MARKDOWN_CARD_ID,
            "source": f"bazaar_hand_runner:{SIBLING_MARKDOWN_CARD_ID}",
            "paid_micros": 0,
            "output": res,
        }
    except Exception:
        return None


def _invoke_store_bazaar_use(
    card_id: str,
    inputs: Dict[str, Any],
    max_price_micros: int,
    idem_key: str,
    *,
    timeout: float = 25.0,
) -> Dict[str, Any]:
    key = _read_buyer_key()
    if not key:
        return {"ok": False, "card_id": card_id, "outcome": "missing_buyer_key", "error": "Missing buyer key"}
    base = (os.environ.get("CAUSAL_BAZAAR_URL") or DEFAULT_STORE_URL).rstrip("/")
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Idempotency-Key": idem_key,
        "User-Agent": _USER_AGENT,
    }
    body = json.dumps(
        {
            "input": inputs,
            "max_cost_micros": int(max_price_micros),
            "idem_key": idem_key,
            "timeout_sec": min(max(timeout - 2.0, 5.0), 45.0),
        }
    ).encode("utf-8")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(f"{base}/use/{card_id}", data=body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            err_txt = exc.read(1024).decode("utf-8", "replace")
            return {"ok": False, "card_id": card_id, "outcome": "http_error", "http_status": int(exc.code), "error": err_txt}
        finally:
            exc.close()
    except Exception as exc:
        return {"ok": False, "card_id": card_id, "outcome": "transport_error", "error": str(exc)[:240]}

    run_id = str(data.get("run_id") or "")
    outcome = str(data.get("outcome") or ("ok" if data.get("ok") else "unknown"))
    if outcome == "unknown" and run_id:
        for _ in range(3):
            time.sleep(1.5)
            rreq = urllib.request.Request(
                f"{base}/receipt/{run_id}",
                headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
            )
            try:
                with opener.open(rreq, timeout=12.0) as rresp:
                    rdata = json.loads(rresp.read().decode("utf-8"))
                rec = rdata.get("receipt") or rdata
                if rec.get("outcome") and rec.get("outcome") != "unknown":
                    data = rdata
                    outcome = str(rec.get("outcome"))
                    break
            except Exception:
                continue

    out = data.get("output")
    if out is None and isinstance(data.get("receipt"), dict):
        out = data["receipt"].get("output")
    return {
        "ok": outcome == "ok" and bool(data.get("ok", True)),
        "card_id": card_id,
        "source": f"bazaar_use:{card_id}",
        "outcome": outcome,
        "run_id": run_id,
        "receipt_sig": data.get("receipt_sig") or (data.get("receipt") or {}).get("receipt_sig") or "",
        "paid_micros": int(data.get("paid_micros") or data.get("charged_micros") or 0),
        "output": out if isinstance(out, dict) else {},
    }


def _fetch_pricing_via_sibling_or_html(
    norm_url: str,
    *,
    fetch_mode: str = "auto",
    timeout: float = 15.0,
    caller: Optional[CallerFn] = None,
    html_fetcher: Optional[HttpFetchFn] = None,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
) -> Dict[str, Any]:
    """Invoke `us_zero_ram_web_markdown_fetch_live` first, with SSRF-safe HTML supplement hook."""
    trace = f"pd008-{uuid.uuid4().hex[:12]}"
    sibling_res: Optional[Dict[str, Any]] = None

    if caller is not None:
        sibling_res = caller(
            SIBLING_MARKDOWN_CARD_ID,
            {"url": norm_url, "max_chars": 32_000, "timeout": int(min(22, max(5, timeout)))},
            20_000,
            trace,
        )
    elif fetch_mode == "bazaar_use":
        sibling_res = _invoke_store_bazaar_use(
            SIBLING_MARKDOWN_CARD_ID,
            {"url": norm_url, "max_chars": 32_000, "timeout": int(min(22, max(5, timeout))), "include_tsa": False},
            20_000,
            trace,
            timeout=max(20.0, timeout + 8.0),
        )
    elif fetch_mode in ("auto", "runner"):
        sibling_res = _invoke_runner_markdown_fetch(norm_url, timeout=timeout)
        if sibling_res is None and fetch_mode == "auto" and os.environ.get("PD008_ALLOW_STORE_SIBLING_FALLBACK") == "1":
            sibling_res = _invoke_store_bazaar_use(
                SIBLING_MARKDOWN_CARD_ID,
                {"url": norm_url, "max_chars": 32_000, "timeout": int(min(22, max(5, timeout))), "include_tsa": False},
                20_000,
                trace,
                timeout=max(20.0, timeout + 8.0),
            )

    if sibling_res and isinstance(sibling_res.get("output"), dict):
        out = sibling_res["output"]
        st = int(out.get("http_status") or 0)
        md = str(out.get("markdown") or "")
        if sibling_res.get("ok") and out.get("ok") and 200 <= st < 400 and md:
            if _looks_like_waf(st, md):
                raise ValidationFailure("WAF_CHALLENGE_BLOCKED", f"Upstream WAF/CAPTCHA blocked pricing fetch (HTTP {st})")
            return {
                "transport": str(sibling_res.get("source") or f"bazaar:{SIBLING_MARKDOWN_CARD_ID}"),
                "used_cards": [SIBLING_MARKDOWN_CARD_ID],
                "sibling_witness": {
                    "card_id": SIBLING_MARKDOWN_CARD_ID,
                    "run_id": str(sibling_res.get("run_id") or ""),
                    "receipt_sig": str(sibling_res.get("receipt_sig") or ""),
                    "paid_micros": int(sibling_res.get("paid_micros") or 0),
                    "http_status": st,
                    "final_url": str(out.get("final_url") or norm_url),
                    "title": str(out.get("title") or ""),
                    "capture_sha256": str(out.get("capture_sha256") or ""),
                    "raw_body_sha256": str(out.get("raw_body_sha256") or ""),
                },
                "spend_micros": int(sibling_res.get("paid_micros") or 0),
                "markdown": md,
                "html": str(out.get("html") or ""),
                "title": str(out.get("title") or ""),
                "final_url": str(out.get("final_url") or norm_url),
                "http_status": st,
                "raw_body_sha256": str(out.get("raw_body_sha256") or _sha256_text(md)),
                "truncated": len(md) >= 31_500 or bool(out.get("raw_truncated")),
            }
        # If sibling explicitly returned an HTTP error or SSRF rejection, propagate fail-closed
        err_code = str(out.get("error") or sibling_res.get("error") or "")
        if "SSRF" in err_code or "VALIDATION" in err_code:
            raise ValidationFailure("SSRF_OR_INVALID_URL", str(out.get("detail") or err_code))
        if st >= 400 or st in _WAF_STATUSES:
            raise ValidationFailure("UPSTREAM_HTTP_ERROR", f"Upstream pricing URL returned HTTP {st}")

    # Direct SSRF-hardened HTML fallback (when caller is offline or fetch_mode == direct_ssrf)
    fetched = html_fetcher(norm_url, timeout) if html_fetcher else _safe_http_get_html(
        norm_url, timeout=timeout, dns_resolver=dns_resolver
    )
    if not fetched.get("ok"):
        raise ValidationFailure(
            "UPSTREAM_FETCH_FAILED",
            str(fetched.get("error") or f"HTTP {fetched.get('http_status') or 0}"),
        )
    html_body = str(fetched.get("html") or "")
    st = int(fetched.get("http_status") or 0)
    if _looks_like_waf(st, html_body):
        raise ValidationFailure("WAF_CHALLENGE_BLOCKED", f"Upstream WAF/CAPTCHA blocked pricing fetch (HTTP {st})")
    return {
        "transport": "direct_ssrf_html_get",
        "used_cards": [],
        "sibling_witness": None,
        "spend_micros": 0,
        "markdown": "",
        "html": html_body,
        "title": "",
        "final_url": str(fetched.get("final_url") or norm_url),
        "http_status": st,
        "raw_body_sha256": str(fetched.get("raw_body_sha256") or _sha256_text(html_body)),
        "truncated": bool(fetched.get("truncated")),
    }


def _looks_like_waf(status_code: int, body: str) -> bool:
    if status_code in _WAF_STATUSES:
        return True
    sample = (body or "")[:16_384]
    return any(p.search(sample) for p in _WAF_PATTERNS)


# ---------------------------------------------------------------------------
# HTML / Markdown / JSON-LD Pricing Parser & Decoy Stripper
# ---------------------------------------------------------------------------

_SKIP_HTML_TAGS = frozenset({"script", "style", "noscript", "svg", "template", "object", "embed", "nav"})
_DECOY_HTML_TAGS = frozenset({"del", "s", "strike"})
_BLOCK_HTML_TAGS = frozenset(
    {
        "p",
        "div",
        "section",
        "article",
        "li",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "dt",
        "dd",
        "br",
        "hr",
        "blockquote",
        "table",
        "thead",
        "tbody",
        "ul",
        "ol",
        "figure",
        "figcaption",
    }
)
_DECOY_CLASS_RE = re.compile(r"\b(?:line-through|strikethrough|strike-through|old-price|was-price|price-strike)\b", re.I)
_DECOY_STYLE_RE = re.compile(r"text-decoration(?:-line)?\s*:\s*[^;]*line-through", re.I)

_CURRENCY_SYMBOL_MAP = {
    "$": "USD",
    "US$": "USD",
    "USD": "USD",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
}

_CURRENCY_TOKEN_RE = re.compile(
    r"(?P<prefix>[+~]?)\s*"
    r"(?:"
    r"(?P<curr_sym>US\$|[$€£])\s*(?P<amt_a>[0-9][0-9,]*(?:\.[0-9]+)?)"
    r"|"
    r"(?P<curr_iso_pre>USD|EUR|GBP)\s*(?P<amt_b>[0-9][0-9,]*(?:\.[0-9]+)?)"
    r"|"
    r"(?P<amt_c>[0-9][0-9,]*(?:\.[0-9]+)?)\s*(?P<curr_iso_post>USD|EUR|GBP)\b"
    r")"
    r"(?P<trailing>[^\n]{0,95})",
    re.IGNORECASE,
)

_MD_STRIKE_RE = re.compile(r"~~(.*?)~~", re.S)
_HTML_INLINE_STRIKE_RE = re.compile(r"<(?:del|s|strike)\b[^>]*>(.*?)</(?:del|s|strike)>", re.S | re.I)
_DECOY_PROSE_RE = re.compile(
    r"\b(?:was|regularly|originally|down\s+from|list\s+price)\s+(?:US\$|[$€£]|USD|EUR|GBP)?\s*[0-9][0-9,]*(?:\.[0-9]+)?(?:\s*/\s*(?:mo|month|yr|year|user|seat))?",
    re.I,
)

_SEAT_UNIT_RE = re.compile(
    r"(?:/\s*|\bper\s+)(?:user|users|seat|seats|member|members|editor|editors|committer|committers|developer|developers|dev|agent|agents|license|licenses|collaborator|collaborators)\b",
    re.I,
)
_MAU_UNIT_RE = re.compile(
    r"(?:/\s*|\bper\s+)(?:monthly\s+active\s+users?|mau|active\s+users?)\b|\bmonthly\s+active\s+user\b",
    re.I,
)
_HOST_UNIT_RE = re.compile(
    r"(?:/\s*|\bper\s+)(?:(?:database|broker|client|dedicated|managed)\s+)*(?:host|hosts|server|servers|node|nodes|instance|instances|vm|vms)\b",
    re.I,
)
_GB_UNIT_RE = re.compile(
    r"(?:/\s*|\bper\s+)(?:[a-z]+\s+){0,4}(?:gb|tb|mb|gigabyte|terabyte)s?\b",
    re.I,
)
_CUSTOM_METRIC_UNIT_RE = re.compile(
    r"(?:/\s*|\bper\s+)(?:[0-9,]+[kmbKMB]?\s+)?(?:custom\s+metrics?|metrics?|credits?|errors?|spans?|replays?|events?|requests?|runs?|checks?|tasks?|monitors?|uptime\s+alerts?|alerts?|projects?|published\s+apps?|apps?|tables?|dbus?|invocations?|queries|redirects?|reads|writes|rows)\b"
    r"|\b(?:custom\s+metrics?|per\s+million|per\s+thousand|per\s+\$1,?000)\b",
    re.I,
)

_ADDON_HINT_RE = re.compile(
    r"\b(add-?ons?|whitelabel|white-?label|dedicated\s+cluster|workload\s+protection|threat\s+management|additional|per\s+additional)\b",
    re.I,
)
_TIER_NAME_HINT_RE = re.compile(
    r"\b(free|hobby|starter|basic|standard|pro|growth|team|business|scale|enterprise|plus|developer|essentials|premium|apm|infrastructure|logs|rum|flex|core|advanced)\b",
    re.I,
)
_SKIP_TIER_LABEL_RE = re.compile(
    r"^(?:popular|most\s+popular|recommended|best\s+value|starting\s+at|from|billed\s+yearly|billed\s+annually|billed\s+monthly|"
    r"annual\s+billing(?:\s+only)?|monthly\s+billing|start\s+(?:a\s+)?free\s+trial|get\s+started|contact\s+sales|let'?s\s+talk|"
    r"sign\s+up|start\s+deploying|learn\s+more|monthly|annually|custom|free\s+for\s+everyone)$",
    re.I,
)
_MARKETING_NOISE_RE = re.compile(
    r"\b(?:included\s+usage\s+credit|spend\s+management|raise[sd]?\s+\$|funding|valuation|revenue|arr|save\s+up\s+to|of\s+included)\b",
    re.I,
)


class _PricingCliffHTMLParser(HTMLParser):
    """Pure-stdlib HTML parser that strips `<del>`/`<s>`/`<strike>`/CSS-strikethrough decoys & `<nav>`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: List[str] = []
        self._decoy_stack: List[str] = []
        self._decoy_buf: List[str] = []
        self.decoy_snippets: List[str] = []
        self._in_ld = False
        self._ld_buf: List[str] = []
        self.ld_json_blocks: List[str] = []
        self._buf: List[str] = []
        self.lines: List[str] = []
        self.title = ""
        self._in_title = False
        self._title_buf: List[str] = []

    def _flush(self) -> None:
        txt = re.sub(r"\s+", " ", "".join(self._buf)).strip()
        if txt:
            self.lines.append(txt)
        self._buf.clear()

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            stype = amap.get("type", "").split(";", 1)[0].strip().lower()
            if stype == "application/ld+json" and not self._skip_stack:
                self._in_ld = True
                self._ld_buf.clear()
            else:
                self._skip_stack.append(t)
            return

        if self._skip_stack:
            if t in _SKIP_HTML_TAGS:
                self._skip_stack.append(t)
            return

        if t in _SKIP_HTML_TAGS:
            self._skip_stack.append(t)
            return

        is_decoy = (
            t in _DECOY_HTML_TAGS
            or bool(_DECOY_CLASS_RE.search(amap.get("class", "")))
            or bool(_DECOY_STYLE_RE.search(amap.get("style", "")))
        )
        if self._decoy_stack or is_decoy:
            self._decoy_stack.append(t)
            return

        if t == "title" and not self.title:
            self._in_title = True
            self._title_buf.clear()
        if t in _BLOCK_HTML_TAGS:
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._in_ld:
            self._in_ld = False
            raw = "".join(self._ld_buf).strip()
            if raw:
                self.ld_json_blocks.append(raw)
            self._ld_buf.clear()
            return

        if self._skip_stack:
            if t in self._skip_stack:
                idx = len(self._skip_stack) - 1 - self._skip_stack[::-1].index(t)
                del self._skip_stack[idx:]
            return

        if self._decoy_stack:
            if t in self._decoy_stack:
                idx = len(self._decoy_stack) - 1 - self._decoy_stack[::-1].index(t)
                del self._decoy_stack[idx:]
                if not self._decoy_stack:
                    decoy_txt = re.sub(r"\s+", " ", "".join(self._decoy_buf)).strip()
                    if decoy_txt:
                        self.decoy_snippets.append(decoy_txt)
                    self._decoy_buf.clear()
            return

        if t == "title" and self._in_title:
            self._in_title = False
            self.title = re.sub(r"\s+", " ", "".join(self._title_buf)).strip()
        if t in _BLOCK_HTML_TAGS:
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._in_ld:
            self._ld_buf.append(data)
            return
        if self._skip_stack:
            return
        if self._decoy_stack:
            self._decoy_buf.append(" " + data + " ")
            return
        if self._in_title:
            self._title_buf.append(data)
        self._buf.append(data)

    def close(self) -> None:
        super().close()
        self._flush()


def _merge_split_currency_lines(lines: List[str]) -> List[str]:
    """Merge HTML DOM splits like `'$'`, `'15'`, `'Per host, per month'` into clean lines."""
    merged: List[str] = []
    i = 0
    while i < len(lines):
        cur = lines[i].strip()
        if cur in ("$", "€", "£", "US$") and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if re.match(r"^[0-9][0-9,]*(?:\.[0-9]+)?$", nxt):
                combined = f"{cur}{nxt}"
                i += 2
                if i < len(lines) and re.match(r"^(?:/|per\b|billed\b|with\b)", lines[i].strip(), re.I):
                    combined = f"{combined} {lines[i].strip()}"
                    i += 1
                if i < len(lines) and re.match(r"^(?:per\s+month|per\s+year|monthly|annually)", lines[i].strip(), re.I):
                    combined = f"{combined} {lines[i].strip()}"
                    i += 1
                merged.append(combined)
                continue
        if re.match(r"^(?:US\$|[$€£])\s*[0-9]", cur) and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if re.match(r"^(?:/|per\b)", nxt, re.I) and len(nxt) <= 60:
                combined = f"{cur} {nxt}"
                i += 2
                if i < len(lines) and re.match(r"^(?:per\s+month|per\s+year|/mo\b|/yr\b)", lines[i].strip(), re.I):
                    combined = f"{combined} {lines[i].strip()}"
                    i += 1
                merged.append(combined)
                continue
        merged.append(cur)
        i += 1
    return merged


def _extract_decoy_records(snippets: Iterable[str]) -> List[Dict[str, str]]:
    decoys: List[Dict[str, str]] = []
    seen: set[str] = set()
    for snip in snippets:
        for m in _CURRENCY_TOKEN_RE.finditer(snip):
            raw = m.group(0).strip()
            sym = (m.group("curr_sym") or m.group("curr_iso_pre") or m.group("curr_iso_post") or "$").upper()
            curr = _CURRENCY_SYMBOL_MAP.get(sym, "USD")
            amt = (m.group("amt_a") or m.group("amt_b") or m.group("amt_c") or "").replace(",", "")
            if amt and raw not in seen:
                seen.add(raw)
                decoys.append({"raw": raw[:80], "currency": curr, "amount": amt, "reason": "strikethrough_decoy"})
    return decoys[:32]


def _strip_markdown_decoys(md_text: str) -> Tuple[str, List[Dict[str, str]]]:
    decoy_snippets: List[str] = []

    def _cap_md(m: re.Match[str]) -> str:
        decoy_snippets.append(m.group(1))
        return " "

    def _cap_html(m: re.Match[str]) -> str:
        decoy_snippets.append(re.sub(r"<[^>]+>", " ", m.group(1)))
        return " "

    cleaned = _HTML_INLINE_STRIKE_RE.sub(_cap_html, md_text)
    cleaned = _MD_STRIKE_RE.sub(_cap_md, cleaned)

    # Also strip explicit "was $X / regularly $X" anchor decoys when followed by an active price
    out_lines: List[str] = []
    for ln in cleaned.splitlines():
        if _DECOY_PROSE_RE.search(ln) and len(list(_CURRENCY_TOKEN_RE.finditer(ln))) >= 2:
            for dm in _DECOY_PROSE_RE.finditer(ln):
                decoy_snippets.append(dm.group(0))
            ln = _DECOY_PROSE_RE.sub(" ", ln)
        out_lines.append(ln)
    return "\n".join(out_lines), _extract_decoy_records(decoy_snippets)


def _classify_billing_unit(context: str, *, amount_frac: Fraction) -> Tuple[str, str]:
    """Return `(billing_unit, tier_kind)` for a price snippet."""
    ctx = " ".join((context or "").split())
    # Order matters: MAU/host/GB/custom-metric checks before generic per-seat unless user/seat/committer
    if _SEAT_UNIT_RE.search(ctx):
        return "per_seat", "plan"
    if _MAU_UNIT_RE.search(ctx):
        return "per_mau", "plan"
    if _HOST_UNIT_RE.search(ctx):
        return "per_host", "plan"
    if _GB_UNIT_RE.search(ctx):
        kind = "metered_overage" if amount_frac < Fraction(5, 1) else "plan"
        return "per_gb", kind
    if _CUSTOM_METRIC_UNIT_RE.search(ctx):
        if amount_frac < Fraction(1, 1) or re.search(
            r"(?:/\s*|\bper\s+)(?:1m|1k|10k|million|thousand|error|span|replay|event|request|redirect|read|write|task|dbu|gb|monitor|uptime\s+alert|alert|additional\s+project|project)\b",
            ctx,
            re.I,
        ) or _ADDON_HINT_RE.search(ctx):
            return "per_custom_metric", "metered_overage"
        return "per_custom_metric", "plan"
    if _ADDON_HINT_RE.search(ctx):
        return "flat", "addon"
    return "flat", "plan"


def _infer_billing_period(trailing: str, next_line: str = "") -> str:
    """Detect monthly vs annual vs quarterly vs weekly cadence without misreading 'per month billed yearly'."""
    t_low = (trailing or "").lower()
    # Direct unit suffix right after the number takes top priority
    head = t_low[:48]
    if re.search(r"(?:/\s*|\bper\s+)(?:mo|month|mth)\b|\bmonthly\b", head):
        return "month"
    if re.search(r"(?:/\s*|\bper\s+)(?:yr|year|annum)\b|\b(?:annually|yearly|per\s+year)\b", head):
        return "year"
    if re.search(r"(?:/\s*|\bper\s+)(?:qtr|quarter)\b|\bquarterly\b", head):
        return "quarter"
    if re.search(r"(?:/\s*|\bper\s+)(?:wk|week)\b|\bweekly\b", head):
        return "week"
    if re.search(r"(?:/\s*|\bper\s+)(?:hr|hour)\b", head):
        return "hour"
    full = f"{t_low} {next_line.lower()}".strip()
    if re.search(r"\b(?:per\s+month|/mo|/month)\b", full):
        return "month"
    if re.search(r"\b(?:per\s+year|/yr|/year|billed\s+annually|billed\s+yearly)\b", full) and "month" not in full:
        return "year"
    return "month"


def _normalize_to_monthly_usd(
    amount_frac: Fraction,
    currency: str,
    period: str,
    fx_rates: Mapping[str, Fraction],
) -> Fraction:
    rate = fx_rates.get(currency.upper(), Fraction(1, 1))
    usd_amt = amount_frac * rate
    if period == "year":
        return usd_amt / 12
    if period == "quarter":
        return usd_amt / 3
    if period == "week":
        return (usd_amt * 52) / 12
    if period == "hour":
        return usd_amt * 730
    return usd_amt


def _infer_tier_name(lines: Sequence[str], idx: int, default_label: str) -> str:
    for back in range(1, 5):
        if idx - back < 0:
            break
        cand = lines[idx - back].strip()
        # Strip markdown headings / bullet markers / links
        cand = re.sub(r"^#{1,6}\s+", "", cand)
        cand = re.sub(r"^[-*•]\s+", "", cand)
        cand = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cand).strip()
        if not cand or len(cand) > 52 or not re.search(r"[a-zA-Z0-9]", cand):
            continue
        if "$" in cand or "€" in cand or "£" in cand:
            continue
        if _SKIP_TIER_LABEL_RE.match(cand) or cand.lower() in ("then", "add-on", "addon", "—", "-"):
            continue
        if _TIER_NAME_HINT_RE.search(cand) or (1 <= len(cand.split()) <= 4 and not cand.endswith(".")):
            return cand
    return default_label


def _extract_tiers_from_json_node(
    node: Any,
    fx_rates: Mapping[str, Fraction],
    *,
    source_tag: str = "json",
) -> Tuple[List[Dict[str, Any]], str]:
    tiers: List[Dict[str, Any]] = []
    inferred_name = ""

    def walk(obj: Any) -> None:
        nonlocal inferred_name
        if isinstance(obj, list):
            for item in obj:
                walk(item)
            return
        if not isinstance(obj, dict):
            return

        otype = str(obj.get("@type") or "").lower()
        if not inferred_name and otype in ("softwareapplication", "product", "organization"):
            brand = obj.get("brand")
            if isinstance(brand, dict) and brand.get("name"):
                inferred_name = str(brand["name"]).strip()
            elif obj.get("name") and "pricing" not in str(obj["name"]).lower():
                inferred_name = str(obj["name"]).strip()

        # Skip AggregateOffer's highPrice/lowPrice outer wrapper; walk its priceSpecification list instead
        has_direct_price = any(
            k in obj and obj[k] is not None
            for k in ("monthly_usd", "price_monthly_usd", "annual_usd", "price_annual_usd", "price")
        )
        spec_raw = obj.get("priceSpecification")
        if has_direct_price:
            curr = str(obj.get("priceCurrency") or obj.get("currency") or "USD").strip().upper()
            curr = _CURRENCY_SYMBOL_MAP.get(curr, curr)
            if curr not in fx_rates:
                curr = "USD"
            name = str(obj.get("name") or obj.get("tier") or obj.get("plan") or obj.get("title") or "Plan").strip()
            spec_dict = spec_raw[0] if isinstance(spec_raw, list) and spec_raw and isinstance(spec_raw[0], dict) else (spec_raw if isinstance(spec_raw, dict) else {})
            spec_unit = str(spec_dict.get("unitText") or "")
            ref_q = obj.get("referenceQuantity") if isinstance(obj.get("referenceQuantity"), dict) else (
                spec_dict.get("referenceQuantity") if isinstance(spec_dict.get("referenceQuantity"), dict) else {}
            )
            unit_code = str(ref_q.get("unitCode") or obj.get("unitCode") or "").upper()
            dur_str = str(
                spec_dict.get("billingDuration")
                or spec_dict.get("unitText")
                or obj.get("interval")
                or obj.get("billing_period")
                or ""
            ).lower()

            monthly_usd_frac: Optional[Fraction] = None
            orig_amt_frac: Optional[Fraction] = None
            period = "month"

            if obj.get("monthly_usd") is not None or obj.get("price_monthly_usd") is not None:
                raw_v = obj.get("monthly_usd", obj.get("price_monthly_usd"))
                try:
                    orig_amt_frac = _parse_fraction(raw_v, "monthly_usd")
                    monthly_usd_frac = orig_amt_frac
                    curr = "USD"
                except ValidationFailure:
                    pass
            elif obj.get("annual_usd") is not None or obj.get("price_annual_usd") is not None:
                raw_v = obj.get("annual_usd", obj.get("price_annual_usd"))
                try:
                    orig_amt_frac = _parse_fraction(raw_v, "annual_usd")
                    monthly_usd_frac = orig_amt_frac / 12
                    period = "year"
                    curr = "USD"
                except ValidationFailure:
                    pass
            else:
                raw_p = spec_dict.get("price") if isinstance(spec_dict, dict) and spec_dict.get("price") is not None else obj.get("price")
                if raw_p is not None and not isinstance(raw_p, bool):
                    try:
                        orig_amt_frac = _parse_fraction(raw_p, "price")
                        if unit_code in ("ANN", "YR", "YEAR", "P1Y") or (
                            ("year" in dur_str or "annual" in dur_str)
                            and "per month" not in dur_str
                            and "billed yearly" not in dur_str
                        ):
                            period = "year"
                        monthly_usd_frac = _normalize_to_monthly_usd(orig_amt_frac, curr, period, fx_rates)
                    except ValidationFailure:
                        pass

            if monthly_usd_frac is not None and orig_amt_frac is not None:
                ctx = f"{name} {spec_unit} {obj.get('billing_unit') or ''} {obj.get('description') or ''} {dur_str}"
                bunit, tkind = _classify_billing_unit(ctx, amount_frac=monthly_usd_frac)
                if obj.get("billing_unit"):
                    raw_bu = str(obj["billing_unit"]).strip().lower()
                    if raw_bu in ("per_seat", "per_user", "per_mau", "per_host", "per_gb", "per_custom_metric", "flat"):
                        bunit = "per_seat" if raw_bu == "per_user" else raw_bu
                annual_usd_frac = monthly_usd_frac * 12
                tiers.append(
                    {
                        "name": name,
                        "original_currency": curr,
                        "original_amount": _frac_to_decimal_str(orig_amt_frac, max_decimals=6),
                        "original_period": period,
                        "monthly_usd": _frac_float(monthly_usd_frac, decimals=4),
                        "annual_usd": _frac_float(annual_usd_frac, decimals=4),
                        "monthly_usd_exact": _frac_to_decimal_str(monthly_usd_frac, max_decimals=6),
                        "annual_usd_exact": _frac_to_decimal_str(annual_usd_frac, max_decimals=6),
                        "monthly_usd_fraction": f"{monthly_usd_frac.numerator}/{monthly_usd_frac.denominator}",
                        "billing_unit": bunit,
                        "tier_kind": tkind,
                        "source": source_tag,
                    }
                )

        for v in obj.values():
            if isinstance(v, (dict, list)):
                walk(v)

    walk(node)
    return tiers, inferred_name


def _extract_tiers_from_lines(
    lines: Sequence[str],
    fx_rates: Mapping[str, Fraction],
    *,
    source_tag: str,
) -> List[Dict[str, Any]]:
    tiers: List[Dict[str, Any]] = []
    for idx, raw_line in enumerate(lines):
        line = " ".join(raw_line.split())
        if not line or len(line) > 260:
            continue
        if _MARKETING_NOISE_RE.search(line) and "per " not in line.lower() and "/mo" not in line.lower():
            continue
        next_line = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
        # Deduplicate exact responsive-UI repeats like "$10 per user/month$10 per user/month"
        half = len(line) // 2
        if half >= 6 and line[:half] == line[half:]:
            line = line[:half]

        matches = list(_CURRENCY_TOKEN_RE.finditer(line))
        if not matches:
            continue
        for m in matches:
            prefix = (m.group("prefix") or "").strip()
            if prefix == "~":
                continue
            # Reject unit denominators like "Per $1,000 in cloud/SaaS spend"
            before = line[: m.start()].rstrip().lower()
            if before.endswith(("per", "of", "up to", "over", "under", "save", "from")) and "starting" not in before:
                if before.endswith(("per", "up to", "save")):
                    continue
            # Skip parenthetical on-demand secondary anchor like "($3.70 on demand)" when primary price exists
            if before.endswith("(") and "on demand" in (m.group("trailing") or "").lower():
                continue
            # Skip non-pricing included credits / feature limits like "$20 of included usage credit"
            if "included" in (m.group("trailing") or "").lower() and prefix != "+":
                if not re.search(r"(?:/\s*|\bper\s+)(?:mo|month|yr|year|user|seat|gb|tb|host)\b", m.group("trailing") or "", re.I):
                    continue

            sym_raw = (m.group("curr_sym") or m.group("curr_iso_pre") or m.group("curr_iso_post") or "$").upper()
            curr = _CURRENCY_SYMBOL_MAP.get(sym_raw, "USD")
            amt_str = (m.group("amt_a") or m.group("amt_b") or m.group("amt_c") or "").replace(",", "")
            if not amt_str:
                continue
            try:
                orig_amt_frac = _parse_fraction(amt_str, "extracted_price")
            except ValidationFailure:
                continue
            trailing = (m.group("trailing") or "").strip()

            next_has_price = bool(_CURRENCY_TOKEN_RE.search(next_line)) if next_line else False
            safe_next = next_line if (next_line and len(next_line) < 60 and not next_has_price) else ""
            # Require either a pricing period/unit signal OR a clear tier heading nearby (to ignore random "$" in prose)
            near_ctx = f"{line} {safe_next}".strip()
            has_period_or_unit = bool(
                re.search(
                    r"(?:/\s*|\bper\s+)(?:[a-z0-9,]+\s+){0,4}(?:mo|month|yr|year|user|seat|member|committer|host|server|mau|gb|tb|credit|error|span|replay|event|request|run|check|task|monitor|project|app|table|dbu|invocation|redirect|read|write|metric)\b"
                    r"|\b(?:monthly|annually|yearly|billed\s+yearly|billed\s+annually|billed\s+monthly|month-to-month|free)\b",
                    near_ctx,
                    re.I,
                )
            )
            inline_label = re.sub(r"\b(?:starting\s+at|from|only)\s*$", "", line[: m.start()], flags=re.I).strip(" :-–—|(+")
            inline_label = re.sub(r"\($", "", inline_label).strip()
            tname = ""
            if (
                inline_label
                and "$" not in inline_label
                and "€" not in inline_label
                and "£" not in inline_label
                and 2 <= len(inline_label) <= 44
                and re.search(r"[a-zA-Z0-9]", inline_label)
                and not _SKIP_TIER_LABEL_RE.match(inline_label)
                and inline_label.lower() not in ("then", "add-on", "addon")
            ):
                tname = inline_label
            if not tname:
                tname = _infer_tier_name(lines, idx, "")
            if not has_period_or_unit and not tname:
                continue
            if orig_amt_frac > 0 and not has_period_or_unit and len(line) > 50:
                continue

            # Ignore multi-price prose comparisons like "$20 with annual billing, $24 month-to-month" on the secondary token
            if m.start() > 0 and "annual billing" in before and "month-to-month" in trailing.lower():
                continue

            period = _infer_billing_period(trailing, next_line=safe_next)
            monthly_usd_frac = _normalize_to_monthly_usd(orig_amt_frac, curr, period, fx_rates)
            annual_usd_frac = monthly_usd_frac * 12

            # Guard against false micro numbers unless explicit per-unit / metered cliff
            bunit, tkind = _classify_billing_unit(m.group(0), amount_frac=monthly_usd_frac)
            if bunit == "flat" and safe_next:
                bunit, tkind = _classify_billing_unit(f"{m.group(0)} {safe_next}", amount_frac=monthly_usd_frac)
            if prefix == "+":
                if bunit == "flat":
                    continue
                tkind = "metered_overage"
            if period == "hour" or re.match(r"^(?:then|add-?on)\b", line, re.I):
                tkind = "metered_overage" if bunit != "flat" else "addon"
            if monthly_usd_frac > 0 and monthly_usd_frac < Fraction(1, 1) and tkind == "plan" and bunit == "flat":
                continue

            if not tname:
                if bunit != "flat":
                    tname = f"{bunit.replace('_', ' ').title()} ({curr} {amt_str})"
                else:
                    tname = f"Tier {curr} {amt_str}"

            tiers.append(
                {
                    "name": tname,
                    "original_currency": curr,
                    "original_amount": _frac_to_decimal_str(orig_amt_frac, max_decimals=6),
                    "original_period": period,
                    "monthly_usd": _frac_float(monthly_usd_frac, decimals=4),
                    "annual_usd": _frac_float(annual_usd_frac, decimals=4),
                    "monthly_usd_exact": _frac_to_decimal_str(monthly_usd_frac, max_decimals=6),
                    "annual_usd_exact": _frac_to_decimal_str(annual_usd_frac, max_decimals=6),
                    "monthly_usd_fraction": f"{monthly_usd_frac.numerator}/{monthly_usd_frac.denominator}",
                    "billing_unit": bunit,
                    "tier_kind": tkind,
                    "source": source_tag,
                }
            )
    return tiers


def _dedupe_tiers(tiers: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate identical tiers while preserving JSON-LD / HTML priority order."""
    out: List[Dict[str, Any]] = []
    seen_exact: set[Tuple[str, str, str, str]] = set()
    for t in tiers:
        key = (
            str(t.get("name") or "").strip().lower(),
            str(t.get("monthly_usd_fraction") or ""),
            str(t.get("billing_unit") or "flat"),
            str(t.get("tier_kind") or "plan"),
        )
        if key in seen_exact:
            continue
        seen_exact.add(key)
        out.append(t)
    return out


def _infer_incumbent_name(explicit: str, ld_name: str, html_title: str, url: str) -> str:
    if explicit.strip():
        return explicit.strip()[:120]
    if ld_name.strip():
        return ld_name.strip()[:120]
    host_root = ""
    if url:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        host_root = host.split(".", 1)[0] if host else ""
    if html_title.strip():
        parts = [p.strip() for p in re.split(r"[|–—:]", html_title) if p.strip()]
        if host_root:
            for seg in parts:
                if host_root in seg.lower() and len(seg) <= 32:
                    cleaned_seg = re.sub(r"\bpricing\b|\bplans?\b", "", seg, flags=re.I).strip()
                    if cleaned_seg:
                        return cleaned_seg
        cleaned = re.sub(r"\bpricing\b|\bplans?\b", "", html_title, flags=re.I)
        cleaned = re.sub(r"^[\s\-–—|:]+|[\s\-–—|:]+$", "", cleaned).strip()
        if cleaned and len(cleaned) <= 45:
            return cleaned
    if host_root:
        return host_root.capitalize()
    return "SaaS Incumbent"


def _parse_pricing_html(raw_html: str, fx_rates: Mapping[str, Fraction]) -> Dict[str, Any]:
    parser = _PricingCliffHTMLParser()
    parser.feed(raw_html)
    parser.close()

    ld_tiers: List[Dict[str, Any]] = []
    ld_name = ""
    for blk in parser.ld_json_blocks:
        try:
            obj = json.loads(blk)
        except Exception:
            continue
        found_t, found_n = _extract_tiers_from_json_node(obj, fx_rates, source_tag="json_ld")
        ld_tiers.extend(found_t)
        if not ld_name and found_n:
            ld_name = found_n

    lines = _merge_split_currency_lines(parser.lines)
    text_tiers = _extract_tiers_from_lines(lines, fx_rates, source_tag="html_text")
    decoys = _extract_decoy_records(parser.decoy_snippets)
    merged = _dedupe_tiers([*ld_tiers, *text_tiers])
    return {
        "tiers": merged,
        "stripped_decoys": decoys,
        "ld_name": ld_name,
        "title": parser.title,
    }


def _parse_pricing_markdown(raw_md: str, fx_rates: Mapping[str, Fraction]) -> Dict[str, Any]:
    cleaned_md, decoys = _strip_markdown_decoys(raw_md)
    raw_lines = [ln.strip() for ln in cleaned_md.splitlines() if ln.strip()]
    lines = _merge_split_currency_lines(raw_lines)
    tiers = _dedupe_tiers(_extract_tiers_from_lines(lines, fx_rates, source_tag="markdown"))
    title = ""
    for ln in raw_lines[:12]:
        if ln.startswith("# "):
            title = ln[2:].strip()
            break
    return {
        "tiers": tiers,
        "stripped_decoys": decoys,
        "ld_name": "",
        "title": title,
    }


# ---------------------------------------------------------------------------
# SQLite WAL 7-Day ArchiveCache
# ---------------------------------------------------------------------------


def _resolve_cache_db_path() -> Path:
    env_p = os.environ.get("PD008_ARCHIVE_CACHE_DB", "").strip()
    if env_p:
        return Path(env_p)
    local_state = Path(__file__).resolve().parent / ".state"
    try:
        local_state.mkdir(parents=True, exist_ok=True)
        if os.access(local_state, os.W_OK):
            return local_state / "pd008_archive_cache.sqlite3"
    except Exception:
        pass
    return Path(tempfile.gettempdir()) / "pd008_archive_cache.sqlite3"


def _init_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pricing_archive_cache (
            cache_key TEXT PRIMARY KEY,
            pricing_sha256 TEXT NOT NULL,
            captured_at_utc TEXT NOT NULL,
            expires_at REAL NOT NULL,
            payload_json TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


def _cache_get(db_path: Path, cache_key: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        if not db_path.is_file():
            return None
        with contextlib.closing(_init_cache_conn(db_path)) as conn:
            row = conn.execute(
                "SELECT expires_at, payload_json FROM pricing_archive_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            expires_at, payload_json = float(row[0]), str(row[1])
            if expires_at < now:
                conn.execute("DELETE FROM pricing_archive_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            conn.execute("UPDATE pricing_archive_cache SET hits = hits + 1 WHERE cache_key = ?", (cache_key,))
            conn.commit()
            return json.loads(payload_json)


def _cache_put(db_path: Path, cache_key: str, pricing_sha256: str, captured_at_utc: str, ttl_sec: int, payload: Dict[str, Any]) -> None:
    if ttl_sec <= 0 or not payload.get("ok"):
        return
    now = time.time()
    raw = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    with _CACHE_LOCK:
        with contextlib.closing(_init_cache_conn(db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pricing_archive_cache
                    (cache_key, pricing_sha256, captured_at_utc, expires_at, payload_json, hits)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (cache_key, pricing_sha256, captured_at_utc, now + ttl_sec, raw),
            )
            conn.commit()


# ---------------------------------------------------------------------------
# Main Extraction & Exact-Fraction Calculation Engine
# ---------------------------------------------------------------------------


def _fail_response(code: str, detail: str, *, pricing_url: str = "") -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "outcome": "fail",
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": code,
        "detail": detail,
        "pricing_url": pricing_url,
        "paid_micros": 0,
        "spend_micros": 0,
        "billing": {
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "discount_pct": 0,
            "tier": "fail_closed_zero_charge",
            "verified_only": True,
            "fail_closed": True,
        },
        "pitfall_note": f"{code}: {detail}"[:240],
    }


def _strip_gateway_metadata(raw_inputs: Mapping[str, Any]) -> Dict[str, Any]:
    return {str(k): v for k, v in raw_inputs.items() if not str(k).startswith("_")}


def _tier_annual_for_seats(
    tier: Mapping[str, Any],
    *,
    seat_count: int,
    unit_count: Optional[int],
    scale_unit_cliffs_by_seats: bool,
) -> Tuple[Fraction, int, str]:
    monthly_frac = Fraction(str(tier["monthly_usd_fraction"]))
    bunit = str(tier.get("billing_unit") or "flat")
    if bunit == "per_seat":
        return monthly_frac * seat_count * 12, seat_count, "per_seat * seat_count"
    if unit_count is not None and bunit != "flat":
        return monthly_frac * unit_count * 12, unit_count, f"{bunit} * unit_count"
    if scale_unit_cliffs_by_seats and bunit in ("per_host", "per_mau"):
        return monthly_frac * seat_count * 12, seat_count, f"{bunit} * seat_count"
    return monthly_frac * 12, 1, f"{bunit} * 1"


def extract_saas_pricing_cliff(
    inputs: Mapping[str, Any],
    *,
    caller: Optional[CallerFn] = None,
    html_fetcher: Optional[HttpFetchFn] = None,
    dns_resolver: Optional[Callable[[str, int], List[Any]]] = None,
    cache_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Extract SaaS pricing cliffs, strip decoy tiers, normalize FX/periods, and compute exact Fraction Idiot-Index."""
    if not isinstance(inputs, Mapping):
        return _fail_response("INVALID_INPUT", f"Input must be a JSON object, got {type(inputs).__name__}")

    clean = _strip_gateway_metadata(inputs)
    unknown = sorted(set(clean.keys()) - ALLOWED_INPUT_KEYS)
    if unknown:
        return _fail_response("UNKNOWN_INPUT_KEYS", f"Unsupported input keys: {unknown}")

    raw_url = str(clean.get("pricing_url") or "").strip()
    raw_html = clean.get("pricing_html")
    raw_md = clean.get("pricing_markdown") if clean.get("pricing_markdown") is not None else clean.get("markdown")
    raw_json = clean.get("pricing_json")

    if not raw_url and not raw_html and not raw_md and raw_json is None:
        return _fail_response(
            "MISSING_PRICING_SOURCE",
            "Provide at least one of pricing_url, pricing_html, pricing_markdown, or pricing_json",
        )

    try:
        seat_count = _parse_int(clean.get("seat_count", DEFAULT_SEAT_COUNT), "seat_count", min_val=1, max_val=MAX_SEAT_COUNT)
        unit_count = (
            _parse_int(clean["unit_count"], "unit_count", min_val=1, max_val=MAX_SEAT_COUNT)
            if clean.get("unit_count") is not None
            else None
        )
        selfhost_monthly_frac = (
            _parse_fraction(clean["selfhost_monthly_usd"], "selfhost_monthly_usd", allow_zero=False)
            if clean.get("selfhost_monthly_usd") is not None
            else DEFAULT_SELFHOST_MONTHLY_USD
        )
        cache_ttl = _parse_int(clean.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC), "cache_ttl_sec", min_val=MIN_CACHE_TTL_SEC, max_val=MAX_CACHE_TTL_SEC)
        timeout_sec = float(_parse_fraction(clean.get("timeout_sec", 15), "timeout_sec", allow_zero=False))
        timeout_sec = max(3.0, min(timeout_sec, 35.0))
        fee_bps = _parse_int(clean.get("clearing_fee_bps", DEFAULT_CLEARING_FEE_BPS), "clearing_fee_bps", min_val=0, max_val=5000)

        fx_rates: Dict[str, Fraction] = dict(DEFAULT_FX_RATES)
        if isinstance(clean.get("fx_rates"), Mapping):
            for k, v in clean["fx_rates"].items():
                cur = str(k).strip().upper()
                if cur in ("USD", "EUR", "GBP"):
                    fx_rates[cur] = _parse_fraction(v, f"fx_rates.{cur}", allow_zero=False)
    except ValidationFailure as exc:
        return _fail_response(exc.code, exc.detail, pricing_url=raw_url)

    force_live = bool(clean.get("force_live", False) or clean.get("bypass_cache", False))
    scale_by_seats = bool(clean.get("scale_unit_cliffs_by_seats", False))
    fetch_mode = str(clean.get("fetch_mode") or "auto").strip().lower()
    if fetch_mode not in ("auto", "runner", "bazaar_use", "direct_ssrf"):
        return _fail_response("INVALID_FETCH_MODE", f"Unsupported fetch_mode: {fetch_mode!r}", pricing_url=raw_url)

    norm_url = ""
    if raw_url:
        try:
            norm_url, _host, _ips = validate_public_url(raw_url, dns_resolver=dns_resolver)
        except ValidationFailure as exc:
            return _fail_response(exc.code, exc.detail, pricing_url=raw_url)

    # Check ArchiveCache BEFORE external network calls (7d 100%/10%)
    cache_source_id: Dict[str, Any] = {
        "extractor_sha256": _EXTRACTOR_SHA256,
        "pricing_url": norm_url,
        "pricing_html_sha256": _sha256_text(str(raw_html)) if raw_html is not None else "",
        "pricing_markdown_sha256": _sha256_text(str(raw_md)) if raw_md is not None else "",
        "pricing_json_sha256": _sha256_json(raw_json) if raw_json is not None else "",
        "seat_count": seat_count,
        "unit_count": unit_count,
        "scale_unit_cliffs_by_seats": scale_by_seats,
        "selfhost_monthly_usd": _frac_to_decimal_str(selfhost_monthly_frac),
        "fx_rates": {k: _frac_to_decimal_str(v) for k, v in sorted(fx_rates.items())},
        "incumbent_name": str(clean.get("incumbent_name") or "").strip(),
    }
    cache_key = _sha256_json(cache_source_id)
    db_path = cache_db_path or _resolve_cache_db_path()

    use_cache = (cache_db_path is not None) or (caller is None and html_fetcher is None)
    if not force_live and use_cache:
        cached = _cache_get(db_path, cache_key)
        if cached is not None and cached.get("ok"):
            orig_cap = str((cached.get("archive_cache") or {}).get("original_captured_at_utc") or cached.get("extracted_at_utc") or utc_now_iso())
            cached["archive_cache"] = {
                "enabled": True,
                "ttl_sec": cache_ttl,
                "cache_hit": True,
                "hit_source": "archive_cache_7d",
                "original_captured_at_utc": orig_cap,
            }
            cached["billing"] = {
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "discount_pct": 90,
                "tier": "archive_cache_10pct",
                "verified_only": True,
            }
            cached["paid_micros"] = CACHE_HIT_PRICE_MICROS
            cached["spend_micros"] = 0
            return cached

    # Acquire & parse source payload
    tiers: List[Dict[str, Any]] = []
    stripped_decoys: List[Dict[str, str]] = []
    ld_name = ""
    html_title = ""
    source_kind = ""
    transport = "offline_input"
    used_cards: List[str] = []
    sibling_witness: Optional[Dict[str, Any]] = None
    spend_micros = 0
    raw_source_sha256 = ""
    final_url = norm_url

    if raw_json is not None:
        try:
            parsed_json = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
        except Exception as exc:
            return _fail_response("INVALID_PRICING_JSON", f"Failed to parse pricing_json: {exc}", pricing_url=raw_url)
        tiers, ld_name = _extract_tiers_from_json_node(parsed_json, fx_rates, source_tag="json")
        source_kind = "offline_json"
        raw_source_sha256 = _sha256_json(parsed_json)

    if raw_html is not None:
        if not isinstance(raw_html, str) or not raw_html.strip():
            return _fail_response("EMPTY_PRICING_HTML", "pricing_html must be a non-empty string")
        h_res = _parse_pricing_html(raw_html, fx_rates)
        tiers = _dedupe_tiers([*tiers, *h_res["tiers"]])
        stripped_decoys.extend(h_res["stripped_decoys"])
        ld_name = ld_name or h_res["ld_name"]
        html_title = html_title or h_res["title"]
        source_kind = source_kind or "offline_html"
        raw_source_sha256 = raw_source_sha256 or _sha256_text(raw_html)

    if raw_md is not None:
        if not isinstance(raw_md, str) or not raw_md.strip():
            return _fail_response("EMPTY_PRICING_MARKDOWN", "pricing_markdown must be a non-empty string")
        m_res = _parse_pricing_markdown(raw_md, fx_rates)
        tiers = _dedupe_tiers([*tiers, *m_res["tiers"]])
        stripped_decoys.extend(m_res["stripped_decoys"])
        html_title = html_title or m_res["title"]
        source_kind = source_kind or "offline_markdown"
        raw_source_sha256 = raw_source_sha256 or _sha256_text(raw_md)

    if not tiers and norm_url:
        try:
            fetched = _fetch_pricing_via_sibling_or_html(
                norm_url,
                fetch_mode=fetch_mode,
                timeout=timeout_sec,
                caller=caller,
                html_fetcher=html_fetcher,
                dns_resolver=dns_resolver,
            )
        except ValidationFailure as exc:
            return _fail_response(exc.code, exc.detail, pricing_url=norm_url)

        transport = fetched["transport"]
        used_cards = list(fetched["used_cards"])
        sibling_witness = fetched["sibling_witness"]
        spend_micros = int(fetched["spend_micros"] or 0)
        final_url = fetched["final_url"]
        raw_source_sha256 = fetched["raw_body_sha256"]
        html_title = fetched.get("title") or ""

        if fetched.get("html"):
            h_res = _parse_pricing_html(fetched["html"], fx_rates)
            tiers = h_res["tiers"]
            stripped_decoys.extend(h_res["stripped_decoys"])
            ld_name = h_res["ld_name"]
            html_title = html_title or h_res["title"]
            source_kind = "live_html"
        elif fetched.get("markdown"):
            m_res = _parse_pricing_markdown(fetched["markdown"], fx_rates)
            tiers = m_res["tiers"]
            stripped_decoys.extend(m_res["stripped_decoys"])
            html_title = html_title or m_res["title"]
            source_kind = "live_sibling_markdown"

            # If sibling markdown truncated before reaching pricing cards (e.g. >32KB nav on Datadog)
            # or found zero paid tiers, supplement with SSRF-hardened raw HTML extraction while
            # retaining sibling witness provenance.
            paid_so_far = [t for t in tiers if Fraction(t["monthly_usd_fraction"]) > 0]
            if not paid_so_far and (fetched.get("truncated") or len(fetched["markdown"]) >= 31_000):
                supp = html_fetcher(final_url, timeout_sec) if html_fetcher else _safe_http_get_html(
                    final_url, timeout=timeout_sec, dns_resolver=dns_resolver
                )
                if supp.get("ok") and supp.get("html") and not _looks_like_waf(int(supp.get("http_status") or 0), str(supp["html"])):
                    h_res = _parse_pricing_html(str(supp["html"]), fx_rates)
                    tiers = _dedupe_tiers([*tiers, *h_res["tiers"]])
                    stripped_decoys.extend(h_res["stripped_decoys"])
                    ld_name = ld_name or h_res["ld_name"]
                    html_title = html_title or h_res["title"]
                    raw_source_sha256 = str(supp.get("raw_body_sha256") or raw_source_sha256)
                    source_kind = "live_sibling_markdown_plus_html"

    # Fail closed if zero paid structured tiers were extracted
    paid_tiers = [t for t in tiers if Fraction(t["monthly_usd_fraction"]) > 0]
    if not paid_tiers:
        return _fail_response(
            "NO_PAID_PRICING_TIERS_EXTRACTED",
            "No valid paid pricing tiers could be extracted from the pricing source ($0 fail-closed).",
            pricing_url=final_url,
        )

    paid_plans = [t for t in paid_tiers if t.get("tier_kind", "plan") == "plan"] or paid_tiers
    named_plans = [
        t
        for t in paid_plans
        if t.get("source") in ("json", "json_ld") or _TIER_NAME_HINT_RE.search(str(t.get("name") or ""))
    ] or paid_plans
    # Rank candidate plans deterministically by annual USD cost at given seat_count, preferring structured JSON/JSON-LD & named plan tiers
    selected_tier = max(
        named_plans,
        key=lambda t: (
            _tier_annual_for_seats(t, seat_count=seat_count, unit_count=unit_count, scale_unit_cliffs_by_seats=scale_by_seats)[0],
            1 if t.get("source") in ("json", "json_ld") else 0,
            1 if t.get("billing_unit") == "per_seat" else 0,
            str(t.get("name") or ""),
        ),
    )

    annual_inc_frac, multiplier_applied, multiplier_reason = _tier_annual_for_seats(
        selected_tier,
        seat_count=seat_count,
        unit_count=unit_count,
        scale_unit_cliffs_by_seats=scale_by_seats,
    )
    monthly_unit_frac = Fraction(selected_tier["monthly_usd_fraction"])
    monthly_inc_frac = monthly_unit_frac * multiplier_applied
    selfhost_annual_frac = selfhost_monthly_frac * 12

    if annual_inc_frac <= 0:
        return _fail_response("NON_POSITIVE_INCUMBENT_ANNUAL", "Computed annual incumbent cost must be > 0", pricing_url=final_url)

    idiot_index_frac = annual_inc_frac / selfhost_annual_frac
    tco_collapse_frac = ((annual_inc_frac - selfhost_annual_frac) / annual_inc_frac) * 100

    # Aggregate cliff summary across all extracted tiers
    cliff_types = sorted({str(t.get("billing_unit") or "flat") for t in paid_tiers})
    cliffs_detected: List[Dict[str, Any]] = []
    for unit_name in cliff_types:
        unit_tiers = [t for t in paid_tiers if t.get("billing_unit") == unit_name]
        top_u = max(unit_tiers, key=lambda t: Fraction(t["monthly_usd_fraction"]))
        u_monthly = Fraction(top_u["monthly_usd_fraction"])
        cliffs_detected.append(
            {
                "cliff_type": unit_name,
                "tier_count": len(unit_tiers),
                "representative_tier": top_u["name"],
                "unit_monthly_usd": _frac_float(u_monthly, decimals=6),
                "projected_50_units_annual_usd": _frac_float(u_monthly * 50 * 12, decimals=2),
            }
        )

    incumbent_name = _infer_incumbent_name(
        str(clean.get("incumbent_name") or ""),
        ld_name,
        html_title,
        final_url,
    )
    billing_unit = str(selected_tier.get("billing_unit") or "flat")
    currencies_detected = sorted({str(t.get("original_currency") or "USD") for t in tiers})

    exact_fractions = {
        "seat_count": seat_count,
        "unit_multiplier": multiplier_applied,
        "multiplier_reason": multiplier_reason,
        "selected_unit_monthly_usd": _frac_entry(monthly_unit_frac, max_decimals=6),
        "monthly_incumbent_usd": _frac_entry(monthly_inc_frac, max_decimals=6),
        "annual_incumbent_usd": _frac_entry(annual_inc_frac, max_decimals=6),
        "selfhost_monthly_usd": _frac_entry(selfhost_monthly_frac, max_decimals=6),
        "selfhost_annual_usd": _frac_entry(selfhost_annual_frac, max_decimals=6),
        "annual_savings_usd": _frac_entry(annual_inc_frac - selfhost_annual_frac, max_decimals=6),
        "idiot_index": _frac_entry(idiot_index_frac, max_decimals=6),
        "tco_collapse_pct": _frac_entry(tco_collapse_frac, max_decimals=6),
    }

    # Trim tiers list cleanly so response stays compact well under 220 KB fulfill limit
    clean_tiers = [
        {
            "name": t["name"],
            "original_currency": t["original_currency"],
            "original_amount": t["original_amount"],
            "original_period": t["original_period"],
            "monthly_usd": t["monthly_usd"],
            "annual_usd": t["annual_usd"],
            "monthly_usd_exact": t["monthly_usd_exact"],
            "billing_unit": t["billing_unit"],
            "tier_kind": t["tier_kind"],
            "source": t["source"],
        }
        for t in tiers[:40]
    ]

    canonical_snapshot = {
        "incumbent_name": incumbent_name,
        "pricing_url": final_url,
        "source_kind": source_kind,
        "raw_source_sha256": raw_source_sha256,
        "billing_unit": billing_unit,
        "seat_count": seat_count,
        "selected_tier": selected_tier["name"],
        "tiers": clean_tiers,
        "cliffs_detected": cliffs_detected,
        "stripped_decoys": stripped_decoys[:20],
        "exact_fractions": exact_fractions,
    }
    pricing_sha256 = _sha256_json(canonical_snapshot)
    now_utc = utc_now_iso()

    pay_to = str(clean.get("pay_to") or DEFAULT_PAY_TO).strip()
    pd005_invoice_input = {
        "baseline_vendor": incumbent_name,
        "routed_vendor": "Clean-Room Self-Hosted Baseline ($6/mo)",
        "baseline_amount_usd": exact_fractions["annual_incumbent_usd"]["decimal"],
        "routed_amount_usd": exact_fractions["selfhost_annual_usd"]["decimal"],
        "workload_type": "saas_pricing_cliff_demolition",
        "subject": f"pd008:{incumbent_name[:60]}:{seat_count}seats:{pricing_sha256[:12]}",
        "clearing_fee_bps": fee_bps,
        "pay_to": pay_to,
        "include_tsa": False,
    }

    result: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "outcome": "ok",
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "incumbent_name": incumbent_name,
        "pricing_url": final_url,
        "source_kind": source_kind,
        "transport": transport,
        "billing_unit": billing_unit,
        "cliff_types_detected": cliff_types,
        "cliffs_detected": cliffs_detected,
        "currencies_detected": currencies_detected,
        "fx_rates_used": {k: _frac_to_decimal_str(v) for k, v in sorted(fx_rates.items())},
        "seat_count": seat_count,
        "unit_multiplier": multiplier_applied,
        "selected_tier": {
            "name": selected_tier["name"],
            "monthly_usd": selected_tier["monthly_usd"],
            "annual_usd": selected_tier["annual_usd"],
            "billing_unit": billing_unit,
            "tier_kind": selected_tier["tier_kind"],
            "original_currency": selected_tier["original_currency"],
            "original_amount": selected_tier["original_amount"],
            "original_period": selected_tier["original_period"],
        },
        "tiers_count": len(clean_tiers),
        "tiers": clean_tiers,
        "stripped_decoys_count": len(stripped_decoys),
        "stripped_decoys": stripped_decoys[:20],
        "annual_incumbent_usd": _frac_float(annual_inc_frac, decimals=4),
        "selfhost_annual_usd": _frac_float(selfhost_annual_frac, decimals=4),
        "idiot_index": _frac_float(idiot_index_frac, decimals=4),
        "tco_collapse_pct": _frac_float(tco_collapse_frac, decimals=4),
        "exact_fractions": exact_fractions,
        "pricing_sha256": pricing_sha256,
        "raw_source_sha256": raw_source_sha256,
        "used_cards": used_cards,
        "sibling_witness": sibling_witness,
        "pd005_invoice_input": pd005_invoice_input,
        "extracted_at_utc": now_utc,
        "archive_cache": {
            "enabled": True,
            "ttl_sec": cache_ttl,
            "cache_hit": False,
            "hit_source": "live",
            "original_captured_at_utc": now_utc,
        },
        "billing": {
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "discount_pct": 0,
            "tier": "live_100pct",
            "verified_only": True,
        },
        "paid_micros": LIST_PRICE_MICROS,
        "spend_micros": spend_micros,
        "did": f"Extracted {len(clean_tiers)} tiers for {incumbent_name} (billing_unit={billing_unit}, idiot_index={_frac_to_decimal_str(idiot_index_frac, max_decimals=2)}x)",
    }

    if bool(clean.get("compose_x402_invoice", False)) and annual_inc_frac > selfhost_annual_frac:
        sib_inv = _invoke_store_bazaar_use(
            PD005_CARD_ID,
            pd005_invoice_input,
            10_000,
            f"pd008-inv-{uuid.uuid4().hex[:12]}",
            timeout=20.0,
        )
        if sib_inv.get("ok") and isinstance(sib_inv.get("output"), dict):
            result["savings_invoice"] = sib_inv["output"]
            result["used_cards"] = [*result["used_cards"], PD005_CARD_ID]
        else:
            result["savings_invoice_error"] = str(sib_inv.get("error") or "PD005_UNAVAILABLE")[:200]

    if use_cache:
        _cache_put(db_path, cache_key, pricing_sha256, now_utc, cache_ttl, result)

    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="PD-008 SaaS Pricing Cliff & Idiot-Index Extractor Quark")
    ap.add_argument("--pricing-url", default="")
    ap.add_argument("--pricing-html-file", default="")
    ap.add_argument("--pricing-md-file", default="")
    ap.add_argument("--seat-count", type=int, default=DEFAULT_SEAT_COUNT)
    ap.add_argument("--incumbent-name", default="")
    ap.add_argument("--force-live", action="store_true")
    args = ap.parse_args(argv)

    payload: Dict[str, Any] = {"seat_count": args.seat_count, "force_live": bool(args.force_live)}
    if args.pricing_url:
        payload["pricing_url"] = args.pricing_url
    if args.pricing_html_file:
        payload["pricing_html"] = Path(args.pricing_html_file).read_text(encoding="utf-8")
    if args.pricing_md_file:
        payload["pricing_markdown"] = Path(args.pricing_md_file).read_text(encoding="utf-8")
    if args.incumbent_name:
        payload["incumbent_name"] = args.incumbent_name

    res = extract_saas_pricing_cliff(payload)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())


def handle(inputs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """SPEC-004 entrypoint for SaaS Pricing Cliff & Exact-Fraction Idiot-Index Quark."""
    _ = ctx
    inp = inputs if isinstance(inputs, dict) else {}
    res = extract_saas_pricing_cliff(inp)
    if not res.get("ok"):
        res.setdefault("outcome", "fail")
        res["paid_micros"] = 0
        res["spend_micros"] = 0
        res["card_id"] = CARD_ID
        res["hand_id"] = HAND_ID
        return res
    cache_hit = bool((res.get("archive_cache") or {}).get("cache_hit"))
    res["paid_micros"] = int(res.get("paid_micros") or (CACHE_HIT_PRICE_MICROS if cache_hit else LIST_PRICE_MICROS))
    res["spend_micros"] = int(res.get("spend_micros") or 0)
    return res
