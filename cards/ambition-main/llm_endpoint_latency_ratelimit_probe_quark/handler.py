"""PD-004 Sovereign Quark Causal Hand: Multi-Provider LLM Real-Time Latency & Rate-Limit Probe.

Card ID: llm_endpoint_latency_ratelimit_probe_quark
Hand ID: h_pd004_llm_probe_v1
Layer:   L1_meta_routed (curated) | Scale: quark | Mother: ambition-main
Demand:  PD-004 (reverse-ordered by iron-router-clearing-organism)

Pure Python 3.12+ standard library. Zero third-party dependencies.
Features:
  1. Strict 8-provider official endpoint whitelist (zero custom URL / SSRF exposure):
       openrouter, openai, anthropic, groq, together, deepseek, fireworks, google_ai
     Unknown/invalid providers or injected custom URLs fail closed at $0 before any network I/O.
  2. US-direct concurrent socket + TLS + HTTP/1.1 instrumentation:
       - Validates resolved DNS IPs are global unicast (no private/loopback/link-local/reserved).
       - Measures separated dns_ms, tcp_ms, tls_ms (do_handshake_on_connect=False),
         wire ttfb_ms (request sendall -> first response byte), first_body_byte_ms,
         streaming/first-byte ttft_ms (or live SSE first-token when BYOK stream probe enabled),
         and total_ms.
       - Extracts real x-ratelimit-*, anthropic-ratelimit-*, ratelimit-*, retry-after,
         x-should-retry, cf-ray, server-timing, and request-id headers; detects 429 cliffs
         and HTML WAF challenge pages (anti-fake-200).
       - Computes p50/p95 across healthy probes + fastest_healthy_provider.
  3. Live OpenRouter catalog & optional BYOK model verification:
       - Matches requested `models` against live OpenRouter /api/v1/models JSON at $0 cost.
  4. Short-TTL SQLite WAL ArchiveCache (30s-60s TTL, default 60s):
       - 100% cold ($0.0050 = 5000 micros) / 10% warm repeat ($0.0005 = 500 micros, 90% discount).
       - Supports `force_fresh` / `bypass_cache` and verified-only $0 fail-closed billing.
  5. Canonical SHA-256 `evidence_sha256` + optional RFC-3161 TSA stamp via graduated sibling
     `multi_tsa_rfc3161_failover_molecule` (`include_tsa=true`) + optional Ed25519 witness.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import gzip
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import zlib

SCHEMA_VERSION = "pd004.llm_endpoint_latency_ratelimit_probe.v1"
CARD_ID = "llm_endpoint_latency_ratelimit_probe_quark"
HAND_ID = "h_pd004_llm_probe_v1"
SIBLING_TSA_CARD_ID = "multi_tsa_rfc3161_failover_molecule"

LIST_PRICE_MICROS = 5_000         # $0.0050 cold live probe
CACHE_HIT_PRICE_MICROS = 500      # $0.0005 10% ArchiveCache repeat (90% off)
CACHE_HIT_DISCOUNT_PCT = 90

DEFAULT_CACHE_TTL_SEC = 60
MIN_CACHE_TTL_SEC = 30
MAX_CACHE_TTL_SEC = 60

DEFAULT_TIMEOUT_SEC = 6.0
MIN_TIMEOUT_SEC = 0.5
MAX_TIMEOUT_SEC = 15.0

MAX_MODELS = 50
MAX_HTTP_BYTES = 2 * 1024 * 1024
USER_AGENT = "CausalBazaar-LLMProbeQuark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"
X402_NETWORK = "eip155:8453"

PROVIDER_ORDER: Tuple[str, ...] = (
    "openrouter",
    "openai",
    "anthropic",
    "groq",
    "together",
    "deepseek",
    "fireworks",
    "google_ai",
)

OFFICIAL_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "openrouter": {
        "host": "openrouter.ai",
        "port": 443,
        "path": "/api/v1/models",
        "endpoint": "https://openrouter.ai/api/v1/models",
        "chat_path": "/api/v1/chat/completions",
        "expected_unauth_statuses": frozenset({200}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "openai": {
        "host": "api.openai.com",
        "port": 443,
        "path": "/v1/models",
        "endpoint": "https://api.openai.com/v1/models",
        "chat_path": "/v1/chat/completions",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "anthropic": {
        "host": "api.anthropic.com",
        "port": 443,
        "path": "/v1/models",
        "endpoint": "https://api.anthropic.com/v1/models",
        "chat_path": "/v1/messages",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "x-api-key",
        "auth_prefix": "",
        "extra_headers": {"anthropic-version": "2023-06-01"},
    },
    "groq": {
        "host": "api.groq.com",
        "port": 443,
        "path": "/openai/v1/models",
        "endpoint": "https://api.groq.com/openai/v1/models",
        "chat_path": "/openai/v1/chat/completions",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "together": {
        "host": "api.together.xyz",
        "port": 443,
        "path": "/v1/models",
        "endpoint": "https://api.together.xyz/v1/models",
        "chat_path": "/v1/chat/completions",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "deepseek": {
        "host": "api.deepseek.com",
        "port": 443,
        "path": "/v1/models",
        "endpoint": "https://api.deepseek.com/v1/models",
        "chat_path": "/v1/chat/completions",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "fireworks": {
        "host": "api.fireworks.ai",
        "port": 443,
        "path": "/inference/v1/models",
        "endpoint": "https://api.fireworks.ai/inference/v1/models",
        "chat_path": "/inference/v1/chat/completions",
        "expected_unauth_statuses": frozenset({401}),
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "extra_headers": {},
    },
    "google_ai": {
        "host": "generativelanguage.googleapis.com",
        "port": 443,
        "path": "/v1beta/models",
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/models",
        "chat_path": "/v1beta/models",
        "expected_unauth_statuses": frozenset({403}),
        "auth_header": "x-goog-api-key",
        "auth_prefix": "",
        "extra_headers": {},
    },
}

_FORBIDDEN_OVERRIDE_KEYS = frozenset({"url", "endpoint", "base_url", "host", "target", "target_url"})
_WAF_HTML_RE = re.compile(
    r"^\s*(?:<!doctype\s+html|<html)|cf-browser-verification|just a moment\.\.\.|verify you are human",
    re.IGNORECASE,
)
_SERVER_TIMING_DUR_RE = re.compile(r"dur=([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_DEFAULT_CACHE_DIR_CANDIDATES: Tuple[str, ...] = (
    "/root/ainaive-work/bazaar-hand-runner/state",
    "/root/ainaive-work/wish90_hypergraph_hands/state",
)
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_RUNNER_TOKEN_CANDIDATES: Tuple[str, ...] = (
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)
_STORE_URL_DEFAULT = os.environ.get("BAZAAR_STORE_URL", "https://store-v2.206.189.67.53.sslip.io").rstrip("/")
_BUYER_KEY_CANDIDATES: Tuple[str, ...] = (
    "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
    str(Path.home() / ".causal-store-v2" / "buyer_key"),
)
_KEY_DIR_CANDIDATES: Tuple[str, ...] = (
    "/root/ainaive-work/wish90_hypergraph_hands/keys",
    str(Path.home() / "Library" / "Application Support" / "causal-bazaar" / "wish90-hypergraph-hands" / "keys"),
)

_SHARED_SSL_CTX = ssl.create_default_context()
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

ProbeTransportFn = Callable[[str, Dict[str, Any], float, str, bool], Dict[str, Any]]
TsaInvokerFn = Callable[[str, bool, float], Dict[str, Any]]
DnsResolverFn = Callable[[str, int], List[Any]]


def _utc_now(epoch: Optional[float] = None) -> str:
    ts = time.time() if epoch is None else float(epoch)
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fail(
    error: str,
    detail: str,
    *,
    providers_requested: Optional[List[str]] = None,
    probes: Optional[List[Dict[str, Any]]] = None,
    measured_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    now_iso = measured_at_utc or _utc_now()
    return {
        "ok": False,
        "outcome": "fail",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "measured_at_utc": now_iso,
        "cached_at_utc": now_iso,
        "cache_hit": False,
        "cache_age_sec": 0.0,
        "archive_cache_discount_pct": 0,
        "providers_requested": list(providers_requested or []),
        "probes": list(probes or []),
        "fastest_healthy_provider": None,
        "evidence_sha256": "",
        "error": error,
        "detail": detail,
        "paid_micros": 0,
        "price_usd": "$0.0000",
        "billing": {
            "verified_only": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "paid_micros": 0,
            "pricing_tier": "fail_closed_zero",
            "currency": "USD_MICROS",
            "x402_network": X402_NETWORK,
        },
    }


def _read_first_secret(candidates: Sequence[str]) -> str:
    for cand in candidates:
        p = str(cand or "").strip()
        if not p:
            continue
        try:
            fp = Path(p)
            if fp.is_file():
                val = fp.read_text(encoding="utf-8").strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def _resolve_cache_db_path(ctx: Optional[Mapping[str, Any]] = None) -> Path:
    ctx_path = str((ctx or {}).get("cache_db_path") or os.environ.get("PD004_CACHE_DB") or "").strip()
    if ctx_path:
        p = Path(ctx_path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    for cand_dir in _DEFAULT_CACHE_DIR_CANDIDATES:
        try:
            d = Path(cand_dir)
            if d.is_dir() and os.access(d, os.W_OK):
                return d / "pd004_llm_probe_archive_cache.sqlite3"
        except OSError:
            continue
    return Path(tempfile.gettempdir()) / "pd004_llm_probe_archive_cache.sqlite3"


def _normalize_providers(raw: Any) -> Tuple[bool, List[str], str]:
    if raw is None:
        return True, list(PROVIDER_ORDER), ""
    if not isinstance(raw, list) or len(raw) == 0:
        return False, [], "providers must be a non-empty list of whitelisted LLM provider slugs"
    if len(raw) > len(OFFICIAL_PROVIDERS) * 2:
        return False, [], "providers list exceeds maximum allowed count"
    out: List[str] = []
    seen: set[str] = set()
    invalid: List[str] = []
    for item in raw:
        if not isinstance(item, str):
            return False, [], "each provider entry must be a string"
        slug = item.strip().lower()
        if not slug or slug not in OFFICIAL_PROVIDERS:
            invalid.append(item)
            continue
        if slug not in seen:
            seen.add(slug)
            out.append(slug)
    if invalid:
        return (
            False,
            [],
            f"Unsupported or disallowed provider(s): {invalid!r}. Allowed whitelist: {list(PROVIDER_ORDER)}",
        )
    return True, out, ""


def _normalize_models(raw: Any) -> Tuple[bool, List[str], str]:
    if raw is None:
        return True, [], ""
    if not isinstance(raw, list):
        return False, [], "models must be a list of strings"
    if len(raw) > MAX_MODELS:
        return False, [], f"models list exceeds max {MAX_MODELS}"
    out: List[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            return False, [], "each model entry must be a string"
        m = item.strip()
        if not m or len(m) > 160 or any(ord(c) < 32 for c in m):
            return False, [], f"invalid model identifier: {item!r}"
        if m not in seen:
            seen.add(m)
            out.append(m)
    return True, out, ""


def _normalize_timeout(raw: Any) -> Tuple[bool, float, str]:
    if raw is None:
        return True, DEFAULT_TIMEOUT_SEC, ""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return False, 0.0, "timeout_sec must be a positive number"
    val = float(raw)
    if math.isnan(val) or math.isinf(val) or val <= 0.0 or val > 30.0:
        return False, 0.0, "timeout_sec must be in (0, 30]"
    return True, max(MIN_TIMEOUT_SEC, min(val, MAX_TIMEOUT_SEC)), ""


def _normalize_cache_ttl(raw: Any) -> Tuple[bool, int, str]:
    if raw is None:
        return True, DEFAULT_CACHE_TTL_SEC, ""
    if isinstance(raw, bool) or not isinstance(raw, int):
        return False, 0, "cache_ttl_sec must be an integer"
    if raw < 0:
        return False, 0, "cache_ttl_sec must be >= 0"
    return True, max(MIN_CACHE_TTL_SEC, min(raw, MAX_CACHE_TTL_SEC)), ""


def _validate_public_ips(host: str, port: int, dns_resolver: Optional[DnsResolverFn] = None) -> Tuple[str, float]:
    resolver = dns_resolver or (
        lambda h, p: socket.getaddrinfo(h, p, socket.AF_INET, socket.SOCK_STREAM)
        or socket.getaddrinfo(h, p, socket.AF_UNSPEC, socket.SOCK_STREAM)
    )
    t0 = time.perf_counter()
    infos = resolver(host, port)
    dns_ms = (time.perf_counter() - t0) * 1000.0
    if not infos:
        raise ValueError(f"DNS returned no addresses for {host}")
    chosen_ip = ""
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_raw = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_raw)
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Non-public IP blocked for {host}: {ip_obj}")
        if not chosen_ip:
            chosen_ip = str(ip_obj)
    return chosen_ip, dns_ms


class _TimedSocketWrapper:
    """Thin socket wrapper recording the timestamp of the first received byte."""

    def __init__(self, sock: ssl.SSLSocket) -> None:
        self._sock = sock
        self.t_req_sent: float = 0.0
        self.t_first_recv: Optional[float] = None

    def mark_sent(self) -> None:
        self.t_req_sent = time.perf_counter()

    def _record_if_first(self, nbytes: int) -> None:
        if nbytes > 0 and self.t_first_recv is None:
            self.t_first_recv = time.perf_counter()

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        data = self._sock.recv(bufsize, flags)
        self._record_if_first(len(data))
        return data

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        n = self._sock.recv_into(buffer, nbytes, flags)
        self._record_if_first(n)
        return n

    def makefile(self, *args: Any, **kwargs: Any) -> Any:
        # Delegate through socket.SocketIO wrapper on self so buffered HTTPResponse reads trigger recv_into
        return socket.socket.makefile(self, *args, **kwargs)  # type: ignore[arg-type]

    def sendall(self, data: bytes, flags: int = 0) -> None:
        self._sock.sendall(data, flags)

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _extract_headers_telemetry(hdrs: Mapping[str, str]) -> Dict[str, Any]:
    lower_hdrs = {str(k).lower(): str(v).strip() for k, v in hdrs.items() if k}
    rl_headers: Dict[str, str] = {}
    for k, v in sorted(lower_hdrs.items()):
        if (
            "ratelimit" in k
            or k in ("retry-after", "x-should-retry", "cf-ray", "server-timing", "x-request-id", "request-id")
        ):
            rl_headers[k] = v

    remaining_candidates = (
        "x-ratelimit-remaining-requests",
        "anthropic-ratelimit-requests-remaining",
        "x-ratelimit-remaining",
        "ratelimit-remaining",
        "x-ratelimit-remaining-tokens",
        "anthropic-ratelimit-tokens-remaining",
    )
    rl_remaining: Optional[Any] = None
    for key in remaining_candidates:
        raw_val = lower_hdrs.get(key)
        if raw_val is not None and raw_val != "":
            rl_remaining = int(raw_val) if raw_val.isdigit() else raw_val
            break

    origin_timing_ms: Optional[float] = None
    st_hdr = lower_hdrs.get("server-timing", "")
    if st_hdr:
        m = _SERVER_TIMING_DUR_RE.search(st_hdr)
        if m:
            try:
                origin_timing_ms = round(float(m.group(1)), 2)
            except ValueError:
                origin_timing_ms = None

    return {
        "rate_limit_remaining": rl_remaining,
        "rate_limit_headers": rl_headers,
        "retry_after": lower_hdrs.get("retry-after") or None,
        "cf_ray": lower_hdrs.get("cf-ray") or None,
        "origin_server_timing_ms": origin_timing_ms,
    }


def _decode_http_body(raw: bytes, encoding: str) -> bytes:
    enc = encoding.strip().lower()
    if not raw:
        return b""
    if "gzip" in enc:
        return gzip.decompress(raw)
    if "deflate" in enc:
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
    return raw


def _assess_health(
    *,
    provider: str,
    status: int,
    has_api_key: bool,
    body_text: str,
    rate_limit_remaining: Optional[Any],
    retry_after: Optional[str],
    spec: Mapping[str, Any],
) -> Tuple[bool, bool, bool, str]:
    waf_blocked = bool(_WAF_HTML_RE.search(body_text[:4096]))
    rate_limited = status == 429 or (rate_limit_remaining == 0) or (status in (429, 503) and bool(retry_after))

    if status <= 0:
        return False, rate_limited, waf_blocked, "network_or_tls_error"
    if waf_blocked:
        return False, rate_limited, True, "waf_challenge_blocked"
    if status == 429:
        return False, True, False, "rate_limited_429"
    if status >= 500:
        return False, rate_limited, False, f"upstream_server_error_{status}"

    if has_api_key:
        if 200 <= status < 300:
            return True, rate_limited, False, f"byok_authenticated_{status}_ok"
        if status in (401, 403):
            return False, rate_limited, False, f"byok_invalid_credentials_{status}"
        return False, rate_limited, False, f"unexpected_status_{status}"

    expected = spec["expected_unauth_statuses"]
    if status in expected:
        if status == 200:
            return True, rate_limited, False, "public_catalog_200_ok"
        return True, rate_limited, False, f"auth_gateway_responsive_{status}"
    if 200 <= status < 300:
        return True, rate_limited, False, f"gateway_responsive_{status}"
    return False, rate_limited, False, f"unexpected_status_{status}"


def _probe_single_provider(
    provider: str,
    spec: Dict[str, Any],
    timeout_sec: float,
    api_key: str = "",
    probe_streaming_ttft: bool = False,
    *,
    dns_resolver: Optional[DnsResolverFn] = None,
) -> Dict[str, Any]:
    host = str(spec["host"])
    port = int(spec["port"])
    path = str(spec["path"])
    endpoint = str(spec["endpoint"])
    t_total_start = time.perf_counter()

    raw_sock: Optional[socket.socket] = None
    ssl_sock: Optional[ssl.SSLSocket] = None
    resp: Optional[http.client.HTTPResponse] = None
    try:
        chosen_ip, dns_ms = _validate_public_ips(host, port, dns_resolver=dns_resolver)
        family = socket.AF_INET6 if ":" in chosen_ip else socket.AF_INET
        raw_sock = socket.socket(family, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout_sec)

        t_tcp0 = time.perf_counter()
        raw_sock.connect((chosen_ip, port))
        tcp_ms = (time.perf_counter() - t_tcp0) * 1000.0

        ssl_sock = _SHARED_SSL_CTX.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
        raw_sock = None  # Ownership transferred to ssl_sock
        t_tls0 = time.perf_counter()
        ssl_sock.do_handshake()
        tls_ms = (time.perf_counter() - t_tls0) * 1000.0

        cipher_info = ssl_sock.cipher()
        tls_version = ssl_sock.version()
        tls_cipher = cipher_info[0] if cipher_info else None

        req_headers: Dict[str, str] = {
            "Host": host,
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "gzip, identity",
            "Connection": "close",
        }
        for hk, hv in (spec.get("extra_headers") or {}).items():
            req_headers[str(hk)] = str(hv)
        if api_key:
            req_headers[str(spec["auth_header"])] = f"{spec['auth_prefix']}{api_key}"

        req_lines = [f"GET {path} HTTP/1.1"]
        for hk, hv in req_headers.items():
            req_lines.append(f"{hk}: {hv}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

        timed = _TimedSocketWrapper(ssl_sock)
        timed.mark_sent()
        timed.sendall(req_bytes)

        resp = http.client.HTTPResponse(timed, method="GET")  # type: ignore[arg-type]
        resp.begin()
        t_hdrs = time.perf_counter()
        ttfb_ms = ((timed.t_first_recv or t_hdrs) - timed.t_req_sent) * 1000.0

        first_chunk = resp.read(4096)
        t_body1 = time.perf_counter()
        first_body_byte_ms = (t_body1 - timed.t_req_sent) * 1000.0

        chunks = [first_chunk]
        total_read = len(first_chunk)
        while total_read < MAX_HTTP_BYTES:
            more = resp.read(min(65536, MAX_HTTP_BYTES - total_read))
            if not more:
                break
            chunks.append(more)
            total_read += len(more)

        raw_body = b"".join(chunks)
        body_bytes = _decode_http_body(raw_body, str(resp.getheader("Content-Encoding") or ""))
        body_text = body_bytes.decode("utf-8", errors="replace")
        hdrs_map = {k: v for k, v in resp.getheaders()}
        status = int(resp.status)
        total_ms = (time.perf_counter() - t_total_start) * 1000.0

        telem = _extract_headers_telemetry(hdrs_map)
        healthy, rate_limited, waf_blocked, reason = _assess_health(
            provider=provider,
            status=status,
            has_api_key=bool(api_key),
            body_text=body_text,
            rate_limit_remaining=telem["rate_limit_remaining"],
            retry_after=telem["retry_after"],
            spec=spec,
        )

        # Parse OpenRouter live model catalog when 200 OK
        openrouter_catalog: List[Dict[str, Any]] = []
        if provider == "openrouter" and status == 200 and not waf_blocked:
            try:
                parsed_json = json.loads(body_text)
                if isinstance(parsed_json, dict) and isinstance(parsed_json.get("data"), list):
                    openrouter_catalog = parsed_json["data"]
                else:
                    healthy = False
                    reason = "invalid_openrouter_catalog_json"
            except Exception:
                healthy = False
                reason = "invalid_openrouter_catalog_json"

        ttft_ms: Optional[float] = round(first_body_byte_ms, 2) if healthy and len(raw_body) > 0 else None
        ttft_mode = "first_body_byte_estimate" if ttft_ms is not None else "unavailable"

        # Optional live SSE first-token probe only when caller supplies BYOK api_key AND explicitly sets probe_streaming_ttft=True
        if healthy and api_key and probe_streaming_ttft and provider != "google_ai":
            sse_ttft = _probe_byok_sse_ttft(provider, spec, api_key, timeout_sec, chosen_ip)
            if sse_ttft is not None:
                ttft_ms = round(sse_ttft, 2)
                ttft_mode = "live_sse_first_token"

        probe_out: Dict[str, Any] = {
            "provider": provider,
            "endpoint": endpoint,
            "ip_address": chosen_ip,
            "http_status": status,
            "dns_ms": round(dns_ms, 2),
            "tcp_ms": round(tcp_ms, 2),
            "tls_ms": round(tls_ms, 2),
            "tls_version": tls_version,
            "tls_cipher": tls_cipher,
            "ttfb_ms": round(ttfb_ms, 2),
            "first_body_byte_ms": round(first_body_byte_ms, 2),
            "ttft_ms": ttft_ms,
            "ttft_mode": ttft_mode,
            "total_ms": round(total_ms, 2),
            "rate_limit_remaining": telem["rate_limit_remaining"],
            "rate_limit_headers": telem["rate_limit_headers"],
            "retry_after": telem["retry_after"],
            "cf_ray": telem["cf_ray"],
            "origin_server_timing_ms": telem["origin_server_timing_ms"],
            "rate_limited": rate_limited,
            "waf_blocked": waf_blocked,
            "healthy": healthy,
            "health_reason": reason,
        }
        if provider == "openrouter":
            probe_out["openrouter_models_count"] = len(openrouter_catalog)
            if openrouter_catalog:
                probe_out["_openrouter_catalog"] = openrouter_catalog
        return probe_out
    except Exception as exc:
        total_ms = (time.perf_counter() - t_total_start) * 1000.0
        return {
            "provider": provider,
            "endpoint": endpoint,
            "ip_address": None,
            "http_status": 0,
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "tls_version": None,
            "tls_cipher": None,
            "ttfb_ms": 0.0,
            "first_body_byte_ms": None,
            "ttft_ms": None,
            "ttft_mode": "unavailable",
            "total_ms": round(total_ms, 2),
            "rate_limit_remaining": None,
            "rate_limit_headers": {},
            "retry_after": None,
            "cf_ray": None,
            "origin_server_timing_ms": None,
            "rate_limited": False,
            "waf_blocked": False,
            "healthy": False,
            "health_reason": "timeout_or_network_error",
            "error": f"{type(exc).__name__}: {str(exc)[:180]}",
        }
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if ssl_sock is not None:
            try:
                ssl_sock.close()
            except Exception:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass


def _probe_byok_sse_ttft(
    provider: str,
    spec: Mapping[str, Any],
    api_key: str,
    timeout_sec: float,
    resolved_ip: str,
) -> Optional[float]:
    """Optional 1-token SSE stream TTFT measurement only when caller provides BYOK key + opt-in flag."""
    host = str(spec["host"])
    port = int(spec["port"])
    chat_path = str(spec["chat_path"])
    default_models = {
        "openrouter": "openai/gpt-4o-mini",
        "openai": "gpt-4o-mini",
        "anthropic": "claude-3-5-haiku-latest",
        "groq": "llama-3.1-8b-instant",
        "together": "meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo",
        "deepseek": "deepseek-chat",
        "fireworks": "accounts/fireworks/models/llama-v3p1-8b-instruct",
    }
    model_id = default_models.get(provider)
    if not model_id:
        return None

    if provider == "anthropic":
        payload_dict: Dict[str, Any] = {
            "model": model_id,
            "max_tokens": 1,
            "stream": True,
            "messages": [{"role": "user", "content": "hi"}],
        }
    else:
        payload_dict = {
            "model": model_id,
            "max_tokens": 1,
            "stream": True,
            "messages": [{"role": "user", "content": "hi"}],
        }
    body_bytes = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")

    raw_sock: Optional[socket.socket] = None
    ssl_sock: Optional[ssl.SSLSocket] = None
    resp: Optional[http.client.HTTPResponse] = None
    try:
        family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
        raw_sock = socket.socket(family, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout_sec)
        raw_sock.connect((resolved_ip, port))
        ssl_sock = _SHARED_SSL_CTX.wrap_socket(raw_sock, server_hostname=host)
        raw_sock = None

        hdrs = {
            "Host": host,
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "Content-Length": str(len(body_bytes)),
            "Connection": "close",
            str(spec["auth_header"]): f"{spec['auth_prefix']}{api_key}",
        }
        for hk, hv in (spec.get("extra_headers") or {}).items():
            hdrs[str(hk)] = str(hv)
        req = ("\r\n".join([f"POST {chat_path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]) + "\r\n\r\n").encode("ascii") + body_bytes

        t0 = time.perf_counter()
        ssl_sock.sendall(req)
        resp = http.client.HTTPResponse(ssl_sock, method="POST")
        resp.begin()
        if not (200 <= resp.status < 300):
            return None
        while True:
            line = resp.fp.readline(8192)
            if not line:
                break
            if line.startswith(b"data:"):
                payload_line = line[5:].strip()
                if payload_line and payload_line != b"[DONE]":
                    return (time.perf_counter() - t0) * 1000.0
        return None
    except Exception:
        return None
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if ssl_sock is not None:
            try:
                ssl_sock.close()
            except Exception:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass


def _percentile(sorted_vals: Sequence[float], pct: float) -> Optional[float]:
    if not sorted_vals:
        return None
    n = len(sorted_vals)
    if n == 1:
        return round(float(sorted_vals[0]), 2)
    idx = (pct / 100.0) * (n - 1)
    lo = int(math.floor(idx))
    hi = min(n - 1, lo + 1)
    frac = idx - lo
    val = float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac
    return round(val, 2)


def _compute_latency_summary(probes: Sequence[Mapping[str, Any]]) -> Dict[str, Optional[float]]:
    healthy = [p for p in probes if p.get("healthy")]
    tls_vals = sorted(float(p["tls_ms"]) for p in healthy if p.get("tls_ms") is not None)
    ttfb_vals = sorted(float(p["ttfb_ms"]) for p in healthy if p.get("ttfb_ms") is not None)
    ttft_vals = sorted(float(p["ttft_ms"]) for p in healthy if p.get("ttft_ms") is not None)
    total_vals = sorted(float(p["total_ms"]) for p in healthy if p.get("total_ms") is not None)
    return {
        "tls_ms_p50": _percentile(tls_vals, 50.0),
        "tls_ms_p95": _percentile(tls_vals, 95.0),
        "ttfb_ms_p50": _percentile(ttfb_vals, 50.0),
        "ttfb_ms_p95": _percentile(ttfb_vals, 95.0),
        "ttft_ms_p50": _percentile(ttft_vals, 50.0),
        "ttft_ms_p95": _percentile(ttft_vals, 95.0),
        "total_ms_p50": _percentile(total_vals, 50.0),
        "total_ms_p95": _percentile(total_vals, 95.0),
    }


def _match_openrouter_models(
    requested_models: Sequence[str],
    catalog: Sequence[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    if not requested_models:
        return []
    by_id: Dict[str, Mapping[str, Any]] = {}
    by_suffix: Dict[str, Mapping[str, Any]] = {}
    for entry in catalog:
        mid = str(entry.get("id") or "").strip()
        if not mid:
            continue
        mid_low = mid.lower()
        by_id[mid_low] = entry
        if "/" in mid_low:
            by_suffix.setdefault(mid_low.split("/", 1)[1], entry)

    out: List[Dict[str, Any]] = []
    for req_m in requested_models:
        key = req_m.strip().lower()
        matched = by_id.get(key) or by_suffix.get(key)
        if matched is None:
            out.append(
                {
                    "requested_model": req_m,
                    "matched_openrouter_id": None,
                    "available_on_openrouter": False,
                }
            )
            continue
        pricing = matched.get("pricing") if isinstance(matched.get("pricing"), Mapping) else {}
        try:
            prompt_per_1m = round(float(pricing.get("prompt") or 0.0) * 1_000_000.0, 6)
        except (TypeError, ValueError):
            prompt_per_1m = None
        try:
            completion_per_1m = round(float(pricing.get("completion") or 0.0) * 1_000_000.0, 6)
        except (TypeError, ValueError):
            completion_per_1m = None
        out.append(
            {
                "requested_model": req_m,
                "matched_openrouter_id": matched.get("id"),
                "available_on_openrouter": True,
                "context_length": matched.get("context_length"),
                "prompt_usd_per_1m": prompt_per_1m,
                "completion_usd_per_1m": completion_per_1m,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Recursive Sibling Invocation: multi_tsa_rfc3161_failover_molecule (PD-003)
# ---------------------------------------------------------------------------

def _invoke_multi_tsa_via_runner(sha256_hex: str, include_tsr_base64: bool, timeout: float) -> Optional[Dict[str, Any]]:
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret(_RUNNER_TOKEN_CANDIDATES)
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
    body = json.dumps(
        {
            "inputs": {
                "sha256": sha256_hex,
                "mode": "issue",
                "include_tsr_base64": include_tsr_base64,
                "tsa_order": ["digicert", "sectigo", "freetsa"],
            }
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            env = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
        res = env.get("result") if isinstance(env, Mapping) else None
        if isinstance(res, dict) and res.get("ok"):
            out = dict(res)
            out["_transport"] = "bazaar_hand_runner"
            return out
    except Exception:
        return None
    return None


def _invoke_multi_tsa_via_store_v2(sha256_hex: str, include_tsr_base64: bool, timeout: float) -> Optional[Dict[str, Any]]:
    buyer_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_first_secret(_BUYER_KEY_CANDIDATES)
    if not buyer_tok:
        return None
    idem_key = f"pd004_tsa_{sha256_hex[:20]}_{int(time.time() // 60)}"
    endpoint = f"{_STORE_URL_DEFAULT}/use/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
    body = json.dumps(
        {
            "input": {
                "sha256": sha256_hex,
                "mode": "issue",
                "include_tsr_base64": include_tsr_base64,
                "tsa_order": ["digicert", "sectigo", "freetsa"],
            },
            "idem_key": idem_key,
            "max_cost_micros": 15_000,
            "timeout_sec": min(timeout, 15.0),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {buyer_tok}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Idempotency-Key": idem_key,
        },
    )
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            doc = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
        out = doc.get("output") if isinstance(doc, Mapping) else None
        if isinstance(out, dict) and doc.get("outcome") == "ok" and out.get("ok"):
            res = dict(out)
            res["_transport"] = "store_v2_live"
            res["_run_id"] = str(doc.get("run_id") or "")
            return res
    except Exception:
        return None
    return None


def _default_tsa_invoker(sha256_hex: str, include_tsr_base64: bool, timeout: float) -> Dict[str, Any]:
    res = _invoke_multi_tsa_via_runner(sha256_hex, include_tsr_base64=include_tsr_base64, timeout=timeout)
    if res is not None:
        return res
    res2 = _invoke_multi_tsa_via_store_v2(sha256_hex, include_tsr_base64=include_tsr_base64, timeout=timeout)
    if res2 is not None:
        return res2
    return {
        "ok": False,
        "error": "SIBLING_MULTI_TSA_UNAVAILABLE",
        "detail": f"Sibling node '{SIBLING_TSA_CARD_ID}' could not be reached via runner or Store-v2.",
    }


def _sign_ed25519(digest_hex: str, key_dir: Optional[Path] = None) -> Dict[str, Any]:
    if not _HEX64_RE.match(digest_hex):
        return {"signed": False, "reason": "invalid_digest"}
    cand_dirs = ([key_dir] if key_dir else []) + [Path(p) for p in _KEY_DIR_CANDIDATES]
    priv_path: Optional[Path] = None
    pub_path: Optional[Path] = None
    for d in cand_dirs:
        try:
            priv = d / "ed25519_private.pem"
            pub = d / "ed25519_public.pem"
            if priv.is_file() and pub.is_file():
                priv_path, pub_path = priv, pub
                break
        except OSError:
            continue
    if priv_path is None or pub_path is None:
        return {"signed": False, "reason": "ed25519_keypair_absent"}
    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".sha256", delete=True) as tf:
            tf.write(digest_hex.encode("ascii"))
            tf.flush()
            proc = subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_path), "-rawin", "-in", tf.name],
                capture_output=True,
                timeout=5,
                check=False,
            )
        if proc.returncode != 0 or not proc.stdout:
            return {"signed": False, "reason": "openssl_sign_failed"}
        pub_pem = pub_path.read_text(encoding="utf-8").strip()
        pub_sha256 = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
        return {
            "signed": True,
            "alg": "Ed25519",
            "digest_hex": digest_hex,
            "signature_b64": base64.b64encode(proc.stdout).decode("ascii"),
            "public_key_sha256": pub_sha256,
        }
    except Exception:
        return {"signed": False, "reason": "openssl_error"}


# ---------------------------------------------------------------------------
# Short-TTL SQLite WAL ArchiveCache (30s-60s TTL, 100% / 10%)
# ---------------------------------------------------------------------------

def _init_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS llm_probe_archive_cache (
            cache_key TEXT PRIMARY KEY,
            cached_at_epoch REAL NOT NULL,
            cached_at_utc TEXT NOT NULL,
            evidence_sha256 TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


def _make_cache_key(
    providers: Sequence[str],
    models: Sequence[str],
    timeout_sec: float,
    include_tsa: bool,
) -> str:
    canonical = _canonical_json(
        {
            "schema_version": SCHEMA_VERSION,
            "providers": sorted(providers),
            "models": sorted(models),
            "timeout_sec": round(timeout_sec, 2),
            "include_tsa": bool(include_tsa),
        }
    )
    return _sha256_hex(canonical)


def _cache_get(
    db_path: Path,
    cache_key: str,
    *,
    ttl_sec: int,
    now_epoch: float,
) -> Optional[Tuple[Dict[str, Any], float, str]]:
    if not db_path.is_file():
        return None
    try:
        with contextlib.closing(_init_cache_conn(db_path)) as conn:
            row = conn.execute(
                "SELECT cached_at_epoch, cached_at_utc, payload_json FROM llm_probe_archive_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            created_epoch, cached_at_utc, payload_json = float(row[0]), str(row[1]), str(row[2])
            age = now_epoch - created_epoch
            if age < 0 or age > ttl_sec:
                conn.execute("DELETE FROM llm_probe_archive_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            conn.execute("UPDATE llm_probe_archive_cache SET hits = hits + 1 WHERE cache_key = ?", (cache_key,))
            conn.commit()
            return json.loads(payload_json), round(age, 2), cached_at_utc
    except Exception:
        return None


def _cache_put(
    db_path: Path,
    cache_key: str,
    *,
    now_epoch: float,
    cached_at_utc: str,
    evidence_sha256: str,
    payload: Mapping[str, Any],
) -> None:
    try:
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > 512 * 1024:
            return
        with contextlib.closing(_init_cache_conn(db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_probe_archive_cache
                    (cache_key, cached_at_epoch, cached_at_utc, evidence_sha256, payload_json, hits)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (cache_key, now_epoch, cached_at_utc, evidence_sha256, encoded),
            )
            conn.commit()
    except Exception:
        pass


def _reorder_probes(probes: Sequence[Mapping[str, Any]], requested_order: Sequence[str]) -> List[Dict[str, Any]]:
    by_prov = {str(p.get("provider")): dict(p) for p in probes}
    return [by_prov[p] for p in requested_order if p in by_prov]


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stateless Causal Hand entrypoint for PD-004 Multi-Provider LLM Latency & Rate-Limit Probe."""
    t_entry = time.perf_counter()
    if not isinstance(inputs, dict):
        return _fail("INVALID_INPUTS", "inputs must be a JSON object")

    for forbidden in _FORBIDDEN_OVERRIDE_KEYS:
        if forbidden in inputs and inputs[forbidden] is not None:
            return _fail(
                "CUSTOM_ENDPOINT_FORBIDDEN",
                f"Custom '{forbidden}' override is blocked by SSRF whitelist policy ($0 charged).",
            )

    ok_p, providers, err_p = _normalize_providers(inputs.get("providers"))
    if not ok_p:
        return _fail("INVALID_PROVIDER_WHITELIST", err_p)

    ok_m, models, err_m = _normalize_models(inputs.get("models"))
    if not ok_m:
        return _fail("INVALID_MODELS_INPUT", err_m, providers_requested=providers)

    ok_t, timeout_sec, err_t = _normalize_timeout(inputs.get("timeout_sec"))
    if not ok_t:
        return _fail("INVALID_TIMEOUT", err_t, providers_requested=providers)

    ok_ttl, cache_ttl_sec, err_ttl = _normalize_cache_ttl(inputs.get("cache_ttl_sec"))
    if not ok_ttl:
        return _fail("INVALID_CACHE_TTL", err_ttl, providers_requested=providers)

    raw_api_keys = inputs.get("api_keys")
    byok_keys: Dict[str, str] = {}
    if raw_api_keys is not None:
        if not isinstance(raw_api_keys, dict):
            return _fail("INVALID_API_KEYS", "api_keys must be a mapping of provider -> key", providers_requested=providers)
        for kp, kv in raw_api_keys.items():
            kp_norm = str(kp).strip().lower()
            if kp_norm not in OFFICIAL_PROVIDERS:
                return _fail("INVALID_PROVIDER_WHITELIST", f"api_keys provider '{kp}' not in whitelist", providers_requested=providers)
            if isinstance(kv, str) and kv.strip():
                byok_keys[kp_norm] = kv.strip()

    include_tsa = bool(inputs.get("include_tsa", False))
    include_tsr_base64 = bool(inputs.get("include_tsr_base64", True))
    include_ed25519 = bool(inputs.get("include_ed25519", True))
    force_fresh = bool(inputs.get("force_fresh", False) or inputs.get("bypass_cache", False))
    probe_streaming_ttft = bool(inputs.get("probe_streaming_ttft", False))

    ctx_map = ctx if isinstance(ctx, dict) else {}
    probe_fn: Optional[ProbeTransportFn] = ctx_map.get("_probe_transport_fn")
    tsa_fn: Optional[TsaInvokerFn] = ctx_map.get("_tsa_invoker_fn")
    dns_resolver: Optional[DnsResolverFn] = ctx_map.get("_dns_resolver_fn")

    db_path = _resolve_cache_db_path(ctx_map)
    cache_key = _make_cache_key(providers, models, timeout_sec, include_tsa)
    now_epoch = time.time()

    # Never serve cached results when BYOK keys are supplied or force_fresh/bypass_cache is set
    if not byok_keys and not force_fresh:
        hit = _cache_get(db_path, cache_key, ttl_sec=cache_ttl_sec, now_epoch=now_epoch)
        if hit is not None:
            cached_payload, age_sec, cached_at_utc = hit
            out = dict(cached_payload)
            out["probes"] = _reorder_probes(out.get("probes") or [], providers)
            out["providers_requested"] = providers
            out["cache_hit"] = True
            out["cache_age_sec"] = age_sec
            out["cache_ttl_sec"] = cache_ttl_sec
            out["cached_at_utc"] = cached_at_utc
            out["archive_cache_discount_pct"] = CACHE_HIT_DISCOUNT_PCT
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            out["price_usd"] = f"${CACHE_HIT_PRICE_MICROS / 1_000_000:.4f}"
            out["elapsed_ms"] = round((time.perf_counter() - t_entry) * 1000.0, 2)
            out["billing"] = {
                "verified_only": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "pricing_tier": "archive_cache_10pct",
                "currency": "USD_MICROS",
                "x402_network": X402_NETWORK,
            }
            return out

    # Concurrent probing with compact 512 KiB thread stack (safe under Linux RLIMIT_AS)
    prev_stack: Optional[int] = None
    try:
        prev_stack = threading.stack_size(512 * 1024)
    except Exception:
        prev_stack = None

    def _run_provider(prov: str) -> Dict[str, Any]:
        spec = OFFICIAL_PROVIDERS[prov]
        k = byok_keys.get(prov, "")
        if probe_fn is not None:
            return dict(probe_fn(prov, spec, timeout_sec, k, probe_streaming_ttft))
        return _probe_single_provider(
            prov,
            spec,
            timeout_sec,
            api_key=k,
            probe_streaming_ttft=probe_streaming_ttft,
            dns_resolver=dns_resolver,
        )

    raw_results: List[Dict[str, Any]] = []
    try:
        with ThreadPoolExecutor(max_workers=min(8, len(providers))) as pool:
            raw_results = list(pool.map(_run_provider, providers))
    finally:
        if prev_stack is not None:
            try:
                threading.stack_size(prev_stack)
            except Exception:
                pass

    # Extract OpenRouter catalog (never embed internal _openrouter_catalog blob into final probe output)
    openrouter_catalog: List[Dict[str, Any]] = []
    probes: List[Dict[str, Any]] = []
    for item in raw_results:
        clean_item = dict(item)
        cat = clean_item.pop("_openrouter_catalog", None)
        if isinstance(cat, list) and clean_item.get("provider") == "openrouter":
            openrouter_catalog = cat
        probes.append(clean_item)

    healthy_probes = [p for p in probes if p.get("healthy")]
    measured_at_utc = _utc_now(now_epoch)

    if not healthy_probes:
        return _fail(
            "ALL_PROVIDERS_UNHEALTHY",
            f"All {len(probes)} requested LLM provider probes failed or returned unhealthy status ($0 charged).",
            providers_requested=providers,
            probes=probes,
            measured_at_utc=measured_at_utc,
        )

    fastest = min(
        healthy_probes,
        key=lambda p: (
            float(p.get("ttfb_ms") if p.get("ttfb_ms") is not None else 1e9),
            float(p.get("tls_ms") if p.get("tls_ms") is not None else 1e9),
        ),
    )
    fastest_provider = str(fastest["provider"])
    fastest_ttfb = float(fastest["ttfb_ms"])
    rate_limited_providers = [str(p["provider"]) for p in probes if p.get("rate_limited")]
    latency_summary = _compute_latency_summary(probes)
    model_checks = _match_openrouter_models(models, openrouter_catalog) if (models and openrouter_catalog) else []

    evidence_core = {
        "schema_version": SCHEMA_VERSION,
        "measured_at_utc": measured_at_utc,
        "providers_requested": providers,
        "probes": [
            {
                "provider": p.get("provider"),
                "endpoint": p.get("endpoint"),
                "http_status": p.get("http_status"),
                "tls_ms": p.get("tls_ms"),
                "ttfb_ms": p.get("ttfb_ms"),
                "ttft_ms": p.get("ttft_ms"),
                "rate_limit_remaining": p.get("rate_limit_remaining"),
                "healthy": p.get("healthy"),
            }
            for p in probes
        ],
        "fastest_healthy_provider": fastest_provider,
        "latency_summary": latency_summary,
    }
    evidence_sha256 = _sha256_hex(_canonical_json(evidence_core))

    used_cards_invoked: List[str] = []
    tsa_payload: Optional[Dict[str, Any]] = None
    if include_tsa:
        raw_tsa = (
            tsa_fn(evidence_sha256, include_tsr_base64, 12.0)
            if tsa_fn is not None
            else _default_tsa_invoker(evidence_sha256, include_tsr_base64, 12.0)
        )
        if not isinstance(raw_tsa, Mapping) or not raw_tsa.get("ok"):
            return _fail(
                "RFC3161_TSA_FAILED",
                str((raw_tsa or {}).get("detail") or (raw_tsa or {}).get("error") or "TSA failed"),
                providers_requested=providers,
                probes=probes,
                measured_at_utc=measured_at_utc,
            )
        tsa_payload = {
            "ok": True,
            "via_card": SIBLING_TSA_CARD_ID,
            "tsa_provider": raw_tsa.get("tsa_provider"),
            "pki_status": raw_tsa.get("pki_status"),
            "gen_time_utc": raw_tsa.get("gen_time_utc"),
            "serial_number_hex": raw_tsa.get("serial_number_hex"),
            "digest_verified": bool(raw_tsa.get("digest_verified")),
            "cms_signature_verified": bool(raw_tsa.get("cms_signature_verified")),
            "tsr_sha256": raw_tsa.get("tsr_sha256"),
            "tsr_base64": raw_tsa.get("tsr_base64", "") if include_tsr_base64 else "",
        }
        used_cards_invoked.append(SIBLING_TSA_CARD_ID)

    ed25519_witness = _sign_ed25519(evidence_sha256) if include_ed25519 else {"signed": False, "skipped": True}

    result: Dict[str, Any] = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "measured_at_utc": measured_at_utc,
        "cached_at_utc": measured_at_utc,
        "cache_hit": False,
        "cache_age_sec": 0.0,
        "cache_ttl_sec": cache_ttl_sec,
        "archive_cache_discount_pct": 0,
        "providers_requested": providers,
        "probes": probes,
        "healthy_count": len(healthy_probes),
        "unhealthy_count": len(probes) - len(healthy_probes),
        "rate_limited_providers": rate_limited_providers,
        "fastest_healthy_provider": fastest_provider,
        "fastest_healthy_ttfb_ms": fastest_ttfb,
        "latency_summary": latency_summary,
        "model_checks": model_checks,
        "used_cards": used_cards_invoked,
        "evidence_sha256": evidence_sha256,
        "ed25519_witness": ed25519_witness,
        "elapsed_ms": round((time.perf_counter() - t_entry) * 1000.0, 2),
        "paid_micros": LIST_PRICE_MICROS,
        "price_usd": f"${LIST_PRICE_MICROS / 1_000_000:.4f}",
        "billing": {
            "verified_only": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "paid_micros": LIST_PRICE_MICROS,
            "pricing_tier": "live_100pct",
            "currency": "USD_MICROS",
            "x402_network": X402_NETWORK,
        },
    }
    if tsa_payload is not None:
        result["rfc3161_tsr"] = tsa_payload

    # Only cache verified non-BYOK live responses
    if not byok_keys:
        _cache_put(
            db_path,
            cache_key,
            now_epoch=now_epoch,
            cached_at_utc=measured_at_utc,
            evidence_sha256=evidence_sha256,
            payload=result,
        )

    return result
