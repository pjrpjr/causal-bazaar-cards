"""Stateless Causal Hand: OpenAPI 3.x / Swagger / GraphQL SDL -> Active L* & Chow W-Method Testbench Quark (PD-006).

Pure Python 3.12 stdlib implementation (zero third-party deps, zero idle RAM):
  1. SSRF-hardened HTTP/HTTPS fetcher (per-hop redirect & DNS global-IP enforcement,
     Swagger UI / Redoc spec discovery, optional sibling `us_zero_ram_web_markdown_fetch_live` fallback).
  2. Pure-stdlib JSON & YAML 1.2 subset parser (anchors/aliases/merge keys, block scalars,
     multi-line flow collections, same-indent sequences) + OpenAPI 3.x / Swagger 2.0 extractor.
  3. Pure-stdlib GraphQL SDL parser (types, inputs, enums, queries, mutations -> typed variables).
  4. Genuine closure-isolated `BlackBoxProtocolOracle`, Shahbaz-Groz / Angluin Active Mealy L*
     (`ObservationTable` + Rivest-Schapire counterexample decomposition), Moore partition
     refinement characterization set `W`, BFS state cover `P`, and deterministic bounded
     Chow W-Method conformance suite over `P . Sigma^{<=extra_depth} . W`.
  5. Persistent 7-day SQLite WAL ArchiveCache (100% cold $0.015 / 10% warm $0.0015),
     optional recursive RFC-3161 sealing via `multi_tsa_rfc3161_failover_molecule` (PD-003),
     and strict verified-only $0 fail-closed billing on invalid/malformed/SSRF inputs.
"""

from __future__ import annotations

from collections import deque
import contextlib
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import tempfile
import time
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "openapi_graphql_mealy_testbench_quark"
HAND_ID = "h_pd006_openapi_graphql_mealy_v1"
SIBLING_TSA_CARD_ID = "multi_tsa_rfc3161_failover_molecule"
SIBLING_FETCH_CARD_ID = "us_zero_ram_web_markdown_fetch_live"

COLD_PRICE_MICROS = 15_000
REPEAT_DISCOUNT_PCT = 90
REPEAT_PRICE_MICROS = 1_500

DEFAULT_EXTRA_DEPTH = 1
MAX_EXTRA_DEPTH = 3
DEFAULT_MAX_SEQUENCES = 512
MIN_MAX_SEQUENCES = 16
MAX_MAX_SEQUENCES = 1500
DEFAULT_MAX_ALPHABET = 20
MIN_MAX_ALPHABET = 2
MAX_MAX_ALPHABET = 32
DEFAULT_CACHE_TTL_DAYS = 7
MIN_CACHE_TTL_DAYS = 1
MAX_CACHE_TTL_DAYS = 30
MAX_SPEC_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5

DEFAULT_RACKNERD_STATE_DIR = Path("/root/ainaive-work/bazaar-hand-runner/state")
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_STORE_URL_DEFAULT = os.environ.get("BAZAAR_STORE_URL", "https://bazaar.fastmesh.dev").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
    "/root/ainaive-work/bazaar-hand-runner/.runner_auth_token",
)
_BUYER_KEY_CANDIDATES = (
    "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
    "/Users/a1-6/.causal-store-v2/buyer_key",
)

USER_AGENT = "CausalBazaar-OpenAPIMealyTestbenchQuark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_ALLOWED_INPUT_KEYS = frozenset(
    {
        "openapi_url",
        "openapi_spec",
        "graphql_sdl",
        "extra_depth",
        "max_sequences",
        "max_alphabet",
        "base_url",
        "include_tsr",
        "bypass_cache",
        "cache_ttl_days",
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

_FORBIDDEN_URL_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f<>\"'\\`]")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".onion",
    ".invalid",
    ".test",
)
_BLOCKED_EXACT = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "broadcasthost", "metadata", "metadata.google.internal"}
)
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_HTTP_METHODS = ("post", "get", "put", "patch", "delete", "head", "options")
_AUTH_LOGIN_RE = re.compile(r"(?:^|/|_)(?:login|signin|sign_in|auth|token|oauth|session)(?:$|/|_)", re.I)
_AUTH_LOGOUT_RE = re.compile(r"(?:^|/|_)(?:logout|signout|sign_out|revoke)(?:$|/|_)", re.I)

TransportFn = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], str]]
DnsResolverFn = Callable[[str, int], list[Any]]
TsaInvokerFn = Callable[[str, float], dict[str, Any]]
WebFetchInvokerFn = Callable[[str, float], dict[str, Any]]


class SpecParseError(ValueError):
    """Raised when an input spec fails syntax or schema validation."""


def utc_now_iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# SSRF-Hardened URL Validation & Per-Hop HTTP Fetcher
# ---------------------------------------------------------------------------

def _looks_like_numeric_or_hex_ip(host: str) -> bool:
    labels = host.split(".")
    if all(lbl.isdigit() for lbl in labels):
        return True
    if len(labels) == 1 and (host.startswith("0x") or host.isdigit()):
        return True
    if any(re.fullmatch(r"0x[0-9a-f]+", lbl) or re.fullmatch(r"0[0-7]+", lbl) for lbl in labels) and len(labels) <= 4:
        return True
    return False


def _is_global_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    checks = [ip_obj]
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        checks.append(mapped)
    for addr in checks:
        if (
            not addr.is_global
            or addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return False
    return True


def validate_public_http_url(
    raw_url: Any,
    *,
    dns_resolver: DnsResolverFn | None = None,
) -> tuple[str, list[str]]:
    """Validate strictly that `raw_url` is public HTTP/HTTPS resolving only to global IPs."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a non-empty string")
    raw = raw_url.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("URL must be 1..2048 characters")
    if _FORBIDDEN_URL_CHARS_RE.search(raw):
        raise ValueError("URL contains forbidden whitespace, control, or markup characters")
    if "@" in raw.split("?", 1)[0]:
        raise ValueError("Credentials/userinfo are forbidden in URL")

    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("Credentials/userinfo are forbidden in URL")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"Disallowed URL port: {port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Empty hostname in URL")
    try:
        host_ascii = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA hostname: {exc}") from exc

    if len(host_ascii) > 253 or host_ascii in _BLOCKED_EXACT or host_ascii.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal/reserved hostname: {host_ascii!r}")

    try:
        ipaddress.ip_address(host_ascii)
        raise ValueError(f"IP literal rejected for SSRF protection: {host_ascii!r}")
    except ValueError as exc:
        if "IP literal rejected" in str(exc):
            raise

    if _looks_like_numeric_or_hex_ip(host_ascii):
        raise ValueError(f"Numeric/hex/octal IP host rejected: {host_ascii!r}")
    if not _DOMAIN_RE.match(host_ascii):
        raise ValueError(f"Invalid public domain hostname: {host_ascii!r}")

    labels = host_ascii.split(".")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError(f"Invalid TLD in hostname: {host_ascii!r}")

    target_port = port or (443 if scheme == "https" else 80)
    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host_ascii, target_port)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host_ascii!r}: {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if not _is_global_public_ip(ip_str):
            raise ValueError(f"Non-public DNS IP blocked for SSRF protection: {ip_str}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
    if not resolved_ips:
        raise ValueError(f"DNS returned zero usable IPs for {host_ascii!r}")

    netloc = host_ascii if port is None else f"{host_ascii}:{port}"
    path = parsed.path or "/"
    normalized = urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))
    return normalized, resolved_ips


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _default_transport(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
    merged = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, application/yaml, text/yaml, text/plain, text/html;q=0.5, */*;q=0.1",
        **headers,
    }
    req = urllib.request.Request(url, headers=merged, method="GET")
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            raw = resp.read(MAX_SPEC_BYTES + 1)
            if len(raw) > MAX_SPEC_BYTES:
                return 413, hdrs, "Spec payload exceeds 2MB cap"
            return int(getattr(resp, "status", 200)), hdrs, raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read(65_536).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), hdrs, body
    except Exception as exc:
        return 0, {}, f"{type(exc).__name__}: {exc}"


def _read_first_secret(paths: Sequence[str]) -> str:
    for raw in paths:
        try:
            p = Path(raw)
            if p.is_file():
                val = p.read_text(encoding="utf-8").strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def _default_web_fetch_invoker(url: str, timeout: float = 15.0) -> dict[str, Any]:
    """Optional sibling composition fallback (`us_zero_ram_web_markdown_fetch_live`)."""
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret(_RUNNER_TOKEN_CANDIDATES)
    if tok:
        endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(SIBLING_FETCH_CARD_ID, safe='')}"
        body = json.dumps({"inputs": {"url": url, "max_chars": 24000, "include_tsa": False, "timeout": min(timeout, 12.0)}}).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
                env = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            res = env.get("result")
            if isinstance(res, dict) and res.get("ok"):
                return res
        except Exception:
            pass
    return {"ok": False, "error": "WEB_FETCH_SIBLING_UNAVAILABLE"}


def _extract_spec_url_from_html(html: str, base_url: str) -> str:
    patterns = (
        r"""url\s*:\s*['"]([^'"]+\.(?:json|ya?ml)[^'"]*)['"]""",
        r"""spec-url\s*=\s*['"]([^'"]+)['"]""",
        r"""href\s*=\s*['"]([^'"]*(?:openapi|swagger)[^'"]*\.(?:json|ya?ml))['"]""",
    )
    for pat in patterns:
        m = re.search(pat, html, flags=re.IGNORECASE)
        if m:
            return urllib.parse.urljoin(base_url, m.group(1).strip())
    return ""


def fetch_public_spec_text(
    raw_url: str,
    *,
    transport: TransportFn | None = None,
    dns_resolver: DnsResolverFn | None = None,
    web_fetch_invoker: WebFetchInvokerFn | None = None,
    timeout: float = 12.0,
) -> tuple[str, str, list[str]]:
    """Fetch public OpenAPI JSON/YAML safely across redirects. Returns `(final_url, text, extra_used_cards)`."""
    tx = transport or _default_transport
    cur_url, _ = validate_public_http_url(raw_url, dns_resolver=dns_resolver)
    visited = {cur_url}
    extra_used_cards: list[str] = []

    for _ in range(MAX_REDIRECTS + 1):
        status, hdrs, body = tx(cur_url, {}, timeout)
        if status in (301, 302, 303, 307, 308):
            loc = hdrs.get("location", "").strip()
            if not loc:
                raise ValueError(f"HTTP {status} redirect missing Location header")
            next_raw = urllib.parse.urljoin(cur_url, loc)
            cur_url, _ = validate_public_http_url(next_raw, dns_resolver=dns_resolver)
            if cur_url in visited:
                raise ValueError("Redirect loop detected")
            visited.add(cur_url)
            continue

        if status == 200:
            stripped = body.lstrip()
            ctype = hdrs.get("content-type", "").lower()
            looks_html = stripped.startswith("<") or ("text/html" in ctype and not stripped.startswith("{"))
            if looks_html:
                discovered = _extract_spec_url_from_html(body, cur_url)
                if not discovered:
                    fetcher = web_fetch_invoker or _default_web_fetch_invoker
                    wres = fetcher(cur_url, min(timeout, 12.0))
                    if isinstance(wres, dict) and wres.get("ok"):
                        extra_used_cards.append(SIBLING_FETCH_CARD_ID)
                        for cand in wres.get("links_sample") or []:
                            u = str(cand.get("url") if isinstance(cand, dict) else cand)
                            if re.search(r"(?:openapi|swagger).*\.(?:json|ya?ml)", u, re.I):
                                discovered = urllib.parse.urljoin(cur_url, u)
                                break
                        if not discovered and isinstance(wres.get("markdown"), str):
                            m = re.search(r"https?://[^\s)\"'>]+(?:openapi|swagger)[^\s)\"'>]*\.(?:json|ya?ml)", wres["markdown"], re.I)
                            if m:
                                discovered = m.group(0)
                if discovered and discovered not in visited:
                    cur_url, _ = validate_public_http_url(discovered, dns_resolver=dns_resolver)
                    visited.add(cur_url)
                    continue
                raise SpecParseError("URL returned HTML page without a discoverable OpenAPI JSON/YAML link")
            if not stripped:
                raise SpecParseError("URL returned an empty response body")
            return cur_url, body, extra_used_cards

        raise ValueError(f"Upstream HTTP error {status}: {body[:200]}")

    raise ValueError("Exceeded maximum HTTP redirects (5)")


# ---------------------------------------------------------------------------
# Pure Python 3.12 Stdlib JSON + YAML 1.2 Subset Parser
# ---------------------------------------------------------------------------

_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?$")


def _strip_yaml_comment(text: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return text[:idx].rstrip()
    return text.rstrip()


def _extract_anchor_prefix(val: str) -> tuple[str | None, str]:
    """Strip leading `&anchor` token outside quotes, returning `(anchor_name, remainder)`."""
    s = val.strip()
    if s.startswith("&"):
        parts = s.split(None, 1)
        anchor = parts[0][1:]
        if anchor and re.fullmatch(r"[A-Za-z0-9_.-]+", anchor):
            return anchor, (parts[1].strip() if len(parts) > 1 else "")
    return None, s


def _split_top_level(inner: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth_brace = 0
    depth_bracket = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                depth_brace += 1
            elif ch == "}":
                depth_brace -= 1
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]":
                depth_bracket -= 1
            elif ch == sep and depth_brace == 0 and depth_bracket == 0:
                part = "".join(cur).strip()
                if part:
                    parts.append(part)
                cur = []
                continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value_line(content: str, line_no: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                rest = content[idx + 1 :].strip()
                if key.startswith('"') and key.endswith('"') and len(key) >= 2:
                    try:
                        key = str(json.loads(key))
                    except json.JSONDecodeError as exc:
                        raise SpecParseError(f"YAML line {line_no}: invalid quoted key {key!r}") from exc
                elif key.startswith("'") and key.endswith("'") and len(key) >= 2:
                    key = key[1:-1].replace("''", "'")
                if not key:
                    raise SpecParseError(f"YAML line {line_no}: empty mapping key")
                return key, rest
    raise SpecParseError(f"YAML line {line_no}: expected 'key: value', got {content!r}")


def _parse_yaml_scalar(raw: str, anchors: dict[str, Any]) -> Any:
    cleaned = _strip_yaml_comment(raw).strip()
    anchor, val = _extract_anchor_prefix(cleaned)
    if val.startswith("*") and re.fullmatch(r"\*[A-Za-z0-9_.-]+", val):
        alias_name = val[1:]
        if alias_name not in anchors:
            raise SpecParseError(f"Unknown YAML alias *{alias_name}")
        return anchors[alias_name]

    res: Any
    if val == "":
        res = ""
    elif val in ("null", "Null", "NULL", "~"):
        res = None
    elif val in ("true", "True", "TRUE"):
        res = True
    elif val in ("false", "False", "FALSE"):
        res = False
    elif val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            res = json.loads(val)
        except json.JSONDecodeError as exc:
            raise SpecParseError(f"Invalid double-quoted YAML scalar: {val}") from exc
    elif val.startswith("'") and val.endswith("'") and len(val) >= 2:
        res = val[1:-1].replace("''", "'")
    elif val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        res = [] if not inner else [_parse_yaml_scalar(p, anchors) for p in _split_top_level(inner)]
    elif val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            res = {}
        else:
            try:
                res = json.loads(val)
            except json.JSONDecodeError:
                out_map: dict[str, Any] = {}
                for item in _split_top_level(inner):
                    k, v = _split_key_value_line(item, 0)
                    out_map[k] = _parse_yaml_scalar(v, anchors)
                res = out_map
    elif _INT_RE.match(val):
        res = int(val)
    elif _FLOAT_RE.match(val):
        res = float(val)
    else:
        res = val

    if anchor:
        anchors[anchor] = res
    return res


def _flow_balance_delta(text: str) -> tuple[int, int]:
    b, k = 0, 0
    in_s, in_d, esc = False, False, False
    for idx, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_d:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch == "#" and (idx == 0 or text[idx - 1].isspace()):
                break
            if ch == "{":
                b += 1
            elif ch == "}":
                b -= 1
            elif ch == "[":
                k += 1
            elif ch == "]":
                k -= 1
    return b, k


def _unclosed_quote_kind(text: str) -> str:
    """Return '\"' or \"'\" if `text` ends inside an unclosed YAML quoted string, else ''."""
    in_s = False
    in_d = False
    esc = False
    for idx, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_d:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (idx == 0 or text[idx - 1].isspace()):
            break
    if in_d:
        return '"'
    if in_s:
        return "'"
    return ""


def _join_yaml_quoted_lines(base: str, cont: str, quote_kind: str) -> str:
    if quote_kind == '"' and base.endswith("\\") and not base.endswith("\\\\"):
        head = base[:-1]
        tail = cont.lstrip(" ")
        if tail.startswith("\\ "):
            tail = tail[1:]
        return head + tail
    return base.rstrip() + " " + cont.lstrip(" ")


def _looks_like_mapping_entry(stripped: str) -> bool:
    if stripped.startswith(("- ", "-", "{", "[")):
        return False
    in_s, in_d, esc = False, False, False
    for idx, ch in enumerate(stripped):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_d:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if idx + 1 == len(stripped) or stripped[idx + 1].isspace():
                return True
    return False


def _preprocess_multiline_flow(raw_lines: list[str]) -> list[str]:
    """Collapse multi-line YAML flow `{...}`/`[...]`, quoted strings, and wrapped plain scalars."""
    out = list(raw_lines)
    i = 0
    while i < len(out):
        line = out[i]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent_len = len(line) - len(stripped)
        # Never collapse prose inside block scalars (`|` / `>`)
        if re.search(r"(?:^|:\s*|-\s*)[|>][+-]?[0-9]*\s*(?:#.*)?$", stripped):
            i += 1
            while i < len(out):
                nxt_raw = out[i]
                if not nxt_raw.strip():
                    i += 1
                    continue
                if len(nxt_raw) - len(nxt_raw.lstrip(" ")) <= indent_len:
                    break
                i += 1
            continue

        # Collapse multi-line single/double-quoted scalars (e.g. Swagger/OpenAPI wrapped descriptions)
        qkind = _unclosed_quote_kind(line)
        if qkind:
            acc = line.rstrip("\r\n")
            j = i + 1
            while j < len(out) and qkind:
                nxt = out[j].rstrip("\r\n")
                acc = _join_yaml_quoted_lines(acc, nxt, qkind)
                out[j] = ""
                qkind = _unclosed_quote_kind(acc)
                j += 1
            out[i] = acc
            i = j
            continue

        # Collapse multi-line flow collections `{...}` / `[...]`
        val_part = stripped
        has_colon_val = False
        if _looks_like_mapping_entry(stripped):
            _, _, after_colon = stripped.partition(":")
            val_part = after_colon.strip()
            has_colon_val = True
        elif stripped.startswith("- "):
            val_part = stripped[2:].strip()

        if val_part.startswith(("{", "[")):
            db, dk = _flow_balance_delta(val_part)
            if db > 0 or dk > 0:
                joined = [line.rstrip()]
                j = i + 1
                while j < len(out) and (db > 0 or dk > 0):
                    nxt = out[j].strip()
                    if nxt and not nxt.startswith("#"):
                        nb, nk = _flow_balance_delta(nxt)
                        db += nb
                        dk += nk
                        joined.append(_strip_yaml_comment(nxt))
                    out[j] = ""
                    j += 1
                out[i] = " ".join(joined)
                i = j
                continue

        # Collapse wrapped plain scalar value (`key: first line\n  continuation line`)
        if has_colon_val and val_part and not val_part.startswith(("|", ">", '"', "'", "&", "*")):
            acc = line.rstrip("\r\n")
            j = i + 1
            while j < len(out):
                nxt_raw = out[j]
                nxt_s = nxt_raw.lstrip(" ")
                if not nxt_s:
                    j += 1
                    continue
                nxt_ind = len(nxt_raw) - len(nxt_s)
                if nxt_ind <= indent_len or nxt_s.startswith("#") or _looks_like_mapping_entry(nxt_s) or nxt_s.startswith("- "):
                    break
                acc = acc.rstrip() + " " + _strip_yaml_comment(nxt_s).strip()
                out[j] = ""
                j += 1
            out[i] = acc
            i = j
            continue

        i += 1
    return out


def parse_yaml_or_json(text: str) -> Any:
    """Parse JSON or YAML 1.2 subset into Python dicts/lists/scalars."""
    cleaned = text.lstrip("\ufeff")
    stripped = cleaned.strip()
    if not stripped:
        raise SpecParseError("Empty specification payload")
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

    raw_lines = _preprocess_multiline_flow(cleaned.splitlines())
    tokens: list[tuple[int, int, str]] = []
    for idx, line in enumerate(raw_lines, start=1):
        leading = line[: len(line) - len(line.lstrip(" \t"))]
        if "\t" in leading:
            raise SpecParseError(f"YAML line {idx}: tabs forbidden in indentation")
        content = line.lstrip(" ")
        if not content or content.startswith("#") or content.startswith("%"):
            continue
        if len(leading) == 0 and content in ("---", "..."):
            if tokens:
                break
            continue
        tokens.append((idx, len(leading), content))

    if not tokens:
        raise SpecParseError("No YAML tokens found")

    anchors: dict[str, Any] = {}

    def _consume_block_scalar(start_tok_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        start_line_no = tokens[start_tok_idx - 1][0]
        collected: list[str] = []
        block_indent: int | None = None
        last_line_no = start_line_no
        for raw_ln in range(start_line_no + 1, len(raw_lines) + 1):
            raw = raw_lines[raw_ln - 1]
            if not raw.strip():
                collected.append("")
                last_line_no = raw_ln
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            collected.append(raw[min(block_indent, ind) :])
            last_line_no = raw_ln

        keep_trailing = "+" in style
        strip_trailing = "-" in style
        if not keep_trailing:
            while collected and collected[-1] == "":
                collected.pop()
        if style.startswith(">"):
            out_s = " ".join(part.strip() for part in collected if part.strip())
        else:
            out_s = "\n".join(collected)
        if not strip_trailing and out_s and not out_s.endswith("\n"):
            out_s += "\n" if keep_trailing else ""

        nxt = start_tok_idx
        while nxt < len(tokens) and tokens[nxt][0] <= last_line_no:
            nxt += 1
        return out_s, nxt

    def _is_block_scalar(s: str) -> bool:
        return bool(re.fullmatch(r"[|>][+-]?[0-9]*", s))

    def _parse_block(pos: int, min_indent: int) -> tuple[Any, int]:
        if pos >= len(tokens):
            return {}, pos
        _, ind, content = tokens[pos]
        if ind < min_indent:
            return {}, pos
        if content.startswith("- ") or content == "-":
            return _parse_list(pos, ind)
        return _parse_mapping(pos, ind)

    def _parse_list(pos: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while pos < len(tokens):
            line_no, ind, content = tokens[pos]
            if ind < list_indent:
                break
            if ind > list_indent:
                raise SpecParseError(f"YAML line {line_no}: unexpected list indentation {ind} > {list_indent}")
            if not (content.startswith("- ") or content == "-"):
                break
            after = content[1:].strip()
            pos += 1
            anchor, after_no_anchor = _extract_anchor_prefix(_strip_yaml_comment(after))
            if not after_no_anchor:
                if pos < len(tokens) and tokens[pos][1] > list_indent:
                    val, pos = _parse_block(pos, tokens[pos][1])
                else:
                    val = None
                if anchor:
                    anchors[anchor] = val
                items.append(val)
                continue
            if _is_block_scalar(after_no_anchor):
                val, pos = _consume_block_scalar(pos, list_indent, after_no_anchor)
                if anchor:
                    anchors[anchor] = val
                items.append(val)
                continue
            if after_no_anchor.startswith("- ") or after_no_anchor == "-":
                # Nested inline sequence inside list
                sub_val, pos = _parse_list(pos - 1, list_indent)
                items.append(sub_val)
                continue
            if ": " in after_no_anchor or after_no_anchor.endswith(":"):
                try:
                    k, v = _split_key_value_line(after_no_anchor, line_no)
                    item_map: dict[str, Any] = {}
                    v_clean = _strip_yaml_comment(v).strip()
                    val_anchor, v_core = _extract_anchor_prefix(v_clean)
                    if _is_block_scalar(v_core):
                        val, pos = _consume_block_scalar(pos, list_indent + 1, v_core)
                        item_map[k] = val
                    elif v_core == "":
                        if pos < len(tokens) and tokens[pos][1] > list_indent + 1:
                            val, pos = _parse_block(pos, tokens[pos][1])
                            item_map[k] = val
                        else:
                            item_map[k] = None
                    else:
                        item_map[k] = _parse_yaml_scalar(v, anchors)
                    if val_anchor:
                        anchors[val_anchor] = item_map[k]
                    if pos < len(tokens) and tokens[pos][1] > list_indent:
                        extra, pos = _parse_mapping(pos, tokens[pos][1])
                        item_map.update(extra)
                    if anchor:
                        anchors[anchor] = item_map
                    items.append(item_map)
                    continue
                except SpecParseError:
                    pass
            val = _parse_yaml_scalar(after, anchors)
            items.append(val)
        return items, pos

    def _merge_into(target: dict[str, Any], merge_val: Any) -> None:
        if isinstance(merge_val, Mapping):
            for mk, mv in merge_val.items():
                if mk not in target:
                    target[str(mk)] = mv
        elif isinstance(merge_val, list):
            for sub in merge_val:
                if isinstance(sub, Mapping):
                    for mk, mv in sub.items():
                        if mk not in target:
                            target[str(mk)] = mv

    def _parse_mapping(pos: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while pos < len(tokens):
            line_no, ind, content = tokens[pos]
            if ind < map_indent:
                break
            if ind > map_indent:
                raise SpecParseError(f"YAML line {line_no}: unexpected indentation {ind} > {map_indent}")
            if content.startswith("- ") or content == "-":
                break
            key, rest = _split_key_value_line(content, line_no)
            pos += 1
            rest_clean = _strip_yaml_comment(rest).strip()
            anchor, rest_core = _extract_anchor_prefix(rest_clean)
            if _is_block_scalar(rest_core):
                val, pos = _consume_block_scalar(pos, map_indent, rest_core)
            elif rest_core == "":
                if pos < len(tokens) and tokens[pos][1] > map_indent:
                    val, pos = _parse_block(pos, tokens[pos][1])
                elif pos < len(tokens) and tokens[pos][1] == map_indent and (
                    tokens[pos][2].startswith("- ") or tokens[pos][2] == "-"
                ):
                    val, pos = _parse_list(pos, map_indent)
                else:
                    val = None
            else:
                val = _parse_yaml_scalar(rest, anchors)
            if anchor:
                anchors[anchor] = val
            if key == "<<":
                _merge_into(mapping, val)
            else:
                mapping[key] = val
        return mapping, pos

    parsed, final_pos = _parse_block(0, tokens[0][1])
    if final_pos != len(tokens):
        ln = tokens[final_pos][0]
        raise SpecParseError(f"YAML line {ln}: trailing unparsed content")
    return parsed


# ---------------------------------------------------------------------------
# JSON Pointer $ref Resolution & Sample Schema Generator
# ---------------------------------------------------------------------------

def _resolve_json_pointer(root: Mapping[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return None
    cur: Any = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _deref(obj: Any, root: Mapping[str, Any], depth: int = 0) -> Any:
    if depth > 6 or not isinstance(obj, Mapping):
        return obj
    ref = obj.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        resolved = _resolve_json_pointer(root, ref)
        if isinstance(resolved, Mapping):
            merged = dict(_deref(resolved, root, depth + 1))
            for k, v in obj.items():
                if k != "$ref":
                    merged[k] = v
            return merged
    return obj


def _synthesize_sample(schema: Any, root: Mapping[str, Any], depth: int = 0) -> Any:
    if depth > 3 or not isinstance(schema, Mapping):
        return "sample"
    sc = _deref(schema, root, depth)
    if not isinstance(sc, Mapping):
        return "sample"
    if "example" in sc and sc["example"] is not None:
        return sc["example"]
    if "default" in sc and sc["default"] is not None:
        return sc["default"]
    enum_vals = sc.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return enum_vals[0]
    for comb in ("allOf", "oneOf", "anyOf"):
        variants = sc.get(comb)
        if isinstance(variants, list) and variants:
            if comb == "allOf":
                merged: dict[str, Any] = {}
                for sub in variants:
                    val = _synthesize_sample(sub, root, depth + 1)
                    if isinstance(val, dict):
                        merged.update(val)
                if merged:
                    return merged
            return _synthesize_sample(variants[0], root, depth + 1)

    typ = str(sc.get("type") or "").lower()
    if not typ and "properties" in sc:
        typ = "object"
    if typ == "object":
        props = sc.get("properties")
        if not isinstance(props, Mapping):
            return {"id": "sample_id"}
        out: dict[str, Any] = {}
        req_fields = set(str(x) for x in (sc.get("required") or []) if isinstance(x, str))
        keys = [k for k in props if k in req_fields] + [k for k in props if k not in req_fields]
        for k in keys[:8]:
            out[str(k)] = _synthesize_sample(props[k], root, depth + 1)
        return out
    if typ == "array":
        items = sc.get("items")
        return [_synthesize_sample(items, root, depth + 1)] if isinstance(items, Mapping) else ["sample"]
    if typ == "integer":
        return 1
    if typ == "number":
        return 1.0
    if typ == "boolean":
        return True
    fmt = str(sc.get("format") or "").lower()
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "email":
        return "testbench@example.com"
    if fmt in ("date-time", "datetime"):
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if fmt in ("uri", "url"):
        return "https://example.com"
    return "sample"


# ---------------------------------------------------------------------------
# OpenAPI 3.x / Swagger 2.0 Spec Extractor
# ---------------------------------------------------------------------------

def _to_upper_snake(raw: str) -> str:
    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    s = re.sub(r"[^A-Za-z0-9]+", "_", camel).strip("_").upper()
    s = re.sub(r"_+", "_", s)
    return s or "OP"


def _make_openapi_symbol(method: str, path: str, used: set[str]) -> str:
    parts: list[str] = [method.upper()]
    for seg in path.strip("/").split("/"):
        if not seg:
            continue
        if seg.startswith("{") and seg.endswith("}"):
            parts.append("BY_" + _to_upper_snake(seg[1:-1]))
        else:
            parts.append(_to_upper_snake(seg))
    base = _to_upper_snake("_".join(parts))[:64]
    cand = base
    idx = 2
    while cand in used:
        cand = f"{base}_{idx}"
        idx += 1
    used.add(cand)
    return cand


def _infer_resource(path: str) -> str:
    segs = [s for s in path.strip("/").split("/") if s and not (s.startswith("{") and s.endswith("}"))]
    while segs and re.fullmatch(r"(?:api|v[0-9]+(?:\.[0-9]+)?|rest)", segs[0], re.I):
        segs.pop(0)
    if not segs:
        return "root"
    return _to_upper_snake(segs[0]).lower()


def _classify_openapi_role(method: str, path: str, op_id: str) -> str:
    hint = f"{path}/{op_id}"
    if _AUTH_LOGOUT_RE.search(hint):
        return "AUTH_LOGOUT"
    if _AUTH_LOGIN_RE.search(hint) and method in ("post", "get"):
        return "AUTH_LOGIN"
    has_path_param = "{" in path and "}" in path
    if method == "post":
        if has_path_param and not path.rstrip("/").endswith("}"):
            return "ACTION"
        return "CREATE"
    if method == "get":
        return "READ_ITEM" if has_path_param else "READ_LIST"
    if method in ("put", "patch"):
        return "UPDATE"
    if method == "delete":
        return "DELETE"
    return "ACTION"


def _select_balanced_operations(ops: list[dict[str, Any]], max_alphabet: int) -> list[dict[str, Any]]:
    if len(ops) <= max_alphabet:
        return list(ops)
    selected: list[dict[str, Any]] = []
    seen_syms: set[str] = set()

    def _pick(op: dict[str, Any]) -> None:
        if len(selected) < max_alphabet and op["symbol"] not in seen_syms:
            seen_syms.add(op["symbol"])
            selected.append(op)

    # Prioritize auth ops first, then full CRUD coverage on top resource groups
    for op in ops:
        if op["role"] in ("AUTH_LOGIN", "AUTH_LOGOUT"):
            _pick(op)
    by_resource: dict[str, list[dict[str, Any]]] = {}
    for op in ops:
        by_resource.setdefault(op["resource"], []).append(op)
    ordered_resources = sorted(
        by_resource.keys(),
        key=lambda r: (-len({o["role"] for o in by_resource[r]}), -len(by_resource[r]), r),
    )
    role_priority = ("CREATE", "READ_ITEM", "READ_LIST", "UPDATE", "DELETE", "ACTION")
    for res in ordered_resources:
        for role in role_priority:
            for op in by_resource[res]:
                if op["role"] == role:
                    _pick(op)
                    break
    for op in ops:
        if len(selected) >= max_alphabet:
            break
        _pick(op)
    return selected


def parse_openapi_spec(
    spec: Mapping[str, Any],
    *,
    source_url: str = "",
    base_url_override: str = "",
    max_alphabet: int = DEFAULT_MAX_ALPHABET,
) -> dict[str, Any]:
    if not isinstance(spec, Mapping):
        raise SpecParseError("OpenAPI specification must be a JSON/YAML mapping object")

    openapi_ver = spec.get("openapi")
    swagger_ver = spec.get("swagger")
    if isinstance(openapi_ver, str) and openapi_ver.strip().startswith("3."):
        spec_version = openapi_ver.strip()
        is_swagger2 = False
    elif str(swagger_ver or "").strip() == "2.0":
        spec_version = "2.0"
        is_swagger2 = True
    else:
        raise SpecParseError("Spec missing valid 'openapi' (3.x) or 'swagger' ('2.0') version field")

    paths = spec.get("paths")
    if not isinstance(paths, Mapping) or not paths:
        raise SpecParseError("OpenAPI spec must define a non-empty 'paths' mapping")

    info = spec.get("info") if isinstance(spec.get("info"), Mapping) else {}
    spec_title = str(info.get("title") or "Untitled OpenAPI Service")

    # Resolve base_url
    base_url = base_url_override.strip().rstrip("/")
    if not base_url:
        if not is_swagger2:
            servers = spec.get("servers")
            if isinstance(servers, list) and servers and isinstance(servers[0], Mapping):
                srv = str(servers[0].get("url") or "").strip()
                if srv:
                    base_url = urllib.parse.urljoin(source_url, srv) if (source_url and srv.startswith("/")) else srv
        else:
            host = str(spec.get("host") or "").strip()
            base_path = str(spec.get("basePath") or "").strip()
            schemes = spec.get("schemes") if isinstance(spec.get("schemes"), list) else []
            sch = str(schemes[0]) if schemes else "https"
            if host:
                base_url = f"{sch}://{host}{base_path}".rstrip("/")
            elif source_url and base_path:
                base_url = urllib.parse.urljoin(source_url, base_path).rstrip("/")
    if not base_url:
        if source_url:
            sp = urllib.parse.urlsplit(source_url)
            base_url = f"{sp.scheme}://{sp.netloc}"
        else:
            base_url = "https://api.example.com"

    # Security schemes & global security
    sec_schemes_raw = (
        spec.get("securityDefinitions")
        if is_swagger2
        else ((spec.get("components") or {}).get("securitySchemes") if isinstance(spec.get("components"), Mapping) else {})
    )
    sec_schemes = {str(k): v for k, v in sec_schemes_raw.items()} if isinstance(sec_schemes_raw, Mapping) else {}
    global_security = spec.get("security") if isinstance(spec.get("security"), list) else []

    operations: list[dict[str, Any]] = []
    used_syms: set[str] = set()

    for raw_path in sorted(str(p) for p in paths.keys()):
        path_item = _deref(paths[raw_path], spec)
        if not isinstance(path_item, Mapping):
            continue
        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []

        for method in _HTTP_METHODS:
            if method not in path_item:
                continue
            op_raw = _deref(path_item[method], spec)
            if not isinstance(op_raw, Mapping):
                continue

            op_id = str(op_raw.get("operationId") or "")
            sym = _make_openapi_symbol(method, raw_path, used_syms)
            role = _classify_openapi_role(method, raw_path, op_id)
            resource = _infer_resource(raw_path)

            # Merge path + operation parameters
            op_params = op_raw.get("parameters") if isinstance(op_raw.get("parameters"), list) else []
            merged_params: dict[tuple[str, str], dict[str, Any]] = {}
            for p_raw in list(shared_params) + list(op_params):
                p = _deref(p_raw, spec)
                if not isinstance(p, Mapping):
                    continue
                pname = str(p.get("name") or "").strip()
                pin = str(p.get("in") or "query").strip().lower()
                if pname:
                    merged_params[(pin, pname)] = dict(p)

            path_params: dict[str, Any] = {}
            query_params: dict[str, Any] = {}
            headers: dict[str, str] = {"Accept": "application/json"}
            body_example: Any = None

            for (pin, pname), p in merged_params.items():
                schema = p.get("schema") if isinstance(p.get("schema"), Mapping) else p
                sample = _synthesize_sample(schema, spec)
                if pin == "path":
                    path_params[pname] = 1 if str(schema.get("type") or "").lower() == "integer" else f"sample_{pname}"
                elif pin == "query":
                    if p.get("required") or len(query_params) < 3:
                        query_params[pname] = sample
                elif pin == "header":
                    headers[pname] = str(sample)
                elif pin == "body" and body_example is None:
                    body_example = _synthesize_sample(p.get("schema") if isinstance(p.get("schema"), Mapping) else {}, spec)

            # OpenAPI 3.x requestBody
            req_body = _deref(op_raw.get("requestBody"), spec)
            if isinstance(req_body, Mapping) and body_example is None:
                content = req_body.get("content")
                if isinstance(content, Mapping) and content:
                    media = content.get("application/json") or next(iter(content.values()))
                    if isinstance(media, Mapping):
                        if "example" in media:
                            body_example = media["example"]
                        elif isinstance(media.get("schema"), Mapping):
                            body_example = _synthesize_sample(media["schema"], spec)
                        headers.setdefault("Content-Type", "application/json")

            op_sec = op_raw.get("security")
            if isinstance(op_sec, list):
                requires_auth = len(op_sec) > 0
            else:
                requires_auth = len(global_security) > 0 and role not in ("AUTH_LOGIN",)

            responses = op_raw.get("responses") if isinstance(op_raw.get("responses"), Mapping) else {}
            expected_statuses = sorted(str(k) for k in responses.keys()) or ["200"]

            operations.append(
                {
                    "symbol": sym,
                    "method": method.upper(),
                    "path": raw_path,
                    "url_template": f"{base_url.rstrip('/')}{raw_path}",
                    "operation_id": op_id,
                    "summary": str(op_raw.get("summary") or "")[:160],
                    "resource": resource,
                    "role": role,
                    "requires_auth": requires_auth,
                    "path_params": path_params,
                    "query_params": query_params,
                    "headers": headers,
                    "body_example": body_example,
                    "expected_statuses": expected_statuses,
                }
            )

    if not operations:
        raise SpecParseError("OpenAPI spec contains zero valid HTTP operations under 'paths'")

    active_ops = _select_balanced_operations(operations, max_alphabet)
    resources = sorted({op["resource"] for op in operations})
    return {
        "spec_kind": "openapi",
        "spec_version": spec_version,
        "spec_title": spec_title,
        "base_url": base_url,
        "auth_schemes": sorted(sec_schemes.keys()),
        "all_operations_count": len(operations),
        "resources": resources,
        "operations": active_ops,
    }


# ---------------------------------------------------------------------------
# GraphQL SDL Parser
# ---------------------------------------------------------------------------

def _strip_graphql_comments_and_strings(sdl: str) -> str:
    """Strip GraphQL `#` comments and `\"\"\"...\"\"\"` / `\"...\"` descriptions cleanly."""
    out: list[str] = []
    i = 0
    n = len(sdl)
    while i < n:
        ch = sdl[i]
        if sdl.startswith('"""', i):
            end = sdl.find('"""', i + 3)
            if end == -1:
                raise SpecParseError("Unterminated GraphQL block string literal")
            out.append(" ")
            i = end + 3
        elif ch == '"':
            j = i + 1
            escaped = False
            while j < n:
                c = sdl[j]
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    break
                j += 1
            if j >= n:
                raise SpecParseError("Unterminated GraphQL string literal")
            out.append(" ")
            i = j + 1
        elif ch == "#":
            end = sdl.find("\n", i)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _check_balanced_delimiters(text: str) -> None:
    stack: list[str] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    for ch in text:
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in closing:
            if not stack or stack.pop() != ch:
                raise SpecParseError(f"Unbalanced delimiter {ch!r} in GraphQL SDL")
    if stack:
        raise SpecParseError("Unclosed delimiter in GraphQL SDL")


def _split_gql_fields(block: str) -> list[dict[str, Any]]:
    """Parse GraphQL field definitions inside `{ ... }` handling nested arg parentheses."""
    fields: list[dict[str, Any]] = []
    i = 0
    n = len(block)
    while i < n:
        while i < n and block[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", block[i:])
        if not m:
            raise SpecParseError(f"Invalid GraphQL field syntax near: {block[i:i+40]!r}")
        fname = m.group(1)
        i += len(fname)
        while i < n and block[i] in " \t\r\n":
            i += 1
        args: list[tuple[str, str]] = []
        if i < n and block[i] == "(":
            depth = 1
            start_args = i + 1
            i += 1
            while i < n and depth > 0:
                if block[i] == "(":
                    depth += 1
                elif block[i] == ")":
                    depth -= 1
                i += 1
            args_str = block[start_args : i - 1].strip()
            if args_str:
                for arg_part in _split_top_level(args_str):
                    if ":" in arg_part:
                        aname, atype = arg_part.split(":", 1)
                        atype_clean = atype.split("=", 1)[0].strip()
                        args.append((aname.strip(), atype_clean))
        while i < n and block[i] in " \t\r\n":
            i += 1
        if i >= n or block[i] != ":":
            raise SpecParseError(f"GraphQL field {fname!r} missing ':' return type")
        i += 1
        while i < n and block[i] in " \t\r\n":
            i += 1
        # Parse return type (could be `[Type!]!`), optional `= default`, and optional `@directive(...)`
        type_m = re.match(r"(\[*[A-Za-z_][A-Za-z0-9_]*!*\]*!*)", block[i:])
        if not type_m:
            raise SpecParseError(f"GraphQL field {fname!r} invalid return type")
        ret_type = type_m.group(1)
        i += len(ret_type)
        # Skip optional `= <default>` on input fields (handles nested `{...}` / `[...]`)
        while i < n and block[i] in " \t":
            i += 1
        if i < n and block[i] == "=":
            i += 1
            while i < n and block[i] in " \t":
                i += 1
            if i < n and block[i] in "{[":
                open_ch = block[i]
                close_ch = "}" if open_ch == "{" else "]"
                d = 1
                i += 1
                while i < n and d > 0:
                    if block[i] == open_ch:
                        d += 1
                    elif block[i] == close_ch:
                        d -= 1
                    i += 1
            else:
                val_m = re.match(r"[A-Za-z0-9_.-]+", block[i:])
                if val_m:
                    i += len(val_m.group(0))
        # Skip optional directives like @deprecated(...)
        while i < n:
            while i < n and block[i] in " \t\r\n":
                i += 1
            if i < n and block[i] == "@":
                i += 1
                dm = re.match(r"[A-Za-z_][A-Za-z0-9_]*", block[i:])
                if dm:
                    i += len(dm.group(0))
                while i < n and block[i] in " \t":
                    i += 1
                if i < n and block[i] == "(":
                    d = 1
                    i += 1
                    while i < n and d > 0:
                        if block[i] == "(":
                            d += 1
                        elif block[i] == ")":
                            d -= 1
                        i += 1
            else:
                break
        fields.append({"name": fname, "args": args, "return_type": ret_type})
    return fields


def _gql_base_type(t: str) -> str:
    return t.replace("[", "").replace("]", "").replace("!", "").strip()


def _gql_sample_value(
    gql_type: str,
    inputs: Mapping[str, list[dict[str, Any]]],
    enums: Mapping[str, list[str]],
    depth: int = 0,
) -> Any:
    if depth > 3:
        return "sample"
    is_list = "[" in gql_type
    base = _gql_base_type(gql_type)
    if base in enums and enums[base]:
        val: Any = enums[base][0]
    elif base in inputs:
        obj: dict[str, Any] = {}
        for f in inputs[base][:8]:
            obj[f["name"]] = _gql_sample_value(f["return_type"], inputs, enums, depth + 1)
        val = obj
    elif base == "ID":
        val = "1"
    elif base == "Int":
        val = 1
    elif base == "Float":
        val = 1.0
    elif base == "Boolean":
        val = True
    else:
        val = "sample"
    return [val] if is_list else val


def _classify_gql_role(op_kind: str, field_name: str, args: list[tuple[str, str]], ret_type: str) -> str:
    low = field_name.lower()
    if any(k in low for k in ("logout", "signout", "revoke")):
        return "AUTH_LOGOUT"
    if any(k in low for k in ("login", "signin", "authenticate", "token")):
        return "AUTH_LOGIN"
    if op_kind == "mutation":
        if any(low.startswith(p) for p in ("create", "add", "insert", "register", "new", "post")):
            return "CREATE"
        if any(low.startswith(p) for p in ("update", "edit", "modify", "patch", "set", "upsert")):
            return "UPDATE"
        if any(low.startswith(p) for p in ("delete", "remove", "drop", "destroy", "archive")):
            return "DELETE"
        return "ACTION"
    if "[" in ret_type:
        return "READ_LIST"
    if any(an.lower() in ("id", "slug", "key") or _gql_base_type(at) == "ID" for an, at in args):
        return "READ_ITEM"
    return "READ_LIST"


def parse_graphql_sdl(
    sdl: str,
    *,
    base_url_override: str = "",
    max_alphabet: int = DEFAULT_MAX_ALPHABET,
) -> dict[str, Any]:
    if not isinstance(sdl, str) or not sdl.strip():
        raise SpecParseError("GraphQL SDL must be a non-empty string")
    stripped = _strip_graphql_comments_and_strings(sdl)
    _check_balanced_delimiters(stripped)

    query_root = "Query"
    mutation_root = "Mutation"
    object_types: dict[str, list[dict[str, Any]]] = {}
    input_types: dict[str, list[dict[str, Any]]] = {}
    enum_types: dict[str, list[str]] = {}

    pos = 0
    n = len(stripped)
    while pos < n:
        while pos < n and stripped[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            break
        head_m = re.match(
            r"(?:extend\s+)?(schema|type|input|interface|enum|union|scalar)\b",
            stripped[pos:],
        )
        if not head_m:
            raise SpecParseError(f"Invalid GraphQL SDL token near: {stripped[pos:pos+40]!r}")
        kind = head_m.group(1)
        pos += len(head_m.group(0))
        while pos < n and stripped[pos] in " \t\r\n":
            pos += 1

        if kind == "scalar":
            sm = re.match(r"[A-Za-z_][A-Za-z0-9_]*", stripped[pos:])
            if not sm:
                raise SpecParseError("GraphQL scalar missing name")
            pos += len(sm.group(0))
            continue

        if kind == "union":
            um = re.match(r"[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z0-9_|\s]+", stripped[pos:])
            if not um:
                raise SpecParseError("Invalid GraphQL union definition")
            pos += len(um.group(0))
            continue

        tname = ""
        if kind != "schema":
            nm = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", stripped[pos:])
            if not nm:
                raise SpecParseError(f"GraphQL {kind} missing identifier")
            tname = nm.group(1)
            pos += len(tname)

        brace_idx = stripped.find("{", pos)
        if brace_idx == -1:
            raise SpecParseError(f"GraphQL {kind} {tname!r} missing '{{'")
        depth = 1
        j = brace_idx + 1
        while j < n and depth > 0:
            if stripped[j] == "{":
                depth += 1
            elif stripped[j] == "}":
                depth -= 1
            j += 1
        body = stripped[brace_idx + 1 : j - 1]
        pos = j

        if kind == "schema":
            qm = re.search(r"\bquery\s*:\s*([A-Za-z_][A-Za-z0-9_]*)", body)
            mm = re.search(r"\bmutation\s*:\s*([A-Za-z_][A-Za-z0-9_]*)", body)
            if qm:
                query_root = qm.group(1)
            if mm:
                mutation_root = mm.group(1)
        elif kind == "enum":
            vals = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body)
            enum_types.setdefault(tname, []).extend(vals)
        elif kind == "input":
            input_types.setdefault(tname, []).extend(_split_gql_fields(body))
        elif kind in ("type", "interface"):
            object_types.setdefault(tname, []).extend(_split_gql_fields(body))

    q_fields = object_types.get(query_root, [])
    m_fields = object_types.get(mutation_root, [])
    if not q_fields and not m_fields:
        raise SpecParseError("GraphQL SDL defines neither Query nor Mutation fields")

    base_url = base_url_override.strip().rstrip("/") or "https://api.example.com/graphql"
    operations: list[dict[str, Any]] = []
    used_syms: set[str] = set()

    def _selection_for(ret_type: str) -> str:
        base = _gql_base_type(ret_type)
        if base not in object_types or not object_types[base]:
            return ""
        scalar_fields = [
            f["name"]
            for f in object_types[base]
            if _gql_base_type(f["return_type"]) not in object_types
        ]
        chosen = scalar_fields[:5] or [object_types[base][0]["name"]]
        return " { " + " ".join(chosen) + " }"

    for op_kind, fields in (("mutation", m_fields), ("query", q_fields)):
        for f in fields:
            fname = f["name"]
            sym_base = f"{op_kind.upper()}_{_to_upper_snake(fname)}"[:64]
            sym = sym_base
            idx = 2
            while sym in used_syms:
                sym = f"{sym_base}_{idx}"
                idx += 1
            used_syms.add(sym)

            args = f["args"]
            ret_type = f["return_type"]
            role = _classify_gql_role(op_kind, fname, args, ret_type)
            ret_base = _gql_base_type(ret_type)
            resource = ret_base.lower() if ret_base not in ("Boolean", "String", "Int", "Float", "ID") else _to_upper_snake(fname).lower()

            var_defs = ", ".join(f"${an}: {at}" for an, at in args)
            call_args = ", ".join(f"{an}: ${an}" for an, _ in args)
            sig = f"({var_defs})" if var_defs else ""
            call = f"({call_args})" if call_args else ""
            sel = _selection_for(ret_type)
            query_doc = f"{op_kind} {fname}{sig} {{ {fname}{call}{sel} }}"
            variables = {an: _gql_sample_value(at, input_types, enum_types) for an, at in args}

            operations.append(
                {
                    "symbol": sym,
                    "method": "POST",
                    "path": "/graphql",
                    "url_template": base_url,
                    "operation_id": fname,
                    "operation_type": op_kind,
                    "resource": resource,
                    "role": role,
                    "requires_auth": any(k in fname.lower() for k in ("create", "update", "delete")) and any(
                        _classify_gql_role("mutation", mf["name"], mf["args"], mf["return_type"]) == "AUTH_LOGIN"
                        for mf in m_fields
                    ),
                    "headers": {"Content-Type": "application/json", "Accept": "application/json"},
                    "body_example": {"query": query_doc, "variables": variables},
                    "expected_statuses": ["200"],
                }
            )

    active_ops = _select_balanced_operations(operations, max_alphabet)
    resources = sorted({op["resource"] for op in operations})
    return {
        "spec_kind": "graphql",
        "spec_version": "graphql-sdl",
        "spec_title": f"GraphQL ({query_root}/{mutation_root})",
        "base_url": base_url,
        "auth_schemes": ["bearer_header"] if any(o["role"] == "AUTH_LOGIN" for o in operations) else [],
        "all_operations_count": len(operations),
        "resources": resources,
        "operations": active_ops,
    }


# ---------------------------------------------------------------------------
# Protocol Mealy FSM Synthesizer + Active L* + Bounded Chow W-Method
# ---------------------------------------------------------------------------

class BlackBoxProtocolOracle:
    """Closure-isolated black-box Mealy oracle exposing ONLY `reset()` and `step(symbol)`."""

    __slots__ = ("name", "alphabet", "_reset_fn", "_step_fn")

    def __init__(
        self,
        name: str,
        alphabet: Sequence[str],
        reset_fn: Callable[[], None],
        step_fn: Callable[[str], str],
    ) -> None:
        alpha = tuple(dict.fromkeys(str(sym) for sym in alphabet))
        if not alpha:
            raise ValueError("Oracle alphabet must be non-empty")
        self.name = str(name)
        self.alphabet = alpha
        self._reset_fn = reset_fn
        self._step_fn = step_fn

    def reset(self) -> None:
        self._reset_fn()

    def step(self, symbol: str) -> str:
        if symbol not in self.alphabet:
            raise ValueError(f"Unknown symbol {symbol!r}")
        return self._step_fn(symbol)


class MealyFSM:
    """Deterministic complete Mealy finite-state machine."""

    def __init__(
        self,
        *,
        states: tuple[str, ...],
        initial_state: str,
        alphabet: tuple[str, ...],
        transitions: dict[str, dict[str, tuple[str, str]]],
        learning_stats: dict[str, Any] | None = None,
        w_method_report: dict[str, Any] | None = None,
    ) -> None:
        self.states = states
        self.initial_state = initial_state
        self.alphabet = alphabet
        self.transitions = transitions
        self.learning_stats = dict(learning_stats or {})
        self.w_method_report = dict(w_method_report or {})

    def step_from(self, state: str, symbol: str) -> tuple[str, str]:
        return self.transitions[state][symbol]

    def state_after(self, sequence: Iterable[str]) -> str:
        cur = self.initial_state
        for sym in sequence:
            cur, _ = self.step_from(cur, sym)
        return cur

    def run(self, sequence: Iterable[str]) -> tuple[str, ...]:
        cur = self.initial_state
        outs: list[str] = []
        for sym in sequence:
            cur, out = self.step_from(cur, sym)
            outs.append(out)
        return tuple(outs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "states": list(self.states),
            "initial_state": self.initial_state,
            "alphabet": list(self.alphabet),
            "transitions": {
                st: {sym: [nxt, out] for sym, (nxt, out) in self.transitions[st].items()}
                for st in self.states
            },
        }


class _OracleQuerier:
    """Prefix-memoized membership wrapper interacting strictly via reset() & step()."""

    def __init__(self, oracle: BlackBoxProtocolOracle, alphabet: tuple[str, ...]) -> None:
        self._oracle = oracle
        self.alphabet = alphabet
        self._last_out_cache: dict[tuple[str, ...], str] = {}
        self.membership_queries = 0
        self.oracle_resets = 0
        self.oracle_steps = 0

    def query_trace(self, seq: tuple[str, ...]) -> tuple[str, ...]:
        if not seq:
            return ()
        if all(seq[:i] in self._last_out_cache for i in range(1, len(seq) + 1)):
            return tuple(self._last_out_cache[seq[:i]] for i in range(1, len(seq) + 1))

        self._oracle.reset()
        self.oracle_resets += 1
        self.membership_queries += 1
        outs: list[str] = []
        for idx, sym in enumerate(seq, start=1):
            out = self._oracle.step(sym)
            self.oracle_steps += 1
            self._last_out_cache[seq[:idx]] = out
            outs.append(out)
        return tuple(outs)

    def query_last(self, seq: tuple[str, ...]) -> str:
        if not seq:
            raise ValueError("Empty membership query")
        cached = self._last_out_cache.get(seq)
        if cached is not None:
            return cached
        return self.query_trace(seq)[-1]


class ObservationTable:
    """Shahbaz-Groz / Angluin Mealy Observation Table (S, E, T)."""

    def __init__(self, alphabet: tuple[str, ...], querier: _OracleQuerier) -> None:
        self.alphabet = alphabet
        self._querier = querier
        self.S: list[tuple[str, ...]] = [()]
        self._S_set = {()}
        self.E: list[tuple[str, ...]] = [(a,) for a in alphabet]
        self._E_set = set(self.E)
        self._cells: dict[tuple[tuple[str, ...], tuple[str, ...]], str] = {}
        self._fill()

    def _cell(self, prefix: tuple[str, ...], suffix: tuple[str, ...]) -> str:
        key = (prefix, suffix)
        val = self._cells.get(key)
        if val is None:
            val = self._querier.query_last(prefix + suffix)
            self._cells[key] = val
        return val

    def _s_extensions(self) -> list[tuple[str, ...]]:
        exts: list[tuple[str, ...]] = []
        for s in self.S:
            for a in self.alphabet:
                cand = s + (a,)
                if cand not in self._S_set:
                    exts.append(cand)
        return exts

    def _fill(self) -> None:
        for r in self.S + self._s_extensions():
            for e in self.E:
                self._cell(r, e)

    def row(self, prefix: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(self._cell(prefix, e) for e in self.E)

    def find_unclosed_row(self) -> tuple[str, ...] | None:
        s_rows = {self.row(s) for s in self.S}
        for ext in self._s_extensions():
            if self.row(ext) not in s_rows:
                return ext
        return None

    def find_inconsistency(self) -> tuple[tuple[str, ...], tuple[str, ...], str, tuple[str, ...]] | None:
        by_row: dict[tuple[str, ...], list[tuple[str, ...]]] = {}
        for s in self.S:
            by_row.setdefault(self.row(s), []).append(s)
        for group in by_row.values():
            if len(group) < 2:
                continue
            base = group[0]
            for other in group[1:]:
                for a in self.alphabet:
                    ext_a = base + (a,)
                    ext_b = other + (a,)
                    for e in self.E:
                        if self._cell(ext_a, e) != self._cell(ext_b, e):
                            return (base, other, a, e)
        return None

    def add_state_prefix(self, seq: tuple[str, ...]) -> None:
        for i in range(len(seq) + 1):
            pref = seq[:i]
            if pref not in self._S_set:
                self.S.append(pref)
                self._S_set.add(pref)
        self._fill()

    def add_suffix_with_closure(self, suffix: tuple[str, ...]) -> None:
        if not suffix:
            return
        for i in range(len(suffix) - 1, -1, -1):
            sub = suffix[i:]
            if sub not in self._E_set:
                self.E.append(sub)
                self._E_set.add(sub)
        self._fill()

    def make_closed_and_consistent(self) -> None:
        while True:
            unclosed = self.find_unclosed_row()
            if unclosed is not None:
                self.add_state_prefix(unclosed)
                continue
            inc = self.find_inconsistency()
            if inc is not None:
                _, _, a, e = inc
                self.add_suffix_with_closure((a,) + e)
                continue
            break

    def build_hypothesis(self) -> MealyFSM:
        row_to_idx: dict[tuple[str, ...], int] = {}
        reps: list[tuple[str, ...]] = []
        for s in self.S:
            r = self.row(s)
            if r not in row_to_idx:
                row_to_idx[r] = len(reps)
                reps.append(s)
        states = tuple(f"S{i}" for i in range(len(reps)))
        transitions: dict[str, dict[str, tuple[str, str]]] = {}
        for idx, rep in enumerate(reps):
            edges: dict[str, tuple[str, str]] = {}
            for a in self.alphabet:
                out = self._cell(rep, (a,))
                nxt_idx = row_to_idx[self.row(rep + (a,))]
                edges[a] = (states[nxt_idx], out)
            transitions[states[idx]] = edges
        return MealyFSM(states=states, initial_state=states[0], alphabet=self.alphabet, transitions=transitions)


def compute_state_cover(fsm: MealyFSM) -> tuple[tuple[str, ...], ...]:
    visited = {fsm.initial_state: ()}
    queue: deque[str] = deque([fsm.initial_state])
    cover: list[tuple[str, ...]] = [()]
    while queue:
        st = queue.popleft()
        path = visited[st]
        for sym in fsm.alphabet:
            nxt, _ = fsm.step_from(st, sym)
            if nxt not in visited:
                nxt_path = path + (sym,)
                visited[nxt] = nxt_path
                cover.append(nxt_path)
                queue.append(nxt)
    return tuple(cover)


def compute_characterization_set(fsm: MealyFSM) -> tuple[tuple[str, ...], ...]:
    """Compute minimal Moore-refined Chow characterization set `W`."""
    if len(fsm.states) <= 1:
        return (fsm.alphabet[:1],) if fsm.alphabet else ()

    witnesses: list[tuple[str, ...]] = []
    witness_set: set[tuple[str, ...]] = set()

    def _add_witness(w: tuple[str, ...]) -> None:
        if w not in witness_set:
            witness_set.add(w)
            witnesses.append(w)

    sig1 = {st: tuple(fsm.step_from(st, sym)[1] for sym in fsm.alphabet) for st in fsm.states}
    block_map: dict[tuple[str, ...], list[str]] = {}
    for st in fsm.states:
        block_map.setdefault(sig1[st], []).append(st)

    rep_states = [grp[0] for grp in block_map.values()]
    for i in range(len(rep_states)):
        for j in range(i + 1, len(rep_states)):
            s1, s2 = rep_states[i], rep_states[j]
            for sym in fsm.alphabet:
                if fsm.step_from(s1, sym)[1] != fsm.step_from(s2, sym)[1]:
                    _add_witness((sym,))
                    break

    blocks = list(block_map.values())
    state_to_block = {st: b_idx for b_idx, grp in enumerate(blocks) for st in grp}

    changed = True
    while changed:
        changed = False
        new_blocks: list[list[str]] = []
        for grp in blocks:
            if len(grp) <= 1:
                new_blocks.append(grp)
                continue
            sub_map: dict[tuple[int, ...], list[str]] = {}
            for st in grp:
                sig = tuple(state_to_block[fsm.step_from(st, sym)[0]] for sym in fsm.alphabet)
                sub_map.setdefault(sig, []).append(st)
            if len(sub_map) > 1:
                changed = True
                sub_groups = list(sub_map.values())
                for i in range(len(sub_groups)):
                    for j in range(i + 1, len(sub_groups)):
                        a_st, b_st = sub_groups[i][0], sub_groups[j][0]
                        for sym in fsm.alphabet:
                            na, _ = fsm.step_from(a_st, sym)
                            nb, _ = fsm.step_from(b_st, sym)
                            if state_to_block[na] != state_to_block[nb]:
                                for w in witnesses:
                                    ca, cb = na, nb
                                    diff = False
                                    for ws in w:
                                        ca, oa = fsm.step_from(ca, ws)
                                        cb, ob = fsm.step_from(cb, ws)
                                        if oa != ob:
                                            diff = True
                                            break
                                    if diff:
                                        _add_witness((sym,) + w)
                                        break
                                break
                new_blocks.extend(sub_groups)
            else:
                new_blocks.append(grp)
        blocks = new_blocks
        state_to_block = {st: b_idx for b_idx, grp in enumerate(blocks) for st in grp}

    return tuple(witnesses) if witnesses else (fsm.alphabet[:1],)


def _iter_bounded_words(alphabet: tuple[str, ...], max_len: int) -> Iterator[tuple[str, ...]]:
    """Yield words in `Sigma^{0..max_len}` in BFS length-first deterministic order."""
    yield ()
    if max_len <= 0:
        return
    frontier: list[tuple[str, ...]] = [()]
    for _ in range(max_len):
        next_frontier: list[tuple[str, ...]] = []
        for pref in frontier:
            for sym in alphabet:
                w = pref + (sym,)
                yield w
                next_frontier.append(w)
        frontier = next_frontier


def _w_method_check(
    fsm: MealyFSM,
    querier: _OracleQuerier,
    *,
    mid_depth: int,
    max_evals: int = 12_000,
) -> dict[str, Any]:
    state_cover = compute_state_cover(fsm)
    w_set = compute_characterization_set(fsm)
    seen: set[tuple[str, ...]] = set()
    checked = 0
    for mid in _iter_bounded_words(fsm.alphabet, mid_depth):
        for p in state_cover:
            pm = p + mid
            for w in w_set:
                seq = pm + w
                if seq in seen:
                    continue
                seen.add(seq)
                checked += 1
                hyp_out = fsm.run(seq)
                ora_out = querier.query_trace(seq)
                if hyp_out != ora_out:
                    fail_idx = next(i for i, (ho, oo) in enumerate(zip(hyp_out, ora_out)) if ho != oo)
                    return {
                        "equivalent": False,
                        "counterexample": seq[: fail_idx + 1],
                        "checked_sequences": checked,
                    }
                if checked >= max_evals:
                    return {"equivalent": True, "counterexample": None, "checked_sequences": checked}
    return {"equivalent": True, "counterexample": None, "checked_sequences": checked}


def _extract_suffix_rivest_schapire(
    hypothesis: MealyFSM,
    table: ObservationTable,
    querier: _OracleQuerier,
    counterexample: tuple[str, ...],
) -> tuple[str, ...]:
    m = len(counterexample)
    if m < 2:
        return counterexample
    state_to_rep: dict[str, tuple[str, ...]] = {}
    seen_rows: set[tuple[str, ...]] = set()
    idx = 0
    for s in table.S:
        r = table.row(s)
        if r not in seen_rows:
            seen_rows.add(r)
            state_to_rep[f"S{idx}"] = s
            idx += 1

    def _pred(k: int) -> str:
        u_k = state_to_rep[hypothesis.state_after(counterexample[:k])]
        return querier.query_last(u_k + counterexample[k:])

    lo, hi = 0, m - 1
    base_val = _pred(lo)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _pred(mid) == base_val:
            lo = mid
        else:
            hi = mid
    return counterexample[lo + 1 :]


def learn_mealy_lstar(oracle: BlackBoxProtocolOracle, *, extra_depth: int = 1, max_rounds: int = 64) -> MealyFSM:
    querier = _OracleQuerier(oracle, oracle.alphabet)
    table = ObservationTable(oracle.alphabet, querier)

    # Adaptive W-method mid_depth cap keeps equivalence oracle fast even when |Sigma| >= 20
    alpha_len = max(1, len(oracle.alphabet))
    eq_mid_depth = 1
    for d in range(2, extra_depth + 2):
        if (alpha_len ** d) * 16 <= 10_000:
            eq_mid_depth = d
        else:
            break

    hypothesis: MealyFSM | None = None
    eq_report: dict[str, Any] = {}
    rounds = 0
    for _ in range(max_rounds):
        rounds += 1
        table.make_closed_and_consistent()
        hypothesis = table.build_hypothesis()
        eq_report = _w_method_check(hypothesis, querier, mid_depth=eq_mid_depth)
        if eq_report["equivalent"]:
            break
        ce = eq_report["counterexample"]
        suffix = _extract_suffix_rivest_schapire(hypothesis, table, querier, ce)
        table.add_suffix_with_closure(suffix)
    else:
        raise RuntimeError(f"Mealy L* exceeded {max_rounds} rounds")

    assert hypothesis is not None
    hypothesis.w_method_report = eq_report
    hypothesis.learning_stats = {
        "rounds": rounds,
        "states_learned": len(hypothesis.states),
        "table_S_size": len(table.S),
        "table_E_size": len(table.E),
        "membership_queries": querier.membership_queries,
        "oracle_resets": querier.oracle_resets,
        "oracle_steps": querier.oracle_steps,
        "eq_mid_depth_checked": eq_mid_depth,
    }
    return hypothesis


def _build_reference_mealy_spec(parsed_spec: dict[str, Any]) -> tuple[
    tuple[str, ...],
    str,
    dict[str, dict[str, tuple[str, str]]],
    dict[str, dict[str, Any]],
]:
    """Synthesize a total, minimal, connected reference Mealy FSM & symbol_to_request map."""
    ops = list(parsed_spec["operations"])
    roles = {op["role"] for op in ops}
    has_auth = bool(parsed_spec.get("auth_schemes")) or ("AUTH_LOGIN" in roles) or any(op["requires_auth"] for op in ops)

    symbol_to_request: dict[str, dict[str, Any]] = {}
    for op in ops:
        symbol_to_request[op["symbol"]] = {
            "method": op["method"],
            "path": op["path"],
            "url_template": op["url_template"],
            "headers": op.get("headers") or {"Accept": "application/json"},
            "path_params": op.get("path_params") or {},
            "query_params": op.get("query_params") or {},
            "body_example": op.get("body_example"),
            "expected_statuses": op.get("expected_statuses") or ["200"],
            "operation_id": op.get("operation_id") or op["symbol"],
            "resource": op["resource"],
            "role": op["role"],
            "requires_auth": bool(op.get("requires_auth")),
        }

    # If protected endpoints exist without an explicit login/logout op, expose harness auth symbols
    if has_auth and "AUTH_LOGIN" not in roles:
        symbol_to_request["HARNESS_AUTH_SET"] = {
            "method": "HARNESS",
            "path": "/__testbench/auth",
            "url_template": f"{parsed_spec['base_url'].rstrip('/')}/__testbench/auth",
            "headers": {"Authorization": "Bearer __TESTBENCH_TOKEN__"},
            "path_params": {},
            "query_params": {},
            "body_example": {"action": "set_valid_credential"},
            "expected_statuses": ["200"],
            "operation_id": "harnessAuthSet",
            "resource": "auth",
            "role": "AUTH_LOGIN",
            "requires_auth": False,
        }
        symbol_to_request["HARNESS_AUTH_CLEAR"] = {
            "method": "HARNESS",
            "path": "/__testbench/auth",
            "url_template": f"{parsed_spec['base_url'].rstrip('/')}/__testbench/auth",
            "headers": {},
            "path_params": {},
            "query_params": {},
            "body_example": {"action": "clear_credential"},
            "expected_statuses": ["200"],
            "operation_id": "harnessAuthClear",
            "resource": "auth",
            "role": "AUTH_LOGOUT",
            "requires_auth": False,
        }
        roles.add("AUTH_LOGIN")
        roles.add("AUTH_LOGOUT")

    alphabet = tuple(symbol_to_request.keys())

    # Determine minimal reachable resource lifecycle phases
    has_create = "CREATE" in roles
    has_update = "UPDATE" in roles
    has_delete = "DELETE" in roles
    has_read_item = "READ_ITEM" in roles
    has_action = "ACTION" in roles

    phases: list[str]
    if has_create or has_update:
        phases = ["UNCREATED", "CREATED"]
        if has_update:
            phases.append("UPDATED")
        if has_delete:
            phases.append("DELETED")
    elif has_delete:
        phases = ["ACTIVE", "DELETED"]
    elif has_action:
        phases = ["IDLE", "ACTIVE"]
    else:
        phases = ["READY"]

    # Check if secondary CRUD resource exists so we only expand if compact
    auth_states = ["UNAUTH", "AUTH"] if (has_auth and "AUTH_LOGIN" in roles) else ["AUTH"]
    if len(auth_states) == 2:
        # Single UNAUTH state + per-phase AUTH states (all reachable and distinguishable)
        semantic_states = ["UNAUTH"] + [f"AUTH_{p}" for p in phases]
    else:
        semantic_states = list(phases)

    initial_semantic = semantic_states[0]
    transitions: dict[str, dict[str, tuple[str, str]]] = {}

    for st in semantic_states:
        is_unauth = st == "UNAUTH"
        phase = phases[0] if is_unauth else (st[5:] if st.startswith("AUTH_") else st)
        edges: dict[str, tuple[str, str]] = {}

        for sym in alphabet:
            meta = symbol_to_request[sym]
            role = meta["role"]
            req_auth = meta["requires_auth"]

            if is_unauth:
                if role == "AUTH_LOGIN":
                    nxt = f"AUTH_{phases[0]}" if len(auth_states) == 2 else phases[0]
                    edges[sym] = (nxt, "200_AUTH_OK")
                elif role == "AUTH_LOGOUT":
                    edges[sym] = (st, "401_NOT_AUTHENTICATED")
                elif req_auth or has_auth:
                    # Wait: only mark 401 when requires_auth OR when auth gate protects state mutation
                    if req_auth or role in ("CREATE", "UPDATE", "DELETE", "ACTION"):
                        edges[sym] = (st, "401_UNAUTHORIZED")
                    else:
                        edges[sym] = (st, "200_PUBLIC_READ")
                continue

            # Authenticated / non-auth states
            if role == "AUTH_LOGIN":
                edges[sym] = (st, "200_ALREADY_AUTH")
                continue
            if role == "AUTH_LOGOUT":
                nxt = "UNAUTH" if "UNAUTH" in semantic_states else st
                edges[sym] = (nxt, "200_LOGGED_OUT")
                continue

            prefix = "AUTH_" if len(auth_states) == 2 else ""

            if phases == ["READY"]:
                edges[sym] = (st, "200_OK")
            elif phases == ["ACTIVE", "DELETED"]:
                if role == "DELETE":
                    edges[sym] = (f"{prefix}DELETED", "200_DELETED") if phase == "ACTIVE" else (st, "410_ALREADY_DELETED")
                elif phase == "DELETED":
                    edges[sym] = (st, "410_GONE")
                else:
                    edges[sym] = (st, "200_ITEM_OK")
            elif phases == ["IDLE", "ACTIVE"]:
                if role == "ACTION":
                    nxt = f"{prefix}ACTIVE" if phase == "IDLE" else st
                    out = "200_ACTION_ACTIVATED" if phase == "IDLE" else "200_ACTION_REPEAT"
                    edges[sym] = (nxt, out)
                else:
                    out = "200_READ_ACTIVE" if phase == "ACTIVE" else "200_READ_IDLE"
                    edges[sym] = (st, out)
            else:
                # Resource lifecycle UNCREATED -> CREATED -> UPDATED -> DELETED
                if role == "CREATE":
                    if phase in ("UNCREATED", "DELETED"):
                        out = "201_RECREATED" if phase == "DELETED" else "201_CREATED"
                        edges[sym] = (f"{prefix}CREATED", out)
                    else:
                        edges[sym] = (st, "409_ALREADY_EXISTS")
                elif role == "UPDATE":
                    if phase in ("UNCREATED", "DELETED"):
                        if not has_create and phase == "UNCREATED":
                            edges[sym] = (f"{prefix}CREATED", "201_UPSERTED")
                        else:
                            out = "410_GONE" if phase == "DELETED" else "404_NOT_FOUND"
                            edges[sym] = (st, out)
                    elif phase == "CREATED" and "UPDATED" in phases:
                        edges[sym] = (f"{prefix}UPDATED", "200_UPDATED")
                    else:
                        edges[sym] = (st, "200_UPDATED_IDEMPOTENT")
                elif role == "DELETE":
                    if phase == "UNCREATED":
                        edges[sym] = (st, "404_NOT_FOUND")
                    elif phase == "DELETED":
                        edges[sym] = (st, "410_ALREADY_DELETED")
                    else:
                        edges[sym] = (f"{prefix}DELETED", "200_DELETED")
                elif role == "READ_ITEM":
                    if phase == "UNCREATED":
                        edges[sym] = (st, "404_NOT_FOUND")
                    elif phase == "DELETED":
                        edges[sym] = (st, "410_GONE")
                    elif phase == "UPDATED":
                        edges[sym] = (st, "200_ITEM_UPDATED")
                    else:
                        edges[sym] = (st, "200_ITEM_OK")
                elif role == "READ_LIST":
                    if phase == "UNCREATED":
                        edges[sym] = (st, "200_LIST_EMPTY")
                    elif phase == "DELETED":
                        edges[sym] = (st, "200_LIST_TOMBSTONE")
                    elif phase == "UPDATED":
                        edges[sym] = (st, "200_LIST_UPDATED")
                    else:
                        edges[sym] = (st, "200_LIST_NONEMPTY")
                else:  # ACTION
                    if phase in ("UNCREATED", "DELETED"):
                        edges[sym] = (st, "409_PRECONDITION_MISSING")
                    elif phase == "UPDATED":
                        edges[sym] = (st, "200_ACTION_ON_UPDATED")
                    else:
                        edges[sym] = (st, "200_ACTION_OK")

        transitions[st] = edges

    return alphabet, initial_semantic, transitions, symbol_to_request


def _generate_bounded_w_sequences(
    *,
    state_cover: tuple[tuple[str, ...], ...],
    alphabet: tuple[str, ...],
    w_set: tuple[tuple[str, ...], ...],
    extra_depth: int,
    max_sequences: int,
) -> tuple[list[list[str]], int, bool]:
    """Generate deterministic, deduplicated, bounded `test_sequences` from `P . Sigma^{<=extra_depth} . W`."""
    alpha_len = len(alphabet)
    mid_words_count = sum(alpha_len ** d for d in range(extra_depth + 1))
    theoretical_space = len(state_cover) * mid_words_count * max(1, len(w_set))

    sequences: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    truncated = False

    for mid in _iter_bounded_words(alphabet, extra_depth):
        for p in state_cover:
            pm = p + mid
            for w in w_set:
                seq = pm + w
                if seq in seen:
                    continue
                seen.add(seq)
                if len(sequences) >= max_sequences:
                    truncated = True
                    return sequences, theoretical_space, truncated
                sequences.append(list(seq))
    return sequences, theoretical_space, truncated


def compile_spec_to_mealy_testbench(
    parsed_spec: dict[str, Any],
    *,
    extra_depth: int = DEFAULT_EXTRA_DEPTH,
    max_sequences: int = DEFAULT_MAX_SEQUENCES,
) -> dict[str, Any]:
    alphabet, initial_sem, ref_transitions, symbol_to_request = _build_reference_mealy_spec(parsed_spec)

    # Construct closure-isolated BlackBoxProtocolOracle
    state_box = [initial_sem]

    def _reset() -> None:
        state_box[0] = initial_sem

    def _step(sym: str) -> str:
        nxt, out = ref_transitions[state_box[0]][sym]
        state_box[0] = nxt
        return out

    oracle = BlackBoxProtocolOracle(
        name=parsed_spec.get("spec_title") or "SpecOracle",
        alphabet=alphabet,
        reset_fn=_reset,
        step_fn=_step,
    )

    learned = learn_mealy_lstar(oracle, extra_depth=extra_depth)
    state_cover = compute_state_cover(learned)
    w_set = compute_characterization_set(learned)

    # Map canonical L* states S0..Sn back to semantic state labels via access sequences
    state_labels: dict[str, str] = {}
    for p in state_cover:
        sem_st = initial_sem
        for sym in p:
            sem_st, _ = ref_transitions[sem_st][sym]
        learned_st = learned.state_after(p)
        state_labels[learned_st] = sem_st

    test_sequences, theoretical_space, truncated = _generate_bounded_w_sequences(
        state_cover=state_cover,
        alphabet=learned.alphabet,
        w_set=w_set,
        extra_depth=extra_depth,
        max_sequences=max_sequences,
    )

    base_url = parsed_spec["base_url"]
    http_harness = {
        "spec_kind": parsed_spec["spec_kind"],
        "base_url": base_url,
        "reset": {
            "method": "POST",
            "url": f"{base_url.rstrip('/')}/__testbench/reset",
            "headers": {"Content-Type": "application/json"},
            "description": "Reset target SUT / clean-room sandbox state and clear auth/session state before executing each test sequence.",
        },
        "step_template": {
            "description": "For each symbol in test_sequences[i], lookup symbol_to_request[symbol], substitute path/query/body placeholders, execute HTTP request, and compare response status/shape against learned_mealy_fsm.",
            "variables": {"id": "sample_id", "auth_header": "Bearer __TESTBENCH_TOKEN__"},
        },
        "symbol_to_request": symbol_to_request,
        "state_labels": state_labels,
        "learned_mealy_fsm": learned.to_dict(),
        "state_cover_P": [list(p) for p in state_cover],
        "characterization_set_W": [list(w) for w in w_set],
        "w_method_bounds": {
            "extra_depth": extra_depth,
            "alphabet_size": len(learned.alphabet),
            "states_count": len(learned.states),
            "p_set_size": len(state_cover),
            "w_set_size": len(w_set),
            "max_sequences": max_sequences,
            "emitted_sequences": len(test_sequences),
            "theoretical_sequence_space": theoretical_space,
            "truncated": truncated,
        },
        "lstar_stats": learned.learning_stats,
        "all_operations_count": parsed_spec["all_operations_count"],
        "resources": parsed_spec["resources"],
        "auth_schemes": parsed_spec["auth_schemes"],
    }

    core = {
        "spec_kind": parsed_spec["spec_kind"],
        "spec_version": parsed_spec["spec_version"],
        "alphabet": list(learned.alphabet),
        "initial_state": learned.initial_state,
        "states_count": len(learned.states),
        "w_set_size": len(w_set),
        "test_sequences": test_sequences,
        "http_harness": http_harness,
    }
    harness_sha256 = canonical_sha256(core)
    return {
        **core,
        "spec_title": parsed_spec["spec_title"],
        "harness_sha256": harness_sha256,
    }


# ---------------------------------------------------------------------------
# Recursive Sibling RFC-3161 TSA Composition (PD-003) & 7d ArchiveCache
# ---------------------------------------------------------------------------

def _default_tsa_invoker(sha256_hex: str, timeout: float = 12.0) -> dict[str, Any]:
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret(_RUNNER_TOKEN_CANDIDATES)
    if tok:
        endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
        body = json.dumps(
            {
                "inputs": {
                    "sha256": sha256_hex,
                    "mode": "issue",
                    "include_tsr_base64": True,
                    "tsa_order": ["digicert", "sectigo", "freetsa"],
                }
            },
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
                env = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            res = env.get("result")
            if isinstance(res, dict) and res.get("ok"):
                return {**res, "_transport": "bazaar_hand_runner"}
        except Exception:
            pass

    buyer_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_first_secret(_BUYER_KEY_CANDIDATES)
    if buyer_tok:
        idem = f"pd006_tsa_{sha256_hex[:20]}_{int(time.time() // 60)}"
        endpoint = f"{_STORE_URL_DEFAULT}/use/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
        body = json.dumps(
            {
                "input": {
                    "sha256": sha256_hex,
                    "mode": "issue",
                    "include_tsr_base64": True,
                    "tsa_order": ["digicert", "sectigo", "freetsa"],
                },
                "idem_key": idem,
                "max_cost_micros": 15_000,
                "timeout_sec": min(timeout, 12.0),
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
                "Idempotency-Key": idem,
            },
        )
        try:
            with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
                doc = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            out = doc.get("output")
            if isinstance(out, dict) and doc.get("outcome") == "ok" and out.get("ok"):
                return {**out, "_transport": "store_v2_live", "_run_id": str(doc.get("run_id") or "")}
        except Exception:
            pass

    return {"ok": False, "error": "SIBLING_MULTI_TSA_UNAVAILABLE"}


def _resolve_cache_db_path(ctx: dict[str, Any] | None = None) -> Path:
    if isinstance(ctx, dict) and ctx.get("cache_db_path"):
        return Path(str(ctx["cache_db_path"])).expanduser().resolve()
    env_path = os.environ.get("PD006_CACHE_DB", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    try:
        if DEFAULT_RACKNERD_STATE_DIR.is_dir() and os.access(DEFAULT_RACKNERD_STATE_DIR, os.W_OK):
            return DEFAULT_RACKNERD_STATE_DIR / "pd006_mealy_archive_cache.sqlite3"
    except OSError:
        pass
    return Path(tempfile.gettempdir()) / "pd006_mealy_archive_cache.sqlite3"


def _open_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mealy_testbench_cache (
            cache_key TEXT PRIMARY KEY,
            spec_kind TEXT NOT NULL,
            harness_sha256 TEXT NOT NULL,
            cached_at_epoch REAL NOT NULL,
            cached_at_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    return conn


def _cache_get(db_path: Path, cache_key: str, ttl_days: int) -> tuple[dict[str, Any], str] | None:
    now = time.time()
    ttl_sec = float(ttl_days) * 86_400.0
    with contextlib.closing(_open_cache_conn(db_path)) as conn:
        row = conn.execute(
            "SELECT cached_at_epoch, cached_at_utc, payload_json FROM mealy_testbench_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        cached_at_epoch, cached_at_utc, payload_json = float(row[0]), str(row[1]), str(row[2])
        if cached_at_epoch + ttl_sec <= now:
            conn.execute("DELETE FROM mealy_testbench_cache WHERE cache_key = ?", (cache_key,))
            conn.commit()
            return None
        conn.execute("UPDATE mealy_testbench_cache SET hits = hits + 1 WHERE cache_key = ?", (cache_key,))
        conn.commit()
    parsed = json.loads(payload_json)
    if not isinstance(parsed, dict) or not parsed.get("ok"):
        return None
    return parsed, cached_at_utc


def _cache_put(
    db_path: Path,
    cache_key: str,
    spec_kind: str,
    harness_sha256: str,
    epoch: float,
    cached_at_utc: str,
    payload: dict[str, Any],
) -> None:
    payload_str = json.dumps(payload, ensure_ascii=False)
    if len(payload_str.encode("utf-8")) > 512 * 1024:
        return
    with contextlib.closing(_open_cache_conn(db_path)) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO mealy_testbench_cache
                (cache_key, spec_kind, harness_sha256, cached_at_epoch, cached_at_utc, payload_json, hits)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (cache_key, spec_kind, harness_sha256, epoch, cached_at_utc, payload_str),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Entrypoint `handle(inputs, ctx)`
# ---------------------------------------------------------------------------

def _error_result(error: str, detail: str, elapsed_ms: float = 0.0) -> dict[str, Any]:
    return {
        "ok": False,
        "outcome": "fail",
        "card_id": CARD_ID,
        "error": error,
        "detail": detail,
        "spec_kind": "",
        "alphabet": [],
        "initial_state": "",
        "states_count": 0,
        "w_set_size": 0,
        "test_sequences": [],
        "http_harness": {},
        "harness_sha256": "",
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "paid_micros": 0,
        "price_usd": "$0.0000",
        "elapsed_ms": elapsed_ms,
    }


def _parse_bounded_int(raw: Any, default: int, lo: int, hi: int, name: str, *, strict_upper: bool = False) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"{name} must be an integer")
    if raw < lo or (strict_upper and raw > hi):
        raise ValueError(f"{name} must be between {lo} and {hi}, got {raw}")
    return min(hi, raw)


def handle(
    inputs: dict[str, Any],
    ctx: dict[str, Any] | None = None,
    *,
    transport: TransportFn | None = None,
    dns_resolver: DnsResolverFn | None = None,
    tsa_invoker: TsaInvokerFn | None = None,
    web_fetch_invoker: WebFetchInvokerFn | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    req = dict(inputs or {})

    unknown_keys = sorted(k for k in req.keys() if k not in _ALLOWED_INPUT_KEYS)
    if unknown_keys:
        return _error_result("UNSUPPORTED_INPUT_KEYS", f"Unsupported input keys: {unknown_keys}", round((time.monotonic() - t0) * 1000.0, 2))

    try:
        extra_depth = _parse_bounded_int(req.get("extra_depth"), DEFAULT_EXTRA_DEPTH, 0, MAX_EXTRA_DEPTH, "extra_depth", strict_upper=True)
        max_sequences = _parse_bounded_int(req.get("max_sequences"), DEFAULT_MAX_SEQUENCES, MIN_MAX_SEQUENCES, MAX_MAX_SEQUENCES, "max_sequences")
        max_alphabet = _parse_bounded_int(req.get("max_alphabet"), DEFAULT_MAX_ALPHABET, MIN_MAX_ALPHABET, MAX_MAX_ALPHABET, "max_alphabet")
        ttl_days = _parse_bounded_int(req.get("cache_ttl_days"), DEFAULT_CACHE_TTL_DAYS, MIN_CACHE_TTL_DAYS, MAX_CACHE_TTL_DAYS, "cache_ttl_days")
    except ValueError as exc:
        return _error_result("INVALID_PARAMETER", str(exc), round((time.monotonic() - t0) * 1000.0, 2))

    raw_url = req.get("openapi_url")
    raw_spec = req.get("openapi_spec")
    raw_gql = req.get("graphql_sdl")

    has_url = raw_url is not None and (not isinstance(raw_url, str) or bool(raw_url.strip()))
    has_spec = raw_spec is not None and (not isinstance(raw_spec, Mapping) or bool(raw_spec))
    has_gql = raw_gql is not None and (not isinstance(raw_gql, str) or bool(raw_gql.strip()))

    provided_count = int(has_url) + int(has_spec) + int(has_gql)
    if provided_count == 0:
        return _error_result("MISSING_SPEC_INPUT", "Provide exactly one of openapi_url, openapi_spec, or graphql_sdl", round((time.monotonic() - t0) * 1000.0, 2))
    if provided_count > 1:
        return _error_result("AMBIGUOUS_SPEC_INPUT", "Provide only one of openapi_url, openapi_spec, or graphql_sdl", round((time.monotonic() - t0) * 1000.0, 2))

    base_url_override = str(req.get("base_url") or "").strip()
    if base_url_override:
        try:
            validate_public_http_url(base_url_override, dns_resolver=dns_resolver)
        except ValueError as exc:
            return _error_result("INVALID_BASE_URL", str(exc), round((time.monotonic() - t0) * 1000.0, 2))

    bypass_cache = bool(req.get("bypass_cache", False))
    raw_include_tsr = req.get("include_tsr")
    include_tsr_required = raw_include_tsr is True
    include_tsr_wanted = raw_include_tsr is not False

    normalized_url = ""
    if has_url:
        try:
            normalized_url, _ = validate_public_http_url(raw_url, dns_resolver=dns_resolver)
        except ValueError as exc:
            return _error_result("SSRF_OR_INVALID_URL", str(exc), round((time.monotonic() - t0) * 1000.0, 2))
        cache_input_key = {"kind": "openapi_url", "url": normalized_url}
    elif has_spec:
        if not isinstance(raw_spec, Mapping):
            return _error_result("INVALID_OPENAPI_SPEC", "openapi_spec must be a JSON/YAML dict", round((time.monotonic() - t0) * 1000.0, 2))
        cache_input_key = {"kind": "openapi_spec", "spec_sha256": canonical_sha256(raw_spec)}
    else:
        if not isinstance(raw_gql, str):
            return _error_result("INVALID_GRAPHQL_SDL", "graphql_sdl must be a non-empty string", round((time.monotonic() - t0) * 1000.0, 2))
        cache_input_key = {"kind": "graphql_sdl", "sdl_sha256": hashlib.sha256(raw_gql.strip().encode("utf-8")).hexdigest()}

    cache_key = canonical_sha256(
        {
            **cache_input_key,
            "extra_depth": extra_depth,
            "max_sequences": max_sequences,
            "max_alphabet": max_alphabet,
            "base_url": base_url_override,
            "include_tsr": bool(raw_include_tsr) if raw_include_tsr is not None else "auto",
        }
    )

    db_path = _resolve_cache_db_path(ctx)
    if not bypass_cache:
        hit = _cache_get(db_path, cache_key, ttl_days)
        if hit is not None:
            cached_payload, cached_at_utc = hit
            out = dict(cached_payload)
            out["cache_hit"] = True
            out["archive_cache_discount_pct"] = REPEAT_DISCOUNT_PCT
            out["archive_cache_ttl_days"] = ttl_days
            out["cached_at_utc"] = cached_at_utc
            out["paid_micros"] = REPEAT_PRICE_MICROS
            out["price_usd"] = f"${REPEAT_PRICE_MICROS / 1_000_000:.4f}"
            out["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            return out

    used_cards: list[str] = []
    source_url = ""
    try:
        if has_url:
            source_url, raw_text, extra_cards = fetch_public_spec_text(
                normalized_url,
                transport=transport,
                dns_resolver=dns_resolver,
                web_fetch_invoker=web_fetch_invoker,
            )
            for c in extra_cards:
                if c not in used_cards:
                    used_cards.append(c)
            parsed_obj = parse_yaml_or_json(raw_text)
            parsed_spec = parse_openapi_spec(
                parsed_obj,
                source_url=source_url,
                base_url_override=base_url_override,
                max_alphabet=max_alphabet,
            )
        elif has_spec:
            parsed_spec = parse_openapi_spec(
                raw_spec,
                base_url_override=base_url_override,
                max_alphabet=max_alphabet,
            )
        else:
            parsed_spec = parse_graphql_sdl(
                raw_gql,
                base_url_override=base_url_override,
                max_alphabet=max_alphabet,
            )

        compiled = compile_spec_to_mealy_testbench(
            parsed_spec,
            extra_depth=extra_depth,
            max_sequences=max_sequences,
        )
    except (SpecParseError, ValueError, RuntimeError) as exc:
        err_code = "SSRF_OR_FETCH_ERROR" if has_url and "HTTP" not in str(exc) and "YAML" not in str(exc) else "MALFORMED_SPEC"
        if "DNS" in str(exc) or "SSRF" in str(exc) or "Blocked" in str(exc) or "Disallowed" in str(exc):
            err_code = "SSRF_BLOCKED"
        return _error_result(err_code, str(exc), round((time.monotonic() - t0) * 1000.0, 2))

    rfc3161_tsr = ""
    rfc3161_witness: dict[str, Any] | None = None
    if include_tsr_wanted:
        tsa_fn = tsa_invoker or _default_tsa_invoker
        tsa_res = tsa_fn(compiled["harness_sha256"], 12.0)
        if isinstance(tsa_res, Mapping) and tsa_res.get("ok") and tsa_res.get("tsr_base64"):
            if SIBLING_TSA_CARD_ID not in used_cards:
                used_cards.append(SIBLING_TSA_CARD_ID)
            rfc3161_tsr = str(tsa_res["tsr_base64"])
            rfc3161_witness = {
                "tsa_provider": tsa_res.get("tsa_provider", ""),
                "pki_status": tsa_res.get("pki_status", ""),
                "gen_time_utc": tsa_res.get("gen_time_utc", ""),
                "serial_number_hex": tsa_res.get("serial_number_hex", ""),
                "tsr_sha256": tsa_res.get("tsr_sha256", ""),
                "digest_verified": bool(tsa_res.get("digest_verified")),
                "cms_signature_verified": bool(tsa_res.get("cms_signature_verified")),
            }
        elif include_tsr_required:
            return _error_result(
                "TSA_STAMP_FAILED",
                str((tsa_res or {}).get("detail") or (tsa_res or {}).get("error") or "multi_tsa_rfc3161_failover_molecule failed"),
                round((time.monotonic() - t0) * 1000.0, 2),
            )

    now_epoch = time.time()
    cached_at_utc = utc_now_iso(now_epoch)
    result: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "spec_kind": compiled["spec_kind"],
        "spec_version": compiled["spec_version"],
        "spec_title": compiled["spec_title"],
        "source_url": source_url or normalized_url,
        "alphabet": compiled["alphabet"],
        "initial_state": compiled["initial_state"],
        "states_count": compiled["states_count"],
        "w_set_size": compiled["w_set_size"],
        "test_sequences": compiled["test_sequences"],
        "http_harness": compiled["http_harness"],
        "harness_sha256": compiled["harness_sha256"],
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "archive_cache_ttl_days": ttl_days,
        "cached_at_utc": cached_at_utc,
        "paid_micros": COLD_PRICE_MICROS,
        "price_usd": f"${COLD_PRICE_MICROS / 1_000_000:.4f}",
        "used_cards": used_cards,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
    if rfc3161_tsr:
        result["rfc3161_tsr"] = rfc3161_tsr
        result["rfc3161_witness"] = rfc3161_witness

    _cache_put(
        db_path,
        cache_key,
        compiled["spec_kind"],
        compiled["harness_sha256"],
        now_epoch,
        cached_at_utc,
        result,
    )
    return result
