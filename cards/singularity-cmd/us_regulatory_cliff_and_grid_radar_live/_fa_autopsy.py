"""Live Silent JS/WASM/API/Protocol & Named-Tier Wayback Price-Curve Autopsy Engine (pure Python stdlib)."""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any

try:
    from . import _fa_security, _fa_store
except ImportError:
    import _fa_security  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\']', re.I)
_LINK_PRELOAD_JS_RE = re.compile(
    r'<link[^>]+(?:as=["\']script["\']|rel=["\']modulepreload["\'])[^>]+href=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\']|'
    r'<link[^>]+href=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\'][^>]+(?:as=["\']script["\']|rel=["\']modulepreload["\'])',
    re.I,
)
_INLINE_NEXT_CHUNK_RE = re.compile(r'["\'](/_next/static/[^"\']+\.js(?:\?[^"\']*)?)["\']')
_BUILD_MANIFEST_CHUNK_RE = re.compile(r'["\']((?:static/|/_next/static/)?chunks/[^"\']+\.js(?:\?[^"\']*)?)["\']')
_WASM_SRC_RE = re.compile(
    r'(?:["\']([^"\'\s<>()]+\.wasm(?:\?[^"\'\s<>()]*)?)["\']|'
    r'new\s+URL\(\s*["\']([^"\'\s<>()]+\.wasm(?:\?[^"\'\s<>()]*)?)["\'])',
    re.I,
)
_API_ROUTE_RE = re.compile(r'["\'](/api/[a-zA-Z0-9_./${}:-]{2,96})["\']')
_GQL_TRPC_RE = re.compile(r'["\'](/(?:graphql|trpc/[a-zA-Z0-9_.-]{1,64}))["\']')
_WASM_ROUTE_RE = re.compile(r'(/(?:api|v[1-4]|graphql|trpc|rpc|ws)/[a-zA-Z0-9_./:-]{2,96})')
_WASM_URL_RE = re.compile(r'https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[a-zA-Z0-9_./?=&%:-]{0,120})?')
_WASM_ASCII_STR_RE = re.compile(rb'[\x20-\x7e]{5,180}')
_WASM_SYMBOL_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_.:/-]{4,72}$')

_ECON_CONST_RE = re.compile(
    r'["\']?(instantBuyback|buyback(?:Rate|Pct|Percent|Fee)?|percentageOfValue|takeRate|feeBps|platformFee|commission(?:Rate)?|'
    r'pricePer\w*|monthlyPrice|annualPrice|turboMode|public\s*:\s*false|houseEdge|payoutRate|maxSpin\w*)["\']?\s*[:=]\s*'
    r'([0-9]+(?:\.[0-9]+)?|true|false|"[0-9.$%]+")',
    re.I,
)
_PRICING_DOLLAR_RE = re.compile(
    r'\$([0-9]{1,4}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)\s*'
    r'(\s*(?:million|billion|thousand|[kmb]\b))?\s*'
    r'((?:/\s*(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*|editor\s*/\s*|project\s*/\s*|block\s*/\s*|domain\s*/\s*)?'
    r'(?:mo|month|yr|year|seat|user|1k|1m|spin|credit|gb|query|view|request|hr|hour)|'
    r'per\s+(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*|editor\s*/\s*)?(?:mo|month|yr|year|seat|user|1k|1,?000|1m|domain|block|gb|hour)))?',
    re.I,
)
_TAG_STRIP_BLOCK_RE = re.compile(r'<(script|style|svg|noscript|template)\b[^>]*>.*?</\1>', re.I | re.S)
_BLOCK_BREAK_TAG_RE = re.compile(r'</?(?:h[1-6]|div|section|article|li|tr|td|th|p|header|footer|aside|main|nav|br)\b[^>]*>', re.I)
_HTML_TAG_RE = re.compile(r'<[^>]+>')

_PROMO_OR_NONPRICE_BEFORE_RE = re.compile(
    r'\b(?:save|saving|savings|up\s+to|worth|win|winning|prize|jackpot|valued\s+at|value\s+of|'
    r'over|under|at\s+least|raise|raised|funding|invest(?:ed)?|spent|spend|get\s+back|'
    r'benefit(?:s)?|discount|credit(?:s)?\s+worth|free\s+credits?|reimburse(?:ment)?|bonus|'
    r'includes?|included|usage\s+credit|compute\s+credit|monthly\s+credits?)\s*$',
    re.I,
)
_NON_SUB_TIER_AFTER_RE = re.compile(
    r'^\s*(?:towards|credits?\b|in\s+credits?\b|in\s+usage\b|in\s+benefits?\b|of\s+(?:usage|credits?|compute|ai)\b|'
    r'off\b|back\b|bonus\b|base\s+fee\b|one-time\b|prepaid\b|pack\b|'
    r'per\s+(?:1k|1,?000|1m|25k|gb|tb|cu|credit|query|view|request|spin|call|domain|block|project|hour|hr|minute|min|email|sms|run|actor)\b|'
    r'/\s*(?:1k|1m|gb|tb|cu|credit|query|view|request|spin|call|project|domain|block|hour|hr|minute|min|email|sms|run|actor)\b)',
    re.I,
)
_ADDON_OR_USAGE_CTX_RE = re.compile(
    r'\b(?:add-?on|addon|credit\s+pack|extra\s+(?:seat|storage|bandwidth|egress|compute|credit|gb|ip)|'
    r'dedicated\s+ip|custom\s+domain|static\s+ip|overage|pay-as-you-go|usage-based\s+pack|'
    r'base\s+fee|spend\s+cap|compute\s+unit|pitr|point-in-time\s+recovery|hipaa\s+add-?on|soc2\s+add-?on|'
    r'ipv4|egress|bandwidth\s+overage|storage\s+overage|tech\s+training|training\s+session|hourly\s+support|'
    r'saml|sso|single\s+sign-?on|scim|directory\s+sync|audit\s+logs?|compliance\s+pack|'
    r'enterprise\s+support|dedicated\s+support|team\s*&\s*project\s+level)\b',
    re.I,
)
_FEATURE_MATRIX_MARKER_RE = re.compile(r'(?:[—–✓✔✗✕]|\|\s*(?:yes|no|included|-)\s*\|)', re.I)
_NON_TIER_COMPOUND_AFTER_RE = re.compile(
    r'^\s*(?:&|and\s+project\b|members?\b|level\b|features?\b|support\b|days?\b|hours?\b|trial\b|kit\b|tax\b|with\b)',
    re.I,
)

# Capture explicit named SaaS pricing tiers (including Pro+/Business+ variants so Pro+ never clobbers Pro)
_TIER_LABEL_RE = re.compile(
    r'\b(pro\+(?!\w)|pro\s+plus\b|business\+(?!\w)|business\s+plus\b|'
    r'(?:starter|basic|standard|core|hobby|free|solo|plus|pro|professional|premium|'
    r'team|teams|business|growth|scale|enterprise|enterprises|'
    r'hacker|developer|developers|individual|individuals|personal|creator|creators|super|ultra|add-?on)\b)',
    re.I,
)
# Strict canonicalization: ONLY singular/plural/exact synonyms; never collapse Core/Basic/Standard/Hacker into Starter!
_TIER_CANON_MAP: dict[str, str] = {
    "pro+": "pro_plus",
    "pro plus": "pro_plus",
    "business+": "business_plus",
    "business plus": "business_plus",
    "professional": "pro",
    "teams": "team",
    "enterprises": "enterprise",
    "developers": "developer",
    "individuals": "individual",
    "creators": "creator",
    "starter": "starter",
    "basic": "basic",
    "standard": "standard",
    "core": "core",
    "hobby": "hobby",
    "free": "free",
    "solo": "solo",
    "plus": "plus",
    "pro": "pro",
    "premium": "premium",
    "team": "team",
    "business": "business",
    "growth": "growth",
    "scale": "scale",
    "enterprise": "enterprise",
    "hacker": "hacker",
    "developer": "developer",
    "individual": "individual",
    "personal": "personal",
    "creator": "creator",
    "super": "super",
    "ultra": "ultra",
}

_STACK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "privy": ("privy.io", "auth.privy.io", "usePrivy"),
    "coinflow": ("coinflow", "coinflowlabs"),
    "stripe": ("js.stripe.com", "checkout.stripe.com", "stripe"),
    "helius": ("helius-rpc.com", "helius.xyz", "helius"),
    "ably": ("ably.io", "ably-realtime", "ably"),
    "supabase": ("supabase.co", "supabase.in", "supabase"),
    "vercel-blob": ("public.blob.vercel-storage.com", "vercel-storage"),
    "clerk": ("clerk.accounts", "clerk.com", "useClerk"),
    "posthog": ("posthog.com", "app.posthog", "us.i.posthog.com"),
    "sentry": ("sentry.io", "sentry"),
    "mixpanel": ("mixpanel.com", "api-js.mixpanel.com"),
    "intercom": ("intercom.io", "widget.intercom.io"),
    "cloudflare": ("challenges.cloudflare.com", "cloudflareinsights"),
    "algolia": ("algolia.net", "algolianet.com"),
    "plaid": ("plaid.com", "link.plaid.com"),
    "moonpay": ("moonpay.com", "buy.moonpay.com"),
    "solflare": ("solflare",),
    "phantom": ("phantom.app",),
    "alchemy": ("alchemy.com", "g.alchemy.com"),
    "turnkey": ("turnkey.com",),
    "resend": ("resend.com",),
    "lemonsqueezy": ("lemonsqueezy.com",),
    "paddle": ("paddle.com", "cdn.paddle.com"),
    "creem": ("creem.io",),
}

# Commodity self-hosted replacement catalog for transparent infra COGS estimation
_STACK_REPLACEMENT_CATALOG: dict[str, dict[str, Any]] = {
    "privy": {"role": "wallet_auth", "replacement": "SIWE/Ed25519 self-hosted JWT auth", "self_hosted_monthly_usd": 5.0, "build_hours": 8},
    "coinflow": {"role": "fiat_checkout", "replacement": "Base USDC x402 + direct Stripe Checkout", "self_hosted_monthly_usd": 0.0, "build_hours": 10},
    "stripe": {"role": "billing", "replacement": "Base USDC x402 (0% protocol rake) + Stripe fallback", "self_hosted_monthly_usd": 0.0, "build_hours": 6},
    "helius": {"role": "solana_rpc", "replacement": "Dedicated RPC node / cached indexer", "self_hosted_monthly_usd": 49.0, "build_hours": 8},
    "ably": {"role": "realtime_pubsub", "replacement": "Self-hosted SSE / WebSockets over Caddy/Go", "self_hosted_monthly_usd": 6.0, "build_hours": 6},
    "supabase": {"role": "postgres_auth", "replacement": "Self-hosted PostgreSQL 16 / SQLite WAL", "self_hosted_monthly_usd": 12.0, "build_hours": 10},
    "vercel-blob": {"role": "object_storage", "replacement": "Cloudflare R2 (0 egress) / local NVMe", "self_hosted_monthly_usd": 3.0, "build_hours": 3},
    "clerk": {"role": "user_auth", "replacement": "Self-hosted passkey/OIDC session store", "self_hosted_monthly_usd": 4.0, "build_hours": 8},
    "posthog": {"role": "analytics", "replacement": "Self-hosted ClickHouse/SQLite event log", "self_hosted_monthly_usd": 5.0, "build_hours": 4},
    "sentry": {"role": "error_tracking", "replacement": "Structured JSONL error sink + Telegram alert", "self_hosted_monthly_usd": 0.0, "build_hours": 2},
    "mixpanel": {"role": "funnel_analytics", "replacement": "SQLite funnel rollup", "self_hosted_monthly_usd": 0.0, "build_hours": 3},
    "intercom": {"role": "support_chat", "replacement": "AI triage webhook + email desk", "self_hosted_monthly_usd": 5.0, "build_hours": 4},
    "cloudflare": {"role": "edge_cdn", "replacement": "Cloudflare Free / Caddy reverse proxy", "self_hosted_monthly_usd": 0.0, "build_hours": 2},
    "algolia": {"role": "search_index", "replacement": "SQLite FTS5 / Meilisearch self-hosted", "self_hosted_monthly_usd": 8.0, "build_hours": 6},
    "plaid": {"role": "bank_linking", "replacement": "Direct ACH / OpenBanking aggregator", "self_hosted_monthly_usd": 25.0, "build_hours": 16},
    "moonpay": {"role": "crypto_onramp", "replacement": "Coinbase Onramp / direct USDC transfer", "self_hosted_monthly_usd": 0.0, "build_hours": 6},
    "alchemy": {"role": "evm_rpc", "replacement": "Self-hosted Reth/Erigon or multi-RPC failover", "self_hosted_monthly_usd": 29.0, "build_hours": 6},
    "turnkey": {"role": "key_custody", "replacement": "HSM / enclave signer", "self_hosted_monthly_usd": 20.0, "build_hours": 14},
    "resend": {"role": "transactional_email", "replacement": "Amazon SES ($0.10/1k) / Postmark", "self_hosted_monthly_usd": 3.0, "build_hours": 2},
    "lemonsqueezy": {"role": "mor_billing", "replacement": "Direct Stripe + x402 (save 5% MoR fee)", "self_hosted_monthly_usd": 0.0, "build_hours": 4},
    "paddle": {"role": "mor_billing", "replacement": "Direct Stripe + x402 (save 5% MoR fee)", "self_hosted_monthly_usd": 0.0, "build_hours": 4},
    "creem": {"role": "mor_billing", "replacement": "Direct Stripe + x402", "self_hosted_monthly_usd": 0.0, "build_hours": 4},
    "phantom": {"role": "wallet_adapter", "replacement": "Standard Solana Wallet Standard adapter", "self_hosted_monthly_usd": 0.0, "build_hours": 3},
    "solflare": {"role": "wallet_adapter", "replacement": "Standard Solana Wallet Standard adapter", "self_hosted_monthly_usd": 0.0, "build_hours": 3},
}

_SAFE_PUBLIC_PROBE_HINTS = ("config", "all", "public", "plans", "pricing", "tiers", "status", "health", "machines", "catalog", "flags")

_WASM_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}
_WASM_DESC_KINDS: dict[int, str] = {
    0: "func",
    1: "table",
    2: "memory",
    3: "global",
    4: "tag",
}


def _open_url_with_proxy_fallback(req: urllib.request.Request, *, timeout: float) -> Any:
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as err:
        reason_txt = str(err).lower()
        if any(k in reason_txt for k in ("proxy", "connection refused", "tunnel")):
            direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            return direct_opener.open(req, timeout=timeout)
        raise


def _fetch_bytes(url: str, *, max_bytes: int = 4_000_000, timeout: float = 10.0) -> tuple[int, str, bytes]:
    """Fetch public HTTPS bytes safely with gzip decode and strict size bounds."""
    _fa_security.safe_public_https_url(url, resolve_dns=True)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _UA,
            "Accept": "application/wasm,application/octet-stream,text/html,application/json,application/javascript,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip",
        },
    )
    with _open_url_with_proxy_fallback(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 200) or 200)
        ctype = str(resp.headers.get("Content-Type") or "")
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
        if (resp.headers.get("Content-Encoding") or "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)
            except OSError:
                try:
                    raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
                except zlib.error:
                    pass
        return status, ctype, raw


def _fetch_text(url: str, *, max_bytes: int = 1_200_000, timeout: float = 10.0) -> tuple[int, str, str]:
    """Fetch public HTTPS text safely with gzip decode and size bounds."""
    status, ctype, raw = _fetch_bytes(url, max_bytes=max_bytes, timeout=timeout)
    return status, ctype, raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Pure-Stdlib WebAssembly (.wasm) Binary Parser
# ---------------------------------------------------------------------------

def _read_uleb128(data: bytes, offset: int, *, limit: int | None = None) -> tuple[int, int]:
    """Decode an unsigned LEB128 integer from `data` at `offset` with strict bounds checks."""
    end = len(data) if limit is None else min(len(data), limit)
    result = 0
    shift = 0
    pos = offset
    while pos < end and shift <= 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError(f"truncated_or_invalid_uleb128_at_{offset}")


def _read_wasm_name(data: bytes, offset: int, *, limit: int) -> tuple[str, int]:
    nlen, pos = _read_uleb128(data, offset, limit=limit)
    if nlen < 0 or pos + nlen > limit:
        raise ValueError(f"wasm_name_out_of_bounds_at_{offset}")
    raw = data[pos: pos + nlen]
    return raw.decode("utf-8", errors="replace"), pos + nlen


def _skip_wasm_limits(data: bytes, offset: int, *, limit: int) -> int:
    if offset >= limit:
        raise ValueError("wasm_limits_eof")
    flags = data[offset]
    pos = offset + 1
    _, pos = _read_uleb128(data, pos, limit=limit)  # min
    if flags & 0x01:
        _, pos = _read_uleb128(data, pos, limit=limit)  # max
    return pos


def _parse_wasm_custom_name_section(payload: bytes) -> list[str]:
    """Extract function names from standard WASM 'name' custom section (subsection id=1)."""
    names: list[str] = []
    pos = 0
    end = len(payload)
    while pos < end and len(names) < 80:
        sub_id = payload[pos]
        pos += 1
        try:
            sub_len, pos = _read_uleb128(payload, pos, limit=end)
        except ValueError:
            break
        sub_end = min(end, pos + sub_len)
        if sub_id == 1:  # function name map
            try:
                count, cur = _read_uleb128(payload, pos, limit=sub_end)
                for _ in range(min(count, 256)):
                    _, cur = _read_uleb128(payload, cur, limit=sub_end)  # func idx
                    fn_name, cur = _read_wasm_name(payload, cur, limit=sub_end)
                    if fn_name and fn_name not in names:
                        names.append(fn_name[:96])
                        if len(names) >= 80:
                            break
            except ValueError:
                pass
        pos = sub_end
    return names


def inspect_wasm_binary(raw_bytes: bytes, *, source_url: str = "") -> dict[str, Any]:
    """Pure Python stdlib WebAssembly binary inspector (magic, LEB128 sections, imports, exports, custom, data strings)."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < 8:
        return {"ok": False, "error": "wasm_too_short", "source_url": source_url}
    buf = bytes(raw_bytes)
    if buf[:4] != b"\x00asm":
        return {"ok": False, "error": "invalid_wasm_magic", "source_url": source_url}

    wasm_version = int(struct.unpack("<I", buf[4:8])[0])
    pos = 8
    total_len = len(buf)

    sections: list[dict[str, Any]] = []
    custom_sections: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    data_routes: set[str] = set()
    data_urls: set[str] = set()
    data_symbols: list[str] = []
    seen_symbols: set[str] = set()
    vendor_hits: set[str] = set()

    def _scan_ascii_blob(blob: bytes) -> None:
        for m in _WASM_ASCII_STR_RE.finditer(blob):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if not s:
                continue
            for rm in _WASM_ROUTE_RE.findall(s):
                clean_r = rm.split("?")[0].rstrip(".,;:)'\"")
                if len(clean_r) >= 5 and "//" not in clean_r:
                    data_routes.add(clean_r)
            for um in _WASM_URL_RE.findall(s):
                data_urls.add(um.rstrip(".,;:)'\""))
            low = s.lower()
            for vendor, needles in _STACK_SIGNATURES.items():
                if any(n.lower() in low for n in needles):
                    vendor_hits.add(vendor)
            if (
                len(data_symbols) < 80
                and s not in seen_symbols
                and _WASM_SYMBOL_RE.match(s)
                and not s.isdigit()
            ):
                seen_symbols.add(s)
                data_symbols.append(s)

    while pos < total_len:
        sec_id = buf[pos]
        pos += 1
        try:
            sec_size, sec_start = _read_uleb128(buf, pos, limit=total_len)
        except ValueError:
            break
        sec_end = min(total_len, sec_start + sec_size)
        sec_name = _WASM_SECTION_NAMES.get(sec_id, f"section_{sec_id}")
        sections.append({"id": sec_id, "name": sec_name, "size": sec_end - sec_start})

        if sec_id == 0:  # Custom section
            try:
                cname, cpos = _read_wasm_name(buf, sec_start, limit=sec_end)
                cpayload = buf[cpos:sec_end]
                entry: dict[str, Any] = {"name": cname[:80], "size": len(cpayload)}
                if cname == "name":
                    fn_names = _parse_wasm_custom_name_section(cpayload)
                    if fn_names:
                        entry["function_names"] = fn_names[:40]
                        for fn in fn_names:
                            if len(data_symbols) < 80 and fn not in seen_symbols:
                                seen_symbols.add(fn)
                                data_symbols.append(fn)
                else:
                    ascii_samples = [
                        m.group(0).decode("ascii", errors="ignore").strip()
                        for m in _WASM_ASCII_STR_RE.finditer(cpayload[:16_384])
                    ]
                    if ascii_samples:
                        entry["strings"] = ascii_samples[:12]
                    _scan_ascii_blob(cpayload[:65_536])
                custom_sections.append(entry)
            except ValueError:
                pass

        elif sec_id == 2:  # Import section
            try:
                count, cur = _read_uleb128(buf, sec_start, limit=sec_end)
                for _ in range(min(count, 512)):
                    mod_name, cur = _read_wasm_name(buf, cur, limit=sec_end)
                    field_name, cur = _read_wasm_name(buf, cur, limit=sec_end)
                    if cur >= sec_end:
                        break
                    kind_byte = buf[cur]
                    cur += 1
                    kind_name = _WASM_DESC_KINDS.get(kind_byte, f"kind_{kind_byte}")
                    if kind_byte == 0:  # func: typeidx
                        _, cur = _read_uleb128(buf, cur, limit=sec_end)
                    elif kind_byte == 1:  # table: elemtype + limits
                        cur += 1
                        cur = _skip_wasm_limits(buf, cur, limit=sec_end)
                    elif kind_byte == 2:  # memory: limits
                        cur = _skip_wasm_limits(buf, cur, limit=sec_end)
                    elif kind_byte == 3:  # global: valtype + mutability
                        cur += 2
                    elif kind_byte == 4:  # exception tag: attr + typeidx
                        cur += 1
                        _, cur = _read_uleb128(buf, cur, limit=sec_end)
                    else:
                        break
                    if len(imports) < 120:
                        imports.append({
                            "module": mod_name[:80],
                            "name": field_name[:120],
                            "kind": kind_name,
                        })
            except ValueError:
                pass

        elif sec_id == 7:  # Export section
            try:
                count, cur = _read_uleb128(buf, sec_start, limit=sec_end)
                for _ in range(min(count, 512)):
                    exp_name, cur = _read_wasm_name(buf, cur, limit=sec_end)
                    if cur >= sec_end:
                        break
                    kind_byte = buf[cur]
                    cur += 1
                    exp_idx, cur = _read_uleb128(buf, cur, limit=sec_end)
                    if len(exports) < 120:
                        exports.append({
                            "name": exp_name[:120],
                            "kind": _WASM_DESC_KINDS.get(kind_byte, f"kind_{kind_byte}"),
                            "index": exp_idx,
                        })
            except ValueError:
                pass

        elif sec_id == 11:  # Data section
            _scan_ascii_blob(buf[sec_start: min(sec_end, sec_start + 524_288)])

        pos = sec_end

    return {
        "ok": True,
        "source_url": source_url,
        "byte_length": total_len,
        "wasm_version": wasm_version,
        "sections": sections[:32],
        "custom_sections": custom_sections[:16],
        "import_count": len(imports),
        "imports": imports,
        "export_count": len(exports),
        "exports": exports,
        "data_routes": sorted(data_routes)[:80],
        "data_urls": sorted(data_urls)[:60],
        "data_symbols": data_symbols[:80],
        "detected_vendors": sorted(vendor_hits),
    }


# ---------------------------------------------------------------------------
# Strict Named-Tier & Cadence Wayback Pricing Extraction & Diff
# ---------------------------------------------------------------------------

def _detect_billing_period(unit_raw: str, local_window: str) -> str:
    """Classify explicit recurring billing cadence strictly (monthly vs monthly_billed_annually vs annual)."""
    u_low = (unit_raw or "").lower()
    win_low = (local_window or "").lower()
    has_mo = bool(
        re.search(
            r"(?:/\s*|\bper\s+)(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*|editor\s*/\s*)?(?:mo|month)\b|"
            r"\ba\s+month\b|\bper\s+month\b|\bbilled\s+monthly\b",
            f"{u_low} {win_low}",
            re.I,
        )
    )
    has_billed_annually = bool(
        re.search(
            r"\bbilled\s+(?:annually|yearly)\b|\bpaid\s+(?:annually|yearly)\b|\bannual\s+billing\b|\bwhen\s+billed\s+annually\b",
            win_low,
            re.I,
        )
    )
    has_billed_monthly = bool(re.search(r"\bbilled\s+monthly\b|\bpaid\s+monthly\b|\bmonthly\s+billing\b", win_low, re.I))
    has_yr = bool(
        re.search(
            r"(?:/\s*|\bper\s+)(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*)?(?:yr|year)\b|\bper\s+year\b",
            f"{u_low} {win_low}",
            re.I,
        )
    )
    if has_mo:
        if has_billed_annually and not has_billed_monthly:
            return "monthly_billed_annually"
        return "monthly"
    if has_yr or (has_billed_annually and not has_mo):
        return "annual"
    return ""


def _extract_pricing_tiers(html_text: str) -> dict[str, Any]:
    """Extract structured named SaaS pricing tiers with billing cadence & verbatim snippets (zero promo/add-on bleed)."""
    no_blocks = _TAG_STRIP_BLOCK_RE.sub("\n", str(html_text or ""))
    with_breaks = _BLOCK_BREAK_TAG_RE.sub("\n", no_blocks)
    stripped = _HTML_TAG_RE.sub(" ", with_breaks)
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in stripped.splitlines()]
    visible = " | ".join(ln for ln in lines if ln)

    tier_entries: list[dict[str, Any]] = []
    monthly_prices_set: set[float] = set()
    annual_prices_set: set[float] = set()
    general_points: set[float] = set()

    matches = list(_PRICING_DOLLAR_RE.finditer(visible))
    prev_match_end = 0

    for m in matches:
        cur_start, cur_end = m.start(), m.end()
        # Scope lookback strictly AFTER previous dollar price so Card B NEVER inherits Card A's heading!
        lookback_floor = max(prev_match_end, cur_start - 180)
        pre_card = visible[lookback_floor:cur_start]
        pre_near = visible[max(0, cur_start - 56):cur_start]
        post_near = visible[cur_end:min(len(visible), cur_end + 80)]
        prev_match_end = cur_end

        if m.group(2):  # $8.17 million / $10k etc.
            continue
        try:
            val = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        if not (1.0 <= val <= 50_000.0):
            continue

        unit_raw = str(m.group(3) or "")
        if _PROMO_OR_NONPRICE_BEFORE_RE.search(pre_near):
            continue
        if _NON_SUB_TIER_AFTER_RE.search(f"{unit_raw} {post_near}"):
            continue
        near_ctx = f"{pre_near[-48:]} {unit_raw} {post_near[:56]}"
        if _ADDON_OR_USAGE_CTX_RE.search(near_ctx):
            continue

        billing_period = _detect_billing_period(unit_raw, post_near[:72])
        if billing_period in ("monthly", "monthly_billed_annually"):
            monthly_prices_set.add(val)
        elif billing_period == "annual":
            annual_prices_set.add(val)
        else:
            # Non-recurring price — keep in general_points only if surrounded by explicit plan wording
            if val >= 5.0 and any(k in near_ctx.lower() for k in ("plan", "pricing", "tier", "month", "year", "annual")):
                general_points.add(val)
            continue

        # Identify the closest explicit tier label inside THIS card's lookback slice
        label_matches = list(_TIER_LABEL_RE.finditer(pre_card))
        if not label_matches:
            continue
        chosen_lbl = label_matches[-1]
        raw_lbl = re.sub(r"\s+", " ", chosen_lbl.group(1)).strip()
        raw_low = raw_lbl.lower()
        if raw_low in ("add-on", "addon"):
            continue
        # Reject compound non-tier phrases (e.g. 'Team Members', 'Team & project level') and feature-matrix rows
        between_lbl_and_price = pre_card[chosen_lbl.end():]
        if _NON_TIER_COMPOUND_AFTER_RE.search(between_lbl_and_price):
            continue
        if between_lbl_and_price.count("|") > 3 or _FEATURE_MATRIX_MARKER_RE.search(between_lbl_and_price):
            continue
        if _ADDON_OR_USAGE_CTX_RE.search(between_lbl_and_price):
            continue
        canon_tier = _TIER_CANON_MAP.get(raw_low, raw_low)
        if not canon_tier:
            continue

        snip_start = max(lookback_floor, lookback_floor + chosen_lbl.start() - 12)
        snip_end = min(len(visible), cur_end + 64)
        snippet = re.sub(r"\s+", " ", visible[snip_start:snip_end]).strip()[:160]

        tier_entries.append({
            "tier_name": canon_tier,
            "raw_tier_label": raw_lbl,
            "billing_period": billing_period,
            "price_usd": val,
            "unit": unit_raw.strip(),
            "snippet": snippet,
        })

    # Deduplicate by (tier_name, billing_period): keep first clean occurrence (or higher non-strikethrough list price)
    named_by_key: dict[str, dict[str, Any]] = {}
    for entry in tier_entries:
        k = f"{entry['tier_name']}|{entry['billing_period']}"
        prev = named_by_key.get(k)
        if prev is None or float(entry["price_usd"]) > float(prev["price_usd"]):
            named_by_key[k] = entry

    # Backward-compat flat tier map (prefers monthly over monthly_billed_annually over annual/12)
    tier_map: dict[str, float] = {}
    for pref_period in ("monthly", "monthly_billed_annually", "annual"):
        for entry in named_by_key.values():
            if entry["billing_period"] != pref_period:
                continue
            t = entry["tier_name"]
            if t not in tier_map:
                p = float(entry["price_usd"])
                tier_map[t] = round(p / 12.0, 2) if pref_period == "annual" else p

    monthly_prices = sorted(monthly_prices_set)[:16]
    annual_prices = sorted(annual_prices_set)[:16]
    all_points = sorted(monthly_prices_set | annual_prices_set | general_points)[:16]

    return {
        "tier_entries": list(named_by_key.values()),
        "named_tiers": named_by_key,
        "named_tiers_usd": tier_map,
        "monthly_prices_usd": monthly_prices,
        "annual_prices_usd": annual_prices,
        "monthly_equiv_from_annual_usd": sorted({round(p / 12.0, 2) for p in annual_prices if p >= 12.0})[:16] if (not monthly_prices and annual_prices) else [],
        "all_prices_usd": all_points,
        "has_recurring_saas": bool(named_by_key or monthly_prices or annual_prices),
    }


def _extract_visible_pricing_points(html_text: str) -> list[float]:
    """Extract clean pricing dollar figures from visible HTML text, stripping JS/CSS/SVG/promo noise."""
    parsed = _extract_pricing_tiers(html_text)
    if parsed["monthly_prices_usd"]:
        return parsed["monthly_prices_usd"]
    return parsed["all_prices_usd"]


def _compare_pricing_snapshots(old_info: dict[str, Any], new_info: dict[str, Any]) -> tuple[bool, float | None, list[dict[str, Any]]]:
    """Compare old vs new snapshots ONLY across identical (canonical tier_name, billing_period) pairs.

    Zero fallback to unmatched entry/median/ladder indices (eliminating fake +2971%/+650%/+400% hikes).
    """
    old_named: dict[str, dict[str, Any]] = dict(old_info.get("named_tiers") or {})
    new_named: dict[str, dict[str, Any]] = dict(new_info.get("named_tiers") or {})
    matched_tier_diffs: list[dict[str, Any]] = []

    for key in sorted(set(old_named.keys()) & set(new_named.keys())):
        old_e = old_named[key]
        new_e = new_named[key]
        op = float(old_e["price_usd"])
        np_val = float(new_e["price_usd"])
        if op <= 0.0:
            continue
        pct = round((np_val - op) / op * 100.0, 2)
        raw_old = str(old_e.get("raw_tier_label") or old_e["tier_name"])
        raw_new = str(new_e.get("raw_tier_label") or new_e["tier_name"])
        old_snip = str(old_e.get("snippet") or "")
        new_snip = str(new_e.get("snippet") or "")

        # Hard sanity guard: reject absurd >300% jumps unless verbatim identical tier label changed cleanly in card header
        if pct > 300.0:
            if raw_old.strip().lower() != raw_new.strip().lower():
                continue
            if (
                _ADDON_OR_USAGE_CTX_RE.search(old_snip)
                or _ADDON_OR_USAGE_CTX_RE.search(new_snip)
                or _FEATURE_MATRIX_MARKER_RE.search(old_snip)
                or _FEATURE_MATRIX_MARKER_RE.search(new_snip)
                or old_snip.count("|") > 4
                or new_snip.count("|") > 4
            ):
                continue

        matched_tier_diffs.append({
            "match": "named_tier",
            "tier_name": str(old_e["tier_name"]),
            "tier": str(old_e["tier_name"]),
            "raw_tier_old": raw_old,
            "raw_tier_new": raw_new,
            "billing_period": str(old_e["billing_period"]),
            "old_usd": op,
            "new_usd": np_val,
            "old_price_usd": op,
            "new_price_usd": np_val,
            "pct_change": pct,
            "old_snippet": old_snip,
            "new_snippet": new_snip,
        })

    if not matched_tier_diffs:
        return False, None, []

    matched_tier_diffs.sort(key=lambda c: float(c["pct_change"]), reverse=True)
    max_hike = float(matched_tier_diffs[0]["pct_change"])
    positive_hikes = [c for c in matched_tier_diffs if float(c["pct_change"]) >= 25.0]
    detected = bool(positive_hikes and old_info.get("has_recurring_saas") and new_info.get("has_recurring_saas"))
    return detected, round(max_hike, 2), matched_tier_diffs[:12]


def extract_bundle_intelligence(base_url: str, html_text: str, bundle_texts: list[tuple[str, str]]) -> dict[str, Any]:
    """Extract routes, WASM URLs, outsourced stack, flags, and unit-econ constants from fetched HTML+JS."""
    routes: set[str] = set()
    gql_routes: set[str] = set()
    wasm_refs: set[str] = set()
    stack_hits: dict[str, int] = {}
    unit_constants: dict[str, Any] = {}

    parsed_base = urllib.parse.urlparse(base_url)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}" if parsed_base.scheme and parsed_base.netloc else base_url
    host = (parsed_base.hostname or "").lower()

    combined_chunks = [(base_url, html_text)] + list(bundle_texts)
    for idx_c, (src_url, text) in enumerate(combined_chunks):
        for m in _API_ROUTE_RE.findall(text):
            clean = m.split("?")[0].strip()
            if len(clean) >= 5 and "//" not in clean:
                routes.add(clean)
        for gm in _GQL_TRPC_RE.findall(text):
            gql_routes.add(gm.strip())
        for wm_pair in _WASM_SRC_RE.findall(text):
            wm = (wm_pair[0] or wm_pair[1]).strip() if isinstance(wm_pair, tuple) else str(wm_pair).strip()
            if not wm or "${" in wm or len(wm) > 260:
                continue
            # Resolve webpack/Next.js publicPath-relative 'static/media/*.wasm' & 'chunks/*.wasm' cleanly against /_next/ root
            if wm.startswith("static/") and "/_next/" in src_url:
                next_root = src_url.split("/_next/", 1)[0] + "/_next/"
                abs_w = urllib.parse.urljoin(next_root, wm)
            elif wm.startswith("chunks/") and "/_next/static/" in src_url:
                next_static = src_url.split("/_next/static/", 1)[0] + "/_next/static/"
                abs_w = urllib.parse.urljoin(next_static, wm)
            else:
                base_for_join = src_url if src_url.startswith("https://") else (origin + "/")
                abs_w = urllib.parse.urljoin(base_for_join, wm)
            if abs_w.startswith("https://"):
                wasm_refs.add(abs_w)
        low = text.lower()
        for vendor, needles in _STACK_SIGNATURES.items():
            hits = sum(1 for n in needles if n.lower() in low)
            if hits:
                stack_hits[vendor] = stack_hits.get(vendor, 0) + hits
        if idx_c > 0:
            for k, v in _ECON_CONST_RE.findall(text):
                key_clean = re.sub(r"[^a-zA-Z0-9_]", "", k)[:40]
                val_s = v.strip().strip('"')
                if key_clean:
                    if val_s.lower() == "true":
                        unit_constants[key_clean] = True
                    elif val_s.lower() == "false":
                        unit_constants[key_clean] = False
                    else:
                        try:
                            unit_constants[key_clean] = float(val_s) if "." in val_s else int(val_s)
                        except ValueError:
                            unit_constants[key_clean] = val_s[:32]

    pricing_parsed = _extract_pricing_tiers(html_text)
    price_mentions = pricing_parsed["monthly_prices_usd"] or pricing_parsed["all_prices_usd"]
    if price_mentions:
        unit_constants["landing_price_points_usd"] = price_mentions[:12]
    if pricing_parsed["named_tiers_usd"]:
        unit_constants["landing_named_tiers_usd"] = pricing_parsed["named_tiers_usd"]

    classified: dict[str, list[str]] = {
        "pricing_or_billing": [],
        "config_or_flags": [],
        "inventory_or_catalog": [],
        "auth_or_session": [],
        "other": [],
    }
    sorted_routes = sorted(routes) + sorted(gql_routes)
    for r in sorted_routes:
        rl = r.lower()
        if any(w in rl for w in ("pay", "price", "plan", "bill", "checkout", "credit", "buyback", "stripe", "coinflow")):
            classified["pricing_or_billing"].append(r)
        elif any(w in rl for w in ("config", "flag", "spearfish", "feature", "setting", "status")):
            classified["config_or_flags"].append(r)
        elif any(w in rl for w in ("all", "list", "catalog", "machine", "product", "gacha", "pack", "item", "search")):
            classified["inventory_or_catalog"].append(r)
        elif any(w in rl for w in ("auth", "login", "session", "user", "privy", "wallet", "token")):
            classified["auth_or_session"].append(r)
        else:
            classified["other"].append(r)

    # Prioritize hashed/media WASM assets before generic fallback filenames so live binaries are always parsed first
    wasm_sorted = sorted(
        wasm_refs,
        key=lambda u: (0 if ("/static/media/" in u or "/assets/" in u or re.search(r"\.[0-9a-f]{6,}\.wasm", u)) else 1, u),
    )
    stack_list = [k for k, _ in sorted(stack_hits.items(), key=lambda kv: kv[1], reverse=True)]
    return {
        "target_host": host,
        "api_routes": sorted_routes[:160],
        "routes_classified": {k: v[:40] for k, v in classified.items() if v},
        "wasm_modules": wasm_sorted[:20],
        "outsourced_stack": stack_list,
        "unit_econ_constants": unit_constants,
    }


def _extract_nested_price(item: dict[str, Any]) -> float | None:
    for pk in ("price", "priceUsd", "amount", "cost", "monthlyPrice"):
        pv = item.get(pk)
        if isinstance(pv, (int, float)) and not isinstance(pv, bool):
            return float(pv)
        if isinstance(pv, dict):
            amt = pv.get("amount") or pv.get("usd") or pv.get("value")
            if isinstance(amt, (int, float)) and not isinstance(amt, bool):
                return float(amt)
    return None


def _probe_public_configs(origin: str, routes: list[str], *, max_probes: int = 10, timeout: float = 6.0) -> list[dict[str, Any]]:
    """Probe safe read-only GET config/all JSON endpoints without auth headers."""
    candidates: list[str] = []
    for r in routes:
        rl = r.lower()
        if "${" in r or "{" in r or "logout" in rl or "webhook" in rl or "delete" in rl or "admin" in rl:
            continue
        if any(h in rl for h in _SAFE_PUBLIC_PROBE_HINTS):
            candidates.append(r)

    def _prio(r: str) -> tuple[int, str]:
        rl = r.lower()
        if any(w in rl for w in ("spearfish", "gachas/all", "pricing", "plans", "config")):
            return (0, r)
        return (1, r)

    candidates = [r for _, r in sorted((_prio(x) for x in set(candidates)), key=lambda t: t)][:max_probes]
    results: list[dict[str, Any]] = []

    def _probe_one(route: str) -> dict[str, Any] | None:
        full_url = urllib.parse.urljoin(origin + "/", route.lstrip("/"))
        try:
            st, ctype, text = _fetch_text(full_url, max_bytes=1_024_000, timeout=timeout)
            if st != 200 or ("json" not in ctype.lower() and not text.lstrip().startswith(("{", "["))):
                return None
            obj = json.loads(text)
            summary: dict[str, Any] = {
                "endpoint": route,
                "status": st,
                "bytes": len(text.encode("utf-8", errors="ignore")),
            }
            if isinstance(obj, dict):
                summary["top_keys"] = list(obj.keys())[:15]
                for fk in ("on", "enabled", "turboMode", "public", "maintenance", "version"):
                    if fk in obj and isinstance(obj[fk], (bool, str, int, float)):
                        summary[f"flag_{fk}"] = obj[fk]
                if isinstance(obj.get("machines"), dict) and len(obj) <= 5:
                    summary["sample"] = obj
            elif isinstance(obj, list):
                summary["item_count"] = len(obj)
                hidden_cnt = 0
                max_price = 0.0
                buyback_pcts: set[float] = set()
                hidden_whales: list[dict[str, Any]] = []
                sample_names: list[str] = []
                for item in obj[:2000]:
                    if isinstance(item, dict):
                        pv = _extract_nested_price(item)
                        if pv is not None and pv > max_price:
                            max_price = pv
                        ib = item.get("instantBuyback")
                        if isinstance(ib, dict):
                            pct = ib.get("percentageOfValue") or ib.get("pct") or ib.get("percentage")
                            if isinstance(pct, (int, float)) and not isinstance(pct, bool):
                                buyback_pcts.add(float(pct))
                        if item.get("public") is False:
                            hidden_cnt += 1
                            if len(hidden_whales) < 8 or (pv is not None and pv >= 500):
                                hidden_whales.append({
                                    "code": str(item.get("code") or item.get("slug") or item.get("id") or "")[:48],
                                    "name": str(item.get("name") or "")[:48],
                                    "price_usd": pv,
                                })
                        nm = item.get("name") or item.get("slug") or item.get("id")
                        if nm and len(sample_names) < 8:
                            sample_names.append(str(nm)[:48])
                if hidden_cnt:
                    summary["hidden_public_false_count"] = hidden_cnt
                    hidden_whales.sort(key=lambda w: float(w.get("price_usd") or 0.0), reverse=True)
                    summary["hidden_whale_items"] = hidden_whales[:8]
                if max_price > 0:
                    summary["max_item_price"] = max_price
                if buyback_pcts:
                    summary["buyback_percentages"] = sorted(buyback_pcts)
                if sample_names:
                    summary["sample_items"] = sample_names
            return summary
        except Exception:
            return None

    if candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            for item in ex.map(_probe_one, candidates):
                if item is not None:
                    results.append(item)
    return results


def fetch_wayback_pricing_history(url: str, *, timeout: float = 12.0) -> dict[str, Any]:
    """Inspect multi-path Wayback Machine CDX snapshots (36m head+tail) for strict named-tier >=25% hikes."""
    validated = _fa_security.safe_public_https_url(url)
    parsed = urllib.parse.urlparse(validated)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"ok": False, "snapshots": [], "matched_tier_diffs": []}

    from_ym = (datetime.now(timezone.utc) - timedelta(days=1095)).strftime("%Y%m")
    bare_host = host[4:] if host.startswith("www.") else host
    probe_urls = [
        f"https://{host}/pricing",
        f"https://{host}/plans",
    ]
    if host.startswith("www."):
        probe_urls.append(f"https://{bare_host}/pricing")
    else:
        probe_urls.append(f"https://www.{bare_host}/pricing")
    probe_urls.append(f"https://{host}/")

    def _fetch_with_backoff(target_url: str, *, max_bytes: int) -> str:
        for attempt in range(3):
            try:
                _, _, raw = _fetch_text(target_url, max_bytes=max_bytes, timeout=timeout)
                return raw
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 503, 504) and attempt < 2:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    try:
                        wait_s = min(8.0, max(1.5, float(retry_after))) if retry_after else (2.5 * (attempt + 1))
                    except ValueError:
                        wait_s = 2.5 * (attempt + 1)
                    time.sleep(wait_s)
                    continue
                raise
            except Exception:
                if attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
        return ""

    def _parse_cdx_rows(raw: str, target_u: str, *, prefix: bool) -> list[dict[str, str]]:
        rows = json.loads(raw)
        out: list[dict[str, str]] = []
        if isinstance(rows, list) and len(rows) > 1:
            for row in rows[1:]:
                if isinstance(row, list) and len(row) >= 3:
                    ts = str(row[1])
                    orig = str(row[2])
                    if prefix and not any(k in orig.lower() for k in ("pricing", "plans", "plan")):
                        continue
                    out.append({
                        "timestamp": ts,
                        "month": f"{ts[:4]}-{ts[4:6]}" if len(ts) >= 6 else ts,
                        "original_url": orig,
                        "archive_url": f"https://web.archive.org/web/{ts}id_/{orig}",
                        "probed_path": target_u,
                    })
        return out

    def _cdx_query(target_u: str, *, prefix: bool = False) -> list[dict[str, str]]:
        qs_dict: dict[str, str] = {
            "url": target_u,
            "output": "json",
            "filter": "statuscode:200",
            "collapse": "timestamp:6",
            "from": from_ym,
            "limit": "48",
        }
        if prefix:
            qs_dict["matchType"] = "prefix"
        cdx_url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(qs_dict)
        try:
            raw = _fetch_with_backoff(cdx_url, max_bytes=220_000)
            out = _parse_cdx_rows(raw, target_u, prefix=prefix)
            if len(out) >= 48 and not prefix:
                qs_tail = dict(qs_dict)
                qs_tail["limit"] = "-4"
                time.sleep(1.0)
                raw_tail = _fetch_with_backoff("https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(qs_tail), max_bytes=80_000)
                seen_ts = {x["timestamp"] for x in out}
                for item in _parse_cdx_rows(raw_tail, target_u, prefix=False):
                    if item["timestamp"] not in seen_ts:
                        seen_ts.add(item["timestamp"])
                        out.append(item)
                out.sort(key=lambda x: x["timestamp"])
            return out
        except Exception:
            return []

    path_snaps: dict[str, list[dict[str, str]]] = {}
    for idx_p, pu in enumerate(probe_urls):
        if idx_p > 0:
            time.sleep(1.0)
        res = _cdx_query(pu)
        if res:
            path_snaps[pu] = res
            if len(res) >= 2 and any(k in pu for k in ("pricing", "plans")):
                break

    if not path_snaps:
        time.sleep(1.0)
        fb = _cdx_query(f"{host}/*", prefix=True)
        if fb:
            path_snaps[f"{host}/*"] = fb

    snaps: list[dict[str, str]] = []
    chosen_path = ""
    for pu in probe_urls + [f"{host}/*"]:
        cand = path_snaps.get(pu) or []
        if len(cand) >= 2 and any(k in pu for k in ("pricing", "plans")):
            snaps = cand
            chosen_path = pu
            break
    if not snaps and path_snaps:
        chosen_path, snaps = max(path_snaps.items(), key=lambda kv: len(kv[1]))

    price_hike_detected = False
    price_hike_pct: float | None = None
    matched_tier_diffs: list[dict[str, Any]] = []
    oldest_archive_url = ""
    newest_archive_url = ""
    old_snippet = ""
    new_snippet = ""
    price_diff: dict[str, Any] = {}

    if len(snaps) >= 2:
        try:
            old_snap = snaps[0]
            new_snap = snaps[-1]
            old_html = _fetch_with_backoff(old_snap["archive_url"], max_bytes=950_000)
            old_info = _extract_pricing_tiers(old_html)
            if not old_info["named_tiers"] and len(snaps) >= 4:
                time.sleep(1.1)
                alt_old = snaps[min(2, len(snaps) - 2)]
                alt_old_html = _fetch_with_backoff(alt_old["archive_url"], max_bytes=950_000)
                alt_old_info = _extract_pricing_tiers(alt_old_html)
                if alt_old_info["named_tiers"]:
                    old_snap, old_info = alt_old, alt_old_info

            time.sleep(1.1)
            new_html = _fetch_with_backoff(new_snap["archive_url"], max_bytes=950_000)
            new_info = _extract_pricing_tiers(new_html)
            if not new_info["named_tiers"] and len(snaps) >= 4:
                time.sleep(1.1)
                alt_new = snaps[-2]
                if alt_new["timestamp"] != old_snap["timestamp"]:
                    alt_new_html = _fetch_with_backoff(alt_new["archive_url"], max_bytes=950_000)
                    alt_new_info = _extract_pricing_tiers(alt_new_html)
                    if alt_new_info["named_tiers"]:
                        new_snap, new_info = alt_new, alt_new_info

            old_prices = old_info["monthly_prices_usd"] or old_info["all_prices_usd"]
            new_prices = new_info["monthly_prices_usd"] or new_info["all_prices_usd"]
            price_hike_detected, price_hike_pct, matched_tier_diffs = _compare_pricing_snapshots(old_info, new_info)
            oldest_archive_url = old_snap["archive_url"]
            newest_archive_url = new_snap["archive_url"]
            if matched_tier_diffs:
                old_snippet = str(matched_tier_diffs[0].get("old_snippet") or "")
                new_snippet = str(matched_tier_diffs[0].get("new_snippet") or "")
            price_diff = {
                "probed_path": chosen_path,
                "oldest_month": old_snap["month"],
                "oldest_archive_url": oldest_archive_url,
                "oldest_prices_usd": old_prices[:12],
                "oldest_named_tiers": old_info.get("named_tiers_usd") or {},
                "oldest_tier_entries": old_info.get("tier_entries") or [],
                "newest_month": new_snap["month"],
                "newest_archive_url": newest_archive_url,
                "newest_prices_usd": new_prices[:12],
                "newest_named_tiers": new_info.get("named_tiers_usd") or {},
                "newest_tier_entries": new_info.get("tier_entries") or [],
                "matched_tier_diffs": matched_tier_diffs,
                "tier_comparisons": matched_tier_diffs,
                "old_snippet": old_snippet,
                "new_snippet": new_snippet,
                "price_hike_pct": price_hike_pct,
            }
        except Exception:
            pass

    return {
        "ok": True,
        "host": host,
        "probed_paths": sorted(path_snaps.keys()),
        "chosen_path": chosen_path,
        "snapshot_count": len(snaps),
        "price_hike_detected": price_hike_detected,
        "price_hike_pct": price_hike_pct,
        "matched_tier_diffs": matched_tier_diffs,
        "oldest_archive_url": oldest_archive_url,
        "newest_archive_url": newest_archive_url,
        "old_snippet": old_snippet,
        "new_snippet": new_snippet,
        "price_diff": price_diff,
        "snapshots": snaps,
    }


def _extract_reference_target_price(intel: dict[str, Any], public_configs: list[dict[str, Any]], wayback: dict[str, Any]) -> tuple[float | None, str]:
    """Return actual extracted target USD price (monthly SaaS tier or live config unit price) or None."""
    diffs = wayback.get("matched_tier_diffs") or (wayback.get("price_diff") or {}).get("matched_tier_diffs") or []
    if diffs:
        top_d = diffs[0]
        p = float(top_d.get("new_usd") or 0.0)
        if p > 0:
            return p, f"wayback_tier:{top_d.get('tier_name')}/{top_d.get('billing_period')}"
    const = intel.get("unit_econ_constants") or {}
    named_landing = const.get("landing_named_tiers_usd")
    if isinstance(named_landing, dict) and named_landing:
        for pref in ("pro", "team", "business", "core", "starter", "basic", "standard", "plus"):
            if pref in named_landing and float(named_landing[pref]) > 0:
                return float(named_landing[pref]), f"landing_named_tier:{pref}"
        first_k = sorted(named_landing.keys())[0]
        if float(named_landing[first_k]) > 0:
            return float(named_landing[first_k]), f"landing_named_tier:{first_k}"
    max_mp = const.get("max_machine_price_usd")
    if isinstance(max_mp, (int, float)) and float(max_mp) > 0:
        return float(max_mp), "public_config_max_item_price"
    for cfg in public_configs:
        if isinstance(cfg, dict) and cfg.get("max_item_price"):
            return float(cfg["max_item_price"]), f"public_config:{cfg.get('endpoint', '')}"
    pts = const.get("landing_price_points_usd")
    if isinstance(pts, list) and pts:
        vals = sorted(float(x) for x in pts if isinstance(x, (int, float)) and float(x) > 0)
        if vals:
            return vals[len(vals) // 2], "landing_median_price_point"
    return None, "unextracted"


def build_cleanroom_clone_blueprint(
    intel: dict[str, Any],
    public_configs: list[dict[str, Any]],
    wayback: dict[str, Any],
    wasm_analysis: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Synthesize concrete, data-driven 3-tier attack blueprints grounded in actual routes, stack, WASM, and Wayback diffs."""
    host = str(intel.get("target_host") or "")
    stack = list(intel.get("outsourced_stack") or [])
    routes = list(intel.get("api_routes") or [])
    routes_cls = dict(intel.get("routes_classified") or {})
    const = dict(intel.get("unit_econ_constants") or {})
    wasm_list = [w for w in (wasm_analysis or []) if isinstance(w, dict) and w.get("ok")]

    routes_cnt = len(routes)
    wasm_export_names: list[str] = []
    for w in wasm_list:
        for ex in (w.get("exports") or []):
            nm = str(ex.get("name") or "")
            if nm and nm not in wasm_export_names:
                wasm_export_names.append(nm)
    hidden_count = sum(int(c.get("hidden_public_false_count") or 0) for c in public_configs if isinstance(c, dict))
    buyback_pcts = const.get("buyback_percentages") or []

    # Dynamic COGS & build effort strictly derived from actual detected components (ZERO constant 2/4 or 45/180!)
    cogs_breakdown: list[dict[str, Any]] = []
    # Base compute host scales with route surface & WASM presence (minimal VPS $6/mo + $1.5/route-cluster)
    base_compute_usd = round(6.0 + min(64.0, routes_cnt * 0.75) + len(wasm_list) * 4.0, 2)
    cogs_breakdown.append({
        "component": "core_compute_and_ingress",
        "current_vendor": f"first_party ({routes_cnt} routes, {len(wasm_list)} wasm)",
        "cleanroom_replacement": "Single-binary Go/Python + Caddy + SQLite WAL on dedicated NVMe VPS",
        "monthly_usd": base_compute_usd,
    })
    total_hours = 12 + min(120, routes_cnt * 2) + len(wasm_list) * 16 + len(public_configs) * 3
    for vendor in stack:
        spec = _STACK_REPLACEMENT_CATALOG.get(vendor)
        if spec:
            cogs_breakdown.append({
                "component": spec["role"],
                "current_vendor": vendor,
                "cleanroom_replacement": spec["replacement"],
                "monthly_usd": float(spec["self_hosted_monthly_usd"]),
            })
            total_hours += int(spec["build_hours"])
        else:
            cogs_breakdown.append({
                "component": "third_party_sdk",
                "current_vendor": vendor,
                "cleanroom_replacement": f"Cleanroom thin adapter replacing {vendor}",
                "monthly_usd": 5.0,
            })
            total_hours += 6

    estimated_infra_monthly_usd = round(sum(float(item["monthly_usd"]) for item in cogs_breakdown), 2)
    estimated_clone_build_days = max(1, int(round(total_hours / 8.0)))

    target_price_usd, target_price_src = _extract_reference_target_price(intel, public_configs, wayback)
    is_physical_buyback = bool(buyback_pcts or const.get("instantBuyback") or const.get("instantBuybackPct"))
    # Per-active-seat/customer marginal COGS for SaaS/API targets (None for physical-inventory RWA/buyback games!)
    est_unit_cogs_at_100_users = (
        round(estimated_infra_monthly_usd / 100.0, 4)
        if (estimated_infra_monthly_usd > 0 and not is_physical_buyback)
        else None
    )
    margin_room_pct: float | None = None
    if target_price_usd is not None and target_price_usd > 0 and est_unit_cogs_at_100_users is not None:
        margin_room_pct = round(max(0.0, (target_price_usd - est_unit_cogs_at_100_users) / target_price_usd * 100.0), 2)

    if len(wasm_list) >= 1 and routes_cnt >= 10:
        moat_rating = "CLIENT_WASM_PLUS_API_COMPLEX"
    elif len(stack) >= 3:
        moat_rating = "FRAGILE_OUTSOURCED_ASSEMBLY"
    elif routes_cnt >= 4:
        moat_rating = "MODERATE_WEB_APP"
    else:
        moat_rating = "THIN_STATIC_SITE"

    matched_diffs = list(wayback.get("matched_tier_diffs") or (wayback.get("price_diff") or {}).get("matched_tier_diffs") or [])
    hiked_diffs = [d for d in matched_diffs if float(d.get("pct_change") or 0.0) >= 25.0]

    wedges: list[str] = []
    if hiked_diffs:
        top_h = hiked_diffs[0]
        wedges.append(
            f"Verified Wayback hike on {host} tier '{top_h['tier_name']}' ({top_h['billing_period']}): "
            f"${top_h['old_usd']} -> ${top_h['new_usd']} (+{top_h['pct_change']}%). Poach churning users at <= ${round(float(top_h['old_usd']) * 0.85, 2)}."
        )
    if buyback_pcts or const.get("instantBuyback") or const.get("buyback"):
        min_bb = min(float(x) for x in buyback_pcts) if buyback_pcts else None
        bb_note = f"observed buyback={sorted(buyback_pcts)}%" if buyback_pcts else "buyback spread detected"
        target_bb = f"{round(min_bb + 6.0, 1)}%" if min_bb is not None and min_bb <= 92.0 else "93-95%"
        wedges.append(f"Undercut buyback haircut ({bb_note}) by offering {target_bb} instant settlement over Base USDC x402.")
    if hidden_count:
        wedges.append(f"Open JSON config exposes {hidden_count} hidden public=false items; launch transparent zero-gate VIP tier.")
    if "privy" in stack or "coinflow" in stack:
        wedges.append("Strip Privy+Coinflow middleware fees via self-hosted wallet auth + Base USDC x402 direct clearing.")
    if wasm_list:
        wedges.append(f"Extracted {len(wasm_list)} WASM binary module(s) exposing {len(wasm_export_names)} exports; replicate client compute loop cleanly in Rust/WASM.")
    if not wedges:
        key_r = ", ".join(routes[:3]) if routes else "core workflow"
        wedges.append(f"Replicate {host} ({key_r}) with ${estimated_infra_monthly_usd}/mo lean stack and x402 API-first pricing.")

    billing_routes = routes_cls.get("pricing_or_billing") or []
    flag_routes = routes_cls.get("config_or_flags") or []
    catalog_routes = routes_cls.get("inventory_or_catalog") or []

    # Concrete 3-Tier Attack Blueprint
    tier1_72h_poach: dict[str, Any] = {
        "horizon_hours": 72,
        "objective": f"Intercept high-intent / churning {host} users without rebuilding the entire monolith",
        "trigger_evidence": (
            f"Verified {hiked_diffs[0]['tier_name']} hike ${hiked_diffs[0]['old_usd']}->${hiked_diffs[0]['new_usd']} (+{hiked_diffs[0]['pct_change']}%)"
            if hiked_diffs
            else (
                f"{hidden_count} hidden public=false catalog items + buyback={buyback_pcts}"
                if hidden_count or buyback_pcts
                else f"Exposed surface: {routes_cnt} API routes, {len(stack)} outsourced vendors ({', '.join(stack[:4]) or 'none'})"
            )
        ),
        "entry_price_usd": (
            round(float(hiked_diffs[0]["old_usd"]) * 0.8, 2)
            if hiked_diffs
            else (round(target_price_usd * 0.5, 2) if target_price_usd is not None else None)
        ),
        "concrete_actions": [
            f"Ship 1-click importer/drop-in shim targeting {host}'s primary workflows ({', '.join((billing_routes + catalog_routes + routes)[:4]) or 'core public workflow'}).",
            (
                f"Publish side-by-side Wayback pricing proof ({wayback.get('oldest_archive_url')} vs {wayback.get('newest_archive_url')}) targeting '{host} alternative' & '{host} price increase' intent."
                if hiked_diffs
                else f"Expose headless MCP/CLI automation wrapper for {host}'s top {min(5, max(1, routes_cnt))} routes via Causal Bazaar x402 pay-per-call."
            ),
            "Capture switching customers via zero-seat-tax usage billing (Base USDC x402 + Stripe).",
        ],
    }

    tier2_14d_devour: dict[str, Any] = {
        "horizon_days": 14,
        "estimated_build_days": estimated_clone_build_days,
        "objective": f"Full cleanroom replacement of {host}'s {len(stack)}-vendor stack with transparent COGS advantage",
        "extracted_target_price_usd": target_price_usd,
        "extracted_target_price_source": target_price_src,
        "estimated_cogs_monthly_usd": estimated_infra_monthly_usd,
        "per_unit_cogs_usd": est_unit_cogs_at_100_users,
        "estimated_unit_cogs_at_100_users_usd": est_unit_cogs_at_100_users,
        "estimated_gross_margin_room_pct": margin_room_pct,
        "cogs_breakdown": cogs_breakdown,
        "target_routes_to_replicate": (billing_routes[:3] + catalog_routes[:3] + flag_routes[:2] + routes[:4])[:10],
        "wasm_logic_surfaces": wasm_export_names[:15],
        "stack_displacements": [
            f"{c['current_vendor']} -> {c['cleanroom_replacement']} (${c['monthly_usd']}/mo)"
            for c in cogs_breakdown
            if c["component"] != "core_compute_and_ingress"
        ],
    }

    tier3_100x_transplant: dict[str, Any] = {
        "horizon_days": 60,
        "objective": f"Transplant {host}'s proven monetization engine into 0-competition agent-native / non-English / x402 verticals",
        "core_mechanism": (
            "Instant-liquidity mystery/buyback clearinghouse"
            if buyback_pcts or hidden_count
            else (
                "Browser WASM compute kernel exposed as stateless API/MCP primitive"
                if wasm_list
                else "Recurring seat-tax SaaS unbundled into zero-rake x402 micro-calls + localized EU/JP enterprise deployment"
            )
        ),
        "transplant_vectors": [
            f"Agent-Native Unbundling: convert {host}'s per-seat GUI lock-in into metered per-call x402 MCP cards on Causal Bazaar (0% protocol rake, ArchiveCache 100%/10%).",
            f"Geographic Arbitrage: deploy localized Japanese (JPY) & Continental EU (EUR/TED compliance) editions where {host} lacks native procurement/billing compliance.",
            f"Data/Liquidity Flywheel: feed anonymized usage telemetry from the clone back into Find-Anything Hypergraph to spot the next high-margin vertical automatically.",
        ],
    }

    rec_organs = ["bazaar_use(live_saas_js_api_autopsy_live)", "cash_mouth_gtm_clearing"]
    if hiked_diffs:
        rec_organs.append("wayback_churn_poacher")
    if wasm_list:
        rec_organs.append("rust_wasm_cleanroom_forge")

    return {
        "host": host,
        "moat_assessment": moat_rating,
        "estimated_clone_build_days": estimated_clone_build_days,
        "estimated_infra_monthly_usd": estimated_infra_monthly_usd,
        "per_unit_cogs_usd": est_unit_cogs_at_100_users,
        "extracted_target_price_usd": target_price_usd,
        "extracted_target_price_source": target_price_src,
        "cogs_breakdown": cogs_breakdown,
        "wedges": wedges,
        "tier1_72h_poach": tier1_72h_poach,
        "tier2_14d_devour": tier2_14d_devour,
        "tier3_100x_transplant": tier3_100x_transplant,
        "recommended_bazaar_organs": rec_organs,
    }


def run_live_autopsy(
    url: str,
    *,
    probe_public_json: bool = True,
    include_wayback: bool = True,
    inspect_wasm: bool = True,
    max_js_files: int = 80,
    max_wasm_files: int = 8,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Execute full un-truncated static JS/WASM/API/Stack/Wayback autopsy on a public HTTPS URL."""
    validated_url = _fa_security.safe_public_https_url(url, resolve_dns=True)
    parsed = urllib.parse.urlparse(validated_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    status, _, html_text = _fetch_text(validated_url, max_bytes=2_000_000, timeout=timeout_sec)
    if status >= 400 or len(html_text.strip()) < 40:
        raise ValueError(f"Empty or error HTML response status={status} from {origin}")

    preload_srcs = [a or b for a, b in _LINK_PRELOAD_JS_RE.findall(html_text) if (a or b)]
    raw_srcs = _SCRIPT_SRC_RE.findall(html_text) + preload_srcs + _INLINE_NEXT_CHUNK_RE.findall(html_text)
    js_urls: list[str] = []
    seen_u: set[str] = set()
    target_host = (parsed.hostname or "").lower()

    def _add_js_candidate(src: str) -> None:
        norm_src = src.strip()
        if norm_src.startswith("chunks/"):
            norm_src = "/_next/static/" + norm_src
        elif norm_src.startswith("static/"):
            norm_src = "/_next/" + norm_src
        abs_u = urllib.parse.urljoin(origin + "/", norm_src)
        p_js = urllib.parse.urlparse(abs_u)
        js_host = (p_js.hostname or "").lower()
        if js_host == target_host or "/_next/static/" in abs_u or js_host.endswith("." + target_host):
            if abs_u not in seen_u:
                seen_u.add(abs_u)
                js_urls.append(abs_u)

    for src in raw_srcs:
        _add_js_candidate(src)

    bundles: list[tuple[str, str]] = []

    def _pull_js(ju: str) -> tuple[str, str] | None:
        try:
            st_j, _, txt_j = _fetch_text(ju, max_bytes=1_200_000, timeout=timeout_sec)
            if st_j == 200 and txt_j:
                return (ju, txt_j)
        except Exception:
            return None
        return None

    initial_wave = js_urls[:max_js_files]
    initial_set = set(initial_wave)
    if initial_wave:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for item in ex.map(_pull_js, initial_wave):
                if item is not None:
                    bundles.append(item)
                    ju, txt_j = item
                    if "buildmanifest" in ju.lower() or "webpack" in ju.lower():
                        for extra_chunk in _BUILD_MANIFEST_CHUNK_RE.findall(txt_j):
                            _add_js_candidate(extra_chunk)
                        for extra_next in _INLINE_NEXT_CHUNK_RE.findall(txt_j):
                            _add_js_candidate(extra_next)

    remaining_budget = max(0, max_js_files - len(initial_set))
    extra_wave = [u for u in js_urls if u not in initial_set][:remaining_budget]
    if extra_wave:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for item in ex.map(_pull_js, extra_wave):
                if item is not None:
                    bundles.append(item)

    intel = extract_bundle_intelligence(validated_url, html_text, bundles)

    # Fetch and parse discovered .wasm binaries using pure-stdlib WASM parser
    wasm_analysis: list[dict[str, Any]] = []
    if inspect_wasm and intel.get("wasm_modules") and max_wasm_files > 0:
        def _pull_wasm(wu: str) -> dict[str, Any] | None:
            try:
                st_w, _, raw_w = _fetch_bytes(wu, max_bytes=4_000_000, timeout=timeout_sec)
                if st_w == 200 and raw_w[:4] == b"\x00asm":
                    return inspect_wasm_binary(raw_w, source_url=wu)
            except Exception:
                return None
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            for w_res in ex.map(_pull_wasm, list(intel["wasm_modules"])[:max_wasm_files]):
                if w_res is not None and w_res.get("ok"):
                    wasm_analysis.append(w_res)

        # Merge any routes/vendors unearthed inside WASM data sections
        if wasm_analysis:
            existing_routes = set(intel["api_routes"])
            for wa in wasm_analysis:
                for wr in wa.get("data_routes") or []:
                    existing_routes.add(wr)
                for wv in wa.get("detected_vendors") or []:
                    if wv not in intel["outsourced_stack"]:
                        intel["outsourced_stack"].append(wv)
            intel["api_routes"] = sorted(existing_routes)[:160]

    wasm_exports: list[dict[str, Any]] = []
    for wa in wasm_analysis:
        for exp in (wa.get("exports") or [])[:40]:
            wasm_exports.append({"module": wa.get("source_url", ""), **exp})

    public_configs = _probe_public_configs(origin, intel["api_routes"], max_probes=10, timeout=min(6.0, timeout_sec)) if probe_public_json else []
    spearfish_machines: dict[str, Any] = {}
    for cfg in public_configs:
        if isinstance(cfg, dict):
            if cfg.get("buyback_percentages"):
                intel["unit_econ_constants"]["buyback_percentages"] = cfg["buyback_percentages"]
            if cfg.get("max_item_price"):
                intel["unit_econ_constants"]["max_machine_price_usd"] = cfg["max_item_price"]
            if cfg.get("hidden_public_false_count"):
                intel["unit_econ_constants"]["hidden_public_false_count"] = cfg["hidden_public_false_count"]
            if "spearfish" in str(cfg.get("endpoint") or ""):
                if "flag_on" in cfg:
                    intel["unit_econ_constants"]["spearfish_on"] = cfg["flag_on"]
                sample_obj = cfg.get("sample")
                if isinstance(sample_obj, dict) and isinstance(sample_obj.get("machines"), dict):
                    spearfish_machines = dict(sample_obj["machines"])

    feature_flags: dict[str, Any] = {
        "spearfish_or_flag_routes": intel["routes_classified"].get("config_or_flags", []),
        "constants": {k: v for k, v in intel["unit_econ_constants"].items() if isinstance(v, bool)},
    }
    if spearfish_machines:
        feature_flags["spearfish_machines"] = spearfish_machines
    wayback = (
        fetch_wayback_pricing_history(validated_url, timeout=timeout_sec)
        if include_wayback
        else {"ok": False, "skipped": True, "snapshots": [], "matched_tier_diffs": []}
    )
    blueprint = build_cleanroom_clone_blueprint(intel, public_configs, wayback, wasm_analysis)

    return {
        "target_host": intel["target_host"],
        "target_url": validated_url,
        "http_status": status,
        "js_urls_discovered": len(js_urls),
        "js_files_scanned": len(bundles),
        "api_routes": intel["api_routes"],
        "routes_classified": intel["routes_classified"],
        "wasm_modules": intel.get("wasm_modules", []),
        "wasm_analysis": wasm_analysis,
        "wasm_exports": wasm_exports[:80],
        "feature_flags": feature_flags,
        "public_configs": public_configs,
        "outsourced_stack": intel["outsourced_stack"],
        "unit_econ_constants": intel["unit_econ_constants"],
        "wayback_pricing": wayback,
        "clone_blueprint": blueprint,
        "autopsied_at_utc": _fa_security.utc_now_iso(),
    }


def save_autopsy_report(store: _fa_store.VaultStore, report: dict[str, Any]) -> None:
    """Persist live autopsy result into vault autopsy_reports table, preserving verified Wayback data on skipped runs."""
    now = _fa_security.utc_now_iso()
    wb_obj = report.get("wayback_pricing") or {}
    wb_json = json.dumps(wb_obj, ensure_ascii=False)
    if isinstance(wb_obj, dict) and wb_obj.get("skipped") is True:
        prev_row = store.conn.execute(
            "SELECT wayback_pricing_json FROM autopsy_reports WHERE target_host = ?",
            (report["target_host"],),
        ).fetchone()
        if prev_row is not None and prev_row[0]:
            try:
                prev_wb = json.loads(str(prev_row[0]))
                if isinstance(prev_wb, dict) and prev_wb.get("ok") is True:
                    wb_json = str(prev_row[0])
            except Exception:
                pass

    cols = {str(r[1]) for r in store.conn.execute("PRAGMA table_info(autopsy_reports)").fetchall()}
    has_wasm_col = "wasm_analysis_json" in cols
    wasm_json = json.dumps(report.get("wasm_analysis") or [], ensure_ascii=False)

    if has_wasm_col:
        store.conn.execute(
            """
            INSERT INTO autopsy_reports(
                target_host, target_url, js_files_scanned, api_routes_json, feature_flags_json,
                public_configs_json, outsourced_stack_json, unit_econ_constants_json,
                wayback_pricing_json, clone_blueprint_json, updated_at, wasm_analysis_json
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_host) DO UPDATE SET
              target_url=excluded.target_url, js_files_scanned=excluded.js_files_scanned,
              api_routes_json=excluded.api_routes_json, feature_flags_json=excluded.feature_flags_json,
              public_configs_json=excluded.public_configs_json, outsourced_stack_json=excluded.outsourced_stack_json,
              unit_econ_constants_json=excluded.unit_econ_constants_json,
              wayback_pricing_json=CASE
                WHEN excluded.wayback_pricing_json LIKE '%"skipped": true%'
                     AND autopsy_reports.wayback_pricing_json LIKE '%"ok": true%'
                THEN autopsy_reports.wayback_pricing_json
                ELSE excluded.wayback_pricing_json
              END,
              clone_blueprint_json=excluded.clone_blueprint_json,
              updated_at=excluded.updated_at,
              wasm_analysis_json=excluded.wasm_analysis_json
            """,
            (
                report["target_host"],
                report["target_url"],
                int(report.get("js_files_scanned") or 0),
                json.dumps(report.get("api_routes") or [], ensure_ascii=False),
                json.dumps(report.get("feature_flags") or {}, ensure_ascii=False),
                json.dumps(report.get("public_configs") or [], ensure_ascii=False),
                json.dumps(report.get("outsourced_stack") or [], ensure_ascii=False),
                json.dumps(report.get("unit_econ_constants") or {}, ensure_ascii=False),
                wb_json,
                json.dumps(report.get("clone_blueprint") or {}, ensure_ascii=False),
                now,
                wasm_json,
            ),
        )
    else:
        store.conn.execute(
            """
            INSERT INTO autopsy_reports(
                target_host, target_url, js_files_scanned, api_routes_json, feature_flags_json,
                public_configs_json, outsourced_stack_json, unit_econ_constants_json,
                wayback_pricing_json, clone_blueprint_json, updated_at
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_host) DO UPDATE SET
              target_url=excluded.target_url, js_files_scanned=excluded.js_files_scanned,
              api_routes_json=excluded.api_routes_json, feature_flags_json=excluded.feature_flags_json,
              public_configs_json=excluded.public_configs_json, outsourced_stack_json=excluded.outsourced_stack_json,
              unit_econ_constants_json=excluded.unit_econ_constants_json,
              wayback_pricing_json=CASE
                WHEN excluded.wayback_pricing_json LIKE '%"skipped": true%'
                     AND autopsy_reports.wayback_pricing_json LIKE '%"ok": true%'
                THEN autopsy_reports.wayback_pricing_json
                ELSE excluded.wayback_pricing_json
              END,
              clone_blueprint_json=excluded.clone_blueprint_json,
              updated_at=excluded.updated_at
            """,
            (
                report["target_host"],
                report["target_url"],
                int(report.get("js_files_scanned") or 0),
                json.dumps(report.get("api_routes") or [], ensure_ascii=False),
                json.dumps(report.get("feature_flags") or {}, ensure_ascii=False),
                json.dumps(report.get("public_configs") or [], ensure_ascii=False),
                json.dumps(report.get("outsourced_stack") or [], ensure_ascii=False),
                json.dumps(report.get("unit_econ_constants") or {}, ensure_ascii=False),
                wb_json,
                json.dumps(report.get("clone_blueprint") or {}, ensure_ascii=False),
                now,
            ),
        )
    store.conn.commit()
