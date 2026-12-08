"""Live Silent JS/API/Protocol & Wayback Price-Curve Autopsy Engine (pure Python stdlib)."""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import re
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
_WASM_SRC_RE = re.compile(r'["\']([^"\']+\.wasm(?:\?[^"\']*)?)["\']', re.I)
_API_ROUTE_RE = re.compile(r'["\'](/api/[a-zA-Z0-9_./${}:-]{2,96})["\']')
_GQL_TRPC_RE = re.compile(r'["\'](/(?:graphql|trpc/[a-zA-Z0-9_.-]{1,64}))["\']')
_ECON_CONST_RE = re.compile(
    r'["\']?(instantBuyback|buyback(?:Rate|Pct|Percent|Fee)?|percentageOfValue|takeRate|feeBps|platformFee|commission(?:Rate)?|'
    r'pricePer\w*|monthlyPrice|annualPrice|turboMode|public\s*:\s*false|houseEdge|payoutRate|maxSpin\w*)["\']?\s*[:=]\s*'
    r'([0-9]+(?:\.[0-9]+)?|true|false|"[0-9.$%]+")',
    re.I,
)
_PRICING_DOLLAR_RE = re.compile(
    r'\$([0-9]{1,4}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)\s*'
    r'(\s*(?:million|billion|thousand|[kmb]\b))?\s*'
    r'((?:/\s*(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*|project\s*/\s*|block\s*/\s*|domain\s*/\s*)?'
    r'(?:mo|month|yr|year|seat|user|1k|1m|spin|credit|gb|query|view|request)|'
    r'per\s+(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*)?(?:mo|month|yr|year|seat|user|1k|1,?000|1m|domain|block|gb)))?',
    re.I,
)
_TAG_STRIP_BLOCK_RE = re.compile(r'<(script|style|svg|noscript|template)\b[^>]*>.*?</\1>', re.I | re.S)
_HTML_TAG_RE = re.compile(r'<[^>]+>')
_PROMO_OR_NONPRICE_BEFORE_RE = re.compile(
    r'\b(?:save|saving|savings|up\s+to|worth|win|winning|prize|jackpot|valued\s+at|value\s+of|'
    r'over|under|at\s+least|raise|raised|funding|invest(?:ed)?|spent|spend|get\s+back|'
    r'benefit(?:s)?|discount|credit(?:s)?\s+worth|free\s+credits?|reimburse(?:ment)?|bonus)\s*$',
    re.I,
)
_NON_SUB_TIER_AFTER_RE = re.compile(
    r'^\s*(?:towards|credits?\b|in\s+credits?\b|in\s+benefits?\b|off\b|back\b|bonus\b|'
    r'base\s+fee\b|one-time\b|'
    r'per\s+(?:1k|1,?000|1m|25k|gb|credit|query|view|request|spin|call|domain|block|project)\b|'
    r'/\s*(?:1k|1m|gb|credit|query|view|request|spin|call|project|domain|block)\b)',
    re.I,
)
_TIER_NAME_BEFORE_RE = re.compile(
    r'\b(starter|basic|standard|solo|plus|core|pro|professional|premium|team|teams|'
    r'business|growth|scale|super|ultra|hacker|developer|individual|creator|enterprise|add-on)\b',
    re.I,
)
_TIER_CANON_MAP: dict[str, str] = {
    "teams": "team",
    "professional": "pro",
    "basic": "starter",
    "standard": "starter",
    "solo": "starter",
    "hacker": "starter",
    "core": "starter",
    "premium": "pro",
    "plus": "plus",
    "starter": "starter",
    "pro": "pro",
    "team": "team",
    "business": "business",
    "growth": "growth",
    "scale": "scale",
    "super": "super",
    "ultra": "ultra",
    "developer": "developer",
    "individual": "individual",
    "creator": "creator",
    "enterprise": "enterprise",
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

_SAFE_PUBLIC_PROBE_HINTS = ("config", "all", "public", "plans", "pricing", "tiers", "status", "health", "machines", "catalog", "flags")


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


def _fetch_text(url: str, *, max_bytes: int = 1_200_000, timeout: float = 10.0) -> tuple[int, str, str]:
    """Fetch public HTTPS text safely with gzip decode and size bounds."""
    _fa_security.safe_public_https_url(url, resolve_dns=True)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _UA,
            "Accept": "text/html,application/json,application/javascript,*/*;q=0.8",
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
        return status, ctype, raw.decode("utf-8", errors="replace")


def _extract_pricing_tiers(html_text: str) -> dict[str, Any]:
    """Extract structured SaaS pricing tiers (monthly/annual/general) cleanly while rejecting promo/marketing figures."""
    no_blocks = _TAG_STRIP_BLOCK_RE.sub(" ", str(html_text or ""))
    visible = re.sub(r"\s+", " ", _HTML_TAG_RE.sub(" ", no_blocks))

    monthly_items: list[dict[str, Any]] = []
    annual_items: list[dict[str, Any]] = []
    general_points: set[float] = set()

    for m in _PRICING_DOLLAR_RE.finditer(visible):
        if m.group(2):
            continue
        try:
            val = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        if not (1.0 <= val <= 50_000.0):
            continue

        pre = visible[max(0, m.start() - 48): m.start()]
        post = visible[m.end(): min(len(visible), m.end() + 48)]
        if _PROMO_OR_NONPRICE_BEFORE_RE.search(pre):
            continue
        if _NON_SUB_TIER_AFTER_RE.search(post):
            continue
        if re.search(r"\badd-?on\b|\bbase\s+fee\b", f"{pre[-36:]} {post[:36]}", re.I):
            continue

        unit_raw = str(m.group(3) or "").lower()
        unit_tail = f"{unit_raw} {post[:32]}".lower()
        near_ctx = f"{pre[-36:]} {post[:36]}".lower()
        is_monthly = bool(
            re.search(
                r"(?:/\s*|\bper\s+)(?:user\s*/\s*|seat\s*/\s*|member\s*/\s*)?(?:mo|month)\b|billed\s+monthly",
                unit_tail,
                re.I,
            )
        )
        is_annual = bool(
            not is_monthly
            and re.search(r"(?:/\s*|\bper\s+)(?:yr|year)\b|per\s+year\b|annually\b", unit_tail, re.I)
        )
        has_plan_kw = any(
            k in near_ctx
            for k in ("plan", "pricing", "tier", "month", "year", "annual", "pro", "team", "starter", "basic", "standard", "plus", "business", "enterprise", "core", "hacker")
        )
        if not (is_monthly or is_annual or (val >= 5.0 and has_plan_kw)):
            continue

        tier_matches = _TIER_NAME_BEFORE_RE.findall(pre[-42:])
        raw_tier = tier_matches[-1].lower() if tier_matches else ""
        if raw_tier == "add-on":
            continue
        canon_tier = _TIER_CANON_MAP.get(raw_tier, raw_tier)
        if is_monthly:
            monthly_items.append({"tier": canon_tier, "raw_tier": raw_tier, "price_usd": val})
        elif is_annual:
            annual_items.append({"tier": canon_tier, "raw_tier": raw_tier, "price_usd": val})
        else:
            general_points.add(val)

    # Deduplicate per-tier keeping distinct prices (prefer non-discounted list or unique values)
    monthly_prices = sorted({float(it["price_usd"]) for it in monthly_items})[:16]
    annual_prices = sorted({float(it["price_usd"]) for it in annual_items})[:16]
    all_points = sorted(set(monthly_prices) | set(annual_prices) | general_points)[:16]

    tier_map: dict[str, float] = {}
    for it in monthly_items:
        t = str(it.get("tier") or "")
        if t:
            # When a card shows strikethrough or annual vs monthly, keep first/highest list monthly price for that named tier
            prev = tier_map.get(t)
            if prev is None or float(it["price_usd"]) > prev:
                tier_map[t] = float(it["price_usd"])
    if not monthly_items and annual_items:
        for it in annual_items:
            t = str(it.get("tier") or "")
            m_eq = round(float(it["price_usd"]) / 12.0, 2)
            if t and m_eq >= 1.0:
                prev = tier_map.get(t)
                if prev is None or m_eq > prev:
                    tier_map[t] = m_eq

    return {
        "monthly_prices_usd": monthly_prices,
        "annual_prices_usd": annual_prices,
        "monthly_equiv_from_annual_usd": sorted({round(p / 12.0, 2) for p in annual_prices if p >= 12.0})[:16] if (not monthly_prices and annual_prices) else [],
        "all_prices_usd": all_points,
        "named_tiers_usd": tier_map,
        "has_recurring_saas": bool(monthly_prices or annual_prices),
    }


def _extract_visible_pricing_points(html_text: str) -> list[float]:
    """Extract clean pricing dollar figures from visible HTML text, stripping JS/CSS/SVG/promo noise."""
    parsed = _extract_pricing_tiers(html_text)
    if parsed["monthly_prices_usd"]:
        return parsed["monthly_prices_usd"]
    return parsed["all_prices_usd"]


def _compare_pricing_snapshots(old_info: dict[str, Any], new_info: dict[str, Any]) -> tuple[bool, float | None, list[dict[str, Any]]]:
    """Compare old vs new structured pricing tiers cleanly without naive min/max distortion."""
    old_named = old_info.get("named_tiers_usd") or {}
    new_named = new_info.get("named_tiers_usd") or {}
    comparisons: list[dict[str, Any]] = []

    # 1. Direct named-tier matches across recurring SaaS tiers (e.g. Pro $20 -> Pro $90/+350%)
    for tname in sorted(set(old_named.keys()) & set(new_named.keys())):
        op = float(old_named[tname])
        np_val = float(new_named[tname])
        if op > 0:
            pct = round((np_val - op) / op * 100.0, 2)
            comparisons.append({"match": "named_tier", "tier": tname, "old_usd": op, "new_usd": np_val, "pct_change": pct})

    old_m = list(old_info.get("monthly_prices_usd") or old_info.get("monthly_equiv_from_annual_usd") or [])
    new_m = list(new_info.get("monthly_prices_usd") or new_info.get("monthly_equiv_from_annual_usd") or [])

    # 2. Aligned sorted monthly tier ladder (catches renamed tiers like Standard/Plus -> Basic/Business $8->$10 = +25%)
    if old_m and new_m:
        if len(old_m) == len(new_m):
            for idx, (op, np_val) in enumerate(zip(old_m, new_m)):
                if op > 0:
                    pct = round((np_val - op) / op * 100.0, 2)
                    comparisons.append({"match": f"ladder_idx_{idx}", "tier": f"tier_{idx}", "old_usd": op, "new_usd": np_val, "pct_change": pct})
        elif not comparisons:
            # Only compare entry/median paid tiers when no named tier matched (avoids false hikes when optional add-ons drop)
            op_entry, np_entry = old_m[0], new_m[0]
            if op_entry > 0:
                comparisons.append({
                    "match": "entry_paid_tier",
                    "tier": "entry",
                    "old_usd": op_entry,
                    "new_usd": np_entry,
                    "pct_change": round((np_entry - op_entry) / op_entry * 100.0, 2),
                })
            op_med = old_m[len(old_m) // 2]
            np_med = new_m[len(new_m) // 2]
            if op_med > 0:
                comparisons.append({
                    "match": "median_tier",
                    "tier": "median",
                    "old_usd": op_med,
                    "new_usd": np_med,
                    "pct_change": round((np_med - op_med) / op_med * 100.0, 2),
                })

    if not comparisons:
        return False, None, []

    max_hike = max(float(c["pct_change"]) for c in comparisons)
    # Require >= 25% real tier hike across verified recurring SaaS snapshots
    positive_hikes = [c for c in comparisons if float(c["pct_change"]) >= 25.0]
    detected = bool(positive_hikes and old_info.get("has_recurring_saas") and new_info.get("has_recurring_saas"))
    return detected, round(max_hike, 2), comparisons[:12]


def extract_bundle_intelligence(base_url: str, html_text: str, bundle_texts: list[tuple[str, str]]) -> dict[str, Any]:
    """Extract routes, outsourced stack, flags, and unit-econ constants from fetched HTML+JS."""
    routes: set[str] = set()
    gql_routes: set[str] = set()
    wasm_refs: set[str] = set()
    stack_hits: Counter_dict = {}
    unit_constants: dict[str, Any] = {}

    combined_chunks = [("landing.html", html_text)] + list(bundle_texts)
    for src_name, text in combined_chunks:
        for m in _API_ROUTE_RE.findall(text):
            clean = m.split("?")[0].strip()
            if len(clean) >= 5 and "//" not in clean:
                routes.add(clean)
        for gm in _GQL_TRPC_RE.findall(text):
            gql_routes.add(gm.strip())
        for wm in _WASM_SRC_RE.findall(text):
            wasm_refs.add(wm.strip())
        low = text.lower()
        for vendor, needles in _STACK_SIGNATURES.items():
            hits = sum(1 for n in needles if n.lower() in low)
            if hits:
                stack_hits[vendor] = stack_hits.get(vendor, 0) + hits
        if src_name != "landing.html":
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

    price_mentions = _extract_visible_pricing_points(html_text)
    if price_mentions:
        unit_constants["landing_price_points_usd"] = price_mentions[:12]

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

    parsed_base = urllib.parse.urlparse(base_url)
    host = (parsed_base.hostname or "").lower()

    stack_list = [k for k, _ in sorted(stack_hits.items(), key=lambda kv: kv[1], reverse=True)]
    return {
        "target_host": host,
        "api_routes": sorted_routes[:160],
        "routes_classified": {k: v[:40] for k, v in classified.items() if v},
        "wasm_modules": sorted(wasm_refs)[:20],
        "outsourced_stack": stack_list,
        "unit_econ_constants": unit_constants,
    }


Counter_dict = dict[str, int]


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
    """Inspect multi-path Wayback Machine CDX snapshots (36m head+tail) for SaaS pricing evolution & >=25% hikes."""
    validated = _fa_security.safe_public_https_url(url)
    parsed = urllib.parse.urlparse(validated)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"ok": False, "snapshots": []}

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
            # If CDX hit the 48-row ceiling, also pull latest tail (-4) so newest month is never truncated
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
    price_diff: dict[str, Any] = {}
    if len(snaps) >= 2:
        try:
            old_snap, new_snap = snaps[0], snaps[-1]
            old_html = _fetch_with_backoff(old_snap["archive_url"], max_bytes=950_000)
            time.sleep(1.1)
            new_html = _fetch_with_backoff(new_snap["archive_url"], max_bytes=950_000)
            old_info = _extract_pricing_tiers(old_html)
            new_info = _extract_pricing_tiers(new_html)
            old_prices = old_info["monthly_prices_usd"] or old_info["all_prices_usd"]
            new_prices = new_info["monthly_prices_usd"] or new_info["all_prices_usd"]
            price_hike_detected, price_hike_pct, comparisons = _compare_pricing_snapshots(old_info, new_info)
            price_diff = {
                "probed_path": chosen_path,
                "oldest_month": old_snap["month"],
                "oldest_archive_url": old_snap["archive_url"],
                "oldest_prices_usd": old_prices[:12],
                "oldest_named_tiers": old_info.get("named_tiers_usd") or {},
                "newest_month": new_snap["month"],
                "newest_archive_url": new_snap["archive_url"],
                "newest_prices_usd": new_prices[:12],
                "newest_named_tiers": new_info.get("named_tiers_usd") or {},
                "tier_comparisons": comparisons,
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
        "price_diff": price_diff,
        "snapshots": snaps,
    }


def build_cleanroom_clone_blueprint(intel: dict[str, Any], public_configs: list[dict[str, Any]], wayback: dict[str, Any]) -> dict[str, Any]:
    """Synthesize cleanroom 1:1 replication architecture & cost/take-rate wedge."""
    stack = intel.get("outsourced_stack") or []
    routes_cnt = len(intel.get("api_routes") or [])
    const = intel.get("unit_econ_constants") or {}
    hidden_count = sum(int(c.get("hidden_public_false_count") or 0) for c in public_configs if isinstance(c, dict))

    moat_rating = "FRAGILE_OUTSOURCED_ASSEMBLY" if len(stack) >= 3 else ("MODERATE_WEB_APP" if routes_cnt >= 4 else "THIN_STATIC_SITE")
    wedges: list[str] = []
    if const.get("instantBuyback") or const.get("buyback"):
        wedges.append("Undercut buyback haircut / take-rate spread by 5-8% while settling direct via x402/Stripe.")
    if hidden_count:
        wedges.append(f"Detected {hidden_count} hidden non-public items in open config JSON; target whale niche with zero VIP friction.")
    if wayback.get("price_hike_detected"):
        wedges.append("Recent >25% pricing hike detected in Wayback timeline; deploy cleanroom 50%-cheaper drop-in for churning users.")
    if "privy" in stack or "coinflow" in stack:
        wedges.append("Replace Privy+Coinflow+RPC SaaS fees (~3-5% tax) with self-hosted auth + Base USDC x402 zero-rake rail.")
    if not wedges:
        wedges.append("Commodity outsourced stack; ship faster MCP/API wrapper via Causal Bazaar with ArchiveCache 100%/10%.")

    return {
        "host": intel.get("target_host", ""),
        "moat_assessment": moat_rating,
        "estimated_clone_build_days": 2 if len(stack) >= 2 else 4,
        "estimated_infra_monthly_usd": 45 if len(stack) <= 4 else 180,
        "wedges": wedges,
        "recommended_bazaar_organs": ["bazaar_use(ghost_tollbooth_revenue_xray_live)", "cash_mouth_gtm_clearing"],
    }


def run_live_autopsy(
    url: str,
    *,
    probe_public_json: bool = True,
    include_wayback: bool = True,
    max_js_files: int = 80,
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

    # Pull initial wave (including _buildManifest / webpack chunk registries) to discover full chunk tree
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

    # Pull any newly discovered manifest chunks up to max_js_files cap
    remaining_budget = max(0, max_js_files - len(initial_set))
    extra_wave = [u for u in js_urls if u not in initial_set][:remaining_budget]
    if extra_wave:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for item in ex.map(_pull_js, extra_wave):
                if item is not None:
                    bundles.append(item)

    intel = extract_bundle_intelligence(validated_url, html_text, bundles)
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
    wayback = fetch_wayback_pricing_history(validated_url, timeout=timeout_sec) if include_wayback else {"ok": False, "skipped": True, "snapshots": []}
    blueprint = build_cleanroom_clone_blueprint(intel, public_configs, wayback)

    return {
        "target_host": intel["target_host"],
        "target_url": validated_url,
        "http_status": status,
        "js_urls_discovered": len(js_urls),
        "js_files_scanned": len(bundles),
        "api_routes": intel["api_routes"],
        "routes_classified": intel["routes_classified"],
        "wasm_modules": intel.get("wasm_modules", []),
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
