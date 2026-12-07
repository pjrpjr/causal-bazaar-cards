"""Live Silent JS/API/Protocol & Wayback Price-Curve Autopsy Engine (pure Python stdlib)."""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

try:
    from . import _fa_security, _fa_store
except ImportError:
    import _fa_security  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\']', re.I)
_INLINE_NEXT_CHUNK_RE = re.compile(r'["\'](/_next/static/[^"\']+\.js(?:\?[^"\']*)?)["\']')
_API_ROUTE_RE = re.compile(r'["\'](/api/[a-zA-Z0-9_./${}:-]{2,96})["\']')
_GQL_TRPC_RE = re.compile(r'["\'](/(?:graphql|trpc/[a-zA-Z0-9_.-]{1,64}))["\']')
_ECON_CONST_RE = re.compile(
    r'["\']?(instantBuyback|buyback(?:Rate|Pct|Percent|Fee)?|takeRate|feeBps|platformFee|commission(?:Rate)?|'
    r'pricePer\w*|monthlyPrice|annualPrice|turboMode|public\s*:\s*false|houseEdge|payoutRate)["\']?\s*[:=]\s*'
    r'([0-9]+(?:\.[0-9]+)?|true|false|"[0-9.$%]+")',
    re.I,
)
_DOLLAR_RE = re.compile(r'\$([0-9]{1,4}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)\s*(?:/\s*(?:mo|month|yr|year|seat|user|1k|spin))?', re.I)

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


def _fetch_text(url: str, *, max_bytes: int = 1_200_000, timeout: float = 10.0) -> tuple[int, str, str]:
    """Fetch public HTTPS text safely with gzip decode and size bounds."""
    _fa_security.safe_public_https_url(url, resolve_dns=True)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _UA,
            "Accept": "text/html,application/json,application/javascript,*/*;q=0.8",
            "Accept-Encoding": "gzip",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 200) or 200)
        ctype = str(resp.headers.get("Content-Type") or "")
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
        if (resp.headers.get("Content-Encoding") or "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
        return status, ctype, raw.decode("utf-8", errors="replace")


def extract_bundle_intelligence(base_url: str, html_text: str, bundle_texts: list[tuple[str, str]]) -> dict[str, Any]:
    """Extract routes, outsourced stack, flags, and unit-econ constants from fetched HTML+JS."""
    routes: set[str] = set()
    gql_routes: set[str] = set()
    stack_hits: Counter_dict = {}
    unit_constants: dict[str, Any] = {}
    price_mentions: list[float] = []

    combined_chunks = [("landing.html", html_text)] + list(bundle_texts)
    for src_name, text in combined_chunks:
        for m in _API_ROUTE_RE.findall(text):
            clean = m.split("?")[0].strip()
            if len(clean) >= 5 and "//" not in clean:
                routes.add(clean)
        for gm in _GQL_TRPC_RE.findall(text):
            gql_routes.add(gm.strip())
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
        else:
            for dm in _DOLLAR_RE.findall(text):
                try:
                    val = float(dm.replace(",", ""))
                    if 1.0 <= val <= 50_000.0:
                        price_mentions.append(val)
                except ValueError:
                    pass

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
    if price_mentions:
        unit_constants["landing_price_points_usd"] = sorted(set(price_mentions))[:12]

    stack_list = [k for k, _ in sorted(stack_hits.items(), key=lambda kv: kv[1], reverse=True)]
    return {
        "target_host": host,
        "api_routes": sorted_routes[:120],
        "routes_classified": {k: v[:30] for k, v in classified.items() if v},
        "outsourced_stack": stack_list,
        "unit_econ_constants": unit_constants,
    }


Counter_dict = dict[str, int]


def _probe_public_configs(origin: str, routes: list[str], *, max_probes: int = 6, timeout: float = 5.0) -> list[dict[str, Any]]:
    """Probe safe read-only GET config/all JSON endpoints without auth headers."""
    candidates: list[str] = []
    for r in routes:
        rl = r.lower()
        if "${" in r or "{" in r or "logout" in rl or "webhook" in rl or "delete" in rl or "admin" in rl:
            continue
        if any(h in rl for h in _SAFE_PUBLIC_PROBE_HINTS):
            candidates.append(r)
    candidates = sorted(set(candidates))[:max_probes]
    results: list[dict[str, Any]] = []

    def _probe_one(route: str) -> dict[str, Any] | None:
        full_url = urllib.parse.urljoin(origin + "/", route.lstrip("/"))
        try:
            st, ctype, text = _fetch_text(full_url, max_bytes=512_000, timeout=timeout)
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
                # Check common small flags directly
                for fk in ("on", "enabled", "turboMode", "public", "maintenance", "version"):
                    if fk in obj and isinstance(obj[fk], (bool, str, int, float)):
                        summary[f"flag_{fk}"] = obj[fk]
                if isinstance(obj.get("machines"), dict) and len(obj) <= 5:
                    summary["sample"] = obj
            elif isinstance(obj, list):
                summary["item_count"] = len(obj)
                hidden_cnt = 0
                max_price = 0.0
                sample_names: list[str] = []
                for item in obj[:500]:
                    if isinstance(item, dict):
                        if item.get("public") is False:
                            hidden_cnt += 1
                        for pk in ("price", "priceUsd", "amount", "cost"):
                            pv = item.get(pk)
                            if isinstance(pv, (int, float)) and pv > max_price:
                                max_price = float(pv)
                        nm = item.get("name") or item.get("slug") or item.get("id")
                        if nm and len(sample_names) < 8:
                            sample_names.append(str(nm)[:48])
                if hidden_cnt:
                    summary["hidden_public_false_count"] = hidden_cnt
                if max_price > 0:
                    summary["max_item_price"] = max_price
                if sample_names:
                    summary["sample_items"] = sample_names
            return summary
        except Exception:
            return None

    if candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            for item in ex.map(_probe_one, candidates):
                if item is not None:
                    results.append(item)
    return results


def fetch_wayback_pricing_history(url: str, *, timeout: float = 6.0) -> dict[str, Any]:
    """Inspect Wayback Machine CDX snapshots for pricing-page evolution & hikes."""
    validated = _fa_security.safe_public_https_url(url)
    parsed = urllib.parse.urlparse(validated)
    host = (parsed.hostname or "").lower()
    if not host:
        return {"ok": False, "snapshots": []}
    cdx_qs = urllib.parse.urlencode({
        "url": f"{host}/*pricing*",
        "output": "json",
        "filter": "statuscode:200",
        "collapse": "timestamp:6",
        "limit": "8",
    })
    try:
        _, _, raw = _fetch_text("https://web.archive.org/cdx/search/cdx?" + cdx_qs, max_bytes=120_000, timeout=timeout)
        rows = json.loads(raw)
    except Exception as exc:
        return {"ok": False, "host": host, "error": str(exc)[:120], "snapshots": []}

    snaps: list[dict[str, str]] = []
    if isinstance(rows, list) and len(rows) > 1:
        for row in rows[1:]:
            if isinstance(row, list) and len(row) >= 3:
                ts = str(row[1])
                orig = str(row[2])
                snaps.append({
                    "timestamp": ts,
                    "month": f"{ts[:4]}-{ts[4:6]}" if len(ts) >= 6 else ts,
                    "original_url": orig,
                    "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
                })

    price_hike_detected = False
    price_diff: dict[str, Any] = {}
    if len(snaps) >= 2:
        try:
            old_snap, new_snap = snaps[0], snaps[-1]
            _, _, old_html = _fetch_text(old_snap["archive_url"], max_bytes=250_000, timeout=timeout)
            _, _, new_html = _fetch_text(new_snap["archive_url"], max_bytes=250_000, timeout=timeout)
            old_prices = sorted({float(x.replace(",", "")) for x in _DOLLAR_RE.findall(old_html) if 5 <= float(x.replace(",", "")) <= 10000})
            new_prices = sorted({float(x.replace(",", "")) for x in _DOLLAR_RE.findall(new_html) if 5 <= float(x.replace(",", "")) <= 10000})
            if old_prices and new_prices and max(new_prices) > max(old_prices) * 1.25:
                price_hike_detected = True
            price_diff = {
                "oldest_month": old_snap["month"],
                "oldest_prices_usd": old_prices[:8],
                "newest_month": new_snap["month"],
                "newest_prices_usd": new_prices[:8],
            }
        except Exception:
            pass

    return {
        "ok": True,
        "host": host,
        "snapshot_count": len(snaps),
        "price_hike_detected": price_hike_detected,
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
    max_js_files: int = 30,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Execute full legal static JS/API/Stack/Wayback autopsy on a public HTTPS URL."""
    validated_url = _fa_security.safe_public_https_url(url, resolve_dns=True)
    parsed = urllib.parse.urlparse(validated_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    status, _, html_text = _fetch_text(validated_url, max_bytes=1_500_000, timeout=timeout_sec)
    if status >= 400 or len(html_text.strip()) < 40:
        raise ValueError(f"Empty or error HTML response status={status} from {origin}")

    raw_srcs = _SCRIPT_SRC_RE.findall(html_text) + _INLINE_NEXT_CHUNK_RE.findall(html_text)
    js_urls: list[str] = []
    seen_u: set[str] = set()
    target_host = (parsed.hostname or "").lower()
    for src in raw_srcs:
        abs_u = urllib.parse.urljoin(origin + "/", src)
        p_js = urllib.parse.urlparse(abs_u)
        js_host = (p_js.hostname or "").lower()
        # Only pull first-party bundles or explicit static asset CDN paths on same root domain
        if js_host == target_host or "/_next/static/" in abs_u or js_host.endswith("." + target_host):
            if abs_u not in seen_u:
                seen_u.add(abs_u)
                js_urls.append(abs_u)
    js_urls = js_urls[:max_js_files]

    bundles: list[tuple[str, str]] = []

    def _pull_js(ju: str) -> tuple[str, str] | None:
        try:
            st_j, _, txt_j = _fetch_text(ju, max_bytes=900_000, timeout=timeout_sec)
            if st_j == 200 and txt_j:
                return (ju, txt_j)
        except Exception:
            return None
        return None

    if js_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for item in ex.map(_pull_js, js_urls):
                if item is not None:
                    bundles.append(item)

    intel = extract_bundle_intelligence(validated_url, html_text, bundles)
    feature_flags = {
        "spearfish_or_flag_routes": intel["routes_classified"].get("config_or_flags", []),
        "constants": {k: v for k, v in intel["unit_econ_constants"].items() if isinstance(v, bool)},
    }
    public_configs = _probe_public_configs(origin, intel["api_routes"], timeout=min(5.0, timeout_sec)) if probe_public_json else []
    wayback = fetch_wayback_pricing_history(validated_url, timeout=min(6.0, timeout_sec)) if include_wayback else {"ok": False, "skipped": True, "snapshots": []}
    blueprint = build_cleanroom_clone_blueprint(intel, public_configs, wayback)

    return {
        "target_host": intel["target_host"],
        "target_url": validated_url,
        "http_status": status,
        "js_urls_discovered": len(js_urls),
        "js_files_scanned": len(bundles),
        "api_routes": intel["api_routes"],
        "routes_classified": intel["routes_classified"],
        "feature_flags": feature_flags,
        "public_configs": public_configs,
        "outsourced_stack": intel["outsourced_stack"],
        "unit_econ_constants": intel["unit_econ_constants"],
        "wayback_pricing": wayback,
        "clone_blueprint": blueprint,
        "autopsied_at_utc": _fa_security.utc_now_iso(),
    }


def save_autopsy_report(store: _fa_store.VaultStore, report: dict[str, Any]) -> None:
    """Persist live autopsy result into vault autopsy_reports table."""
    now = _fa_security.utc_now_iso()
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
          wayback_pricing_json=excluded.wayback_pricing_json, clone_blueprint_json=excluded.clone_blueprint_json,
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
            json.dumps(report.get("wayback_pricing") or {}, ensure_ascii=False),
            json.dumps(report.get("clone_blueprint") or {}, ensure_ascii=False),
            now,
        ),
    )
    store.conn.commit()
