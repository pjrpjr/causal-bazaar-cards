"""Turbine 2: Live SaaS Price-Hike / Outage Angry-Buyer Interceptor & GTM Closer.

Monitors live developer pain & purchase-intent streams (HackerNews Algolia API,
GitHub public issue search, Reddit public JSON, plus Causal Bazaar live nodes
`bazaar_intel_ad_social_waterfall_live`, `bazaar_intel_competitor_poacher_live`,
and `pain_signal_to_decision_maker_router_molecule`) to intercept buyers who
already have credit cards out due to incumbent price hikes, paywalls, or outages.

Outputs ready-to-execute Myerson 3-tier counter-offers, Creem + Base USDC x402
instant checkout links, and zero-spam contextual replies / verified B2B outreach.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import subprocess
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from myerson_pricing_engine import synthesize_myerson_menu

DEFAULT_COMPETITOR_PLAYBOOKS: tuple[dict[str, Any], ...] = (
    {
        "incumbent": "Arcade.dev",
        "search_terms": ("arcade.dev", "arcade mcp auth", "arcade tool auth pricing"),
        "incumbent_monthly_cents": 2500,  # $25/mo + $0.01/call
        "replacement_slug": "irongate-cleanroom",
        "replacement_name": "IronGate Cleanroom (Arcade 10x Drop-In)",
        "replacement_url": "https://bazaar.fastmesh.dev/tools",
        "unit_cogs_cents": 150,
        "wedge": "$0/mo base + 0% BYOK markup + cryptographic Ed25519/RFC-3161 receipts",
    },
    {
        "incumbent": "Datadog",
        "search_terms": ("datadog bill too high", "datadog pricing alternative", "datadog migration"),
        "incumbent_monthly_cents": 49500,
        "replacement_slug": "sovereign-dd2vm",
        "replacement_name": "DD2VM MetricsQL Zero-Loss Compiler + Proof",
        "replacement_url": "https://bazaar.fastmesh.dev/card/sovereign_dd2vm_live_compiler",
        "unit_cogs_cents": 250,
        "wedge": "Compile Datadog dashboards/monitors to Prometheus/VictoriaMetrics in minutes, pay 15% of verified savings",
    },
    {
        "incumbent": "Firecrawl / Apify",
        "search_terms": ("firecrawl rate limit", "firecrawl pricing alternative", "serpapi expensive"),
        "incumbent_monthly_cents": 19000,
        "replacement_slug": "bazaar-seo-zero-ram",
        "replacement_name": "Bazaar Zero-RAM SERP + ArchiveCache Waterfall",
        "replacement_url": "https://bazaar.fastmesh.dev/x402/cards/bazaar_seo_geo_live_publisher_v2/mcp",
        "unit_cogs_cents": 120,
        "wedge": "90% off ArchiveCache repeat hits + $0 charged on fake-200 or empty pages",
    },
    {
        "incumbent": "Apollo / Clay",
        "search_terms": ("apollo bounced emails", "clay enrichment expensive", "b2b email verification dead"),
        "incumbent_monthly_cents": 14900,
        "replacement_slug": "bazaar-people-outcome",
        "replacement_name": "bazaar.people Verified-Only Decision-Maker Engine",
        "replacement_url": "https://bazaar.fastmesh.dev/x402/cards/bazaar_people_verified_outreach_v2/mcp",
        "unit_cogs_cents": 640,
        "wedge": "$0 billed on unverified/bounced emails; SMTP/MX/DMARC + buying triggers bundled",
    },
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _gh_token() -> str:
    for k in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(k, "").strip():
            return os.environ[k].strip()
    try:
        p = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5, check=False)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
    except OSError:
        pass
    return ""


_INTENT_MARKERS: tuple[str, ...] = (
    "api",
    "pricing",
    "bill",
    "expensive",
    "alternative",
    "replace",
    "migration",
    "migrate",
    "bounced",
    "rate limit",
    "quota",
    "mcp",
    "auth",
    "oauth",
    "sdk",
    "scrape",
    "serp",
    "datadog",
    "firecrawl",
    "arcade",
    "apollo.io",
    "clay.com",
)


def has_commercial_software_intent(title: str, snippet: str) -> bool:
    blob = f"{title} {snippet}".lower()
    return any(tok in blob for tok in _INTENT_MARKERS)


def fetch_hn_pain_hits(query: str, *, hits_per_page: int = 8) -> list[dict[str, Any]]:
    """Query live HackerNews Algolia API (zero auth, instant signal)."""
    url = (
        "https://hn.algolia.com/api/v1/search_by_date?query="
        + quote(query)
        + f"&tags=(story,comment,ask_hn)&hitsPerPage={max(1, min(20, hits_per_page))}"
    )
    req = Request(url, headers={"User-Agent": "cash-mouth-pain-poacher/1.0"})
    try:
        with urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (HTTPError, URLError, ValueError):
        return []

    out: list[dict[str, Any]] = []
    for h in data.get("hits") or []:
        if not isinstance(h, dict):
            continue
        oid = str(h.get("objectID") or "")
        title = str(h.get("title") or h.get("story_title") or "").strip()
        txt = str(h.get("comment_text") or h.get("story_text") or "").strip()
        if not title and not txt:
            continue
        if not has_commercial_software_intent(title, txt):
            continue
        out.append(
            {
                "source": "hackernews",
                "url": f"https://news.ycombinator.com/item?id={oid}" if oid else str(h.get("url") or ""),
                "author": str(h.get("author") or ""),
                "title": title[:140],
                "snippet": txt[:260],
                "created_at": str(h.get("created_at") or ""),
                "points": int(h.get("points") or 0),
            }
        )
    return out


def fetch_github_pain_issues(query: str, *, per_page: int = 6, token: str = "") -> list[dict[str, Any]]:
    """Search live GitHub issues showing incumbent friction / migration demand."""
    tok = token or _gh_token()
    url = "https://api.github.com/search/issues?q=" + quote(query + " state:open") + f"&sort=updated&order=desc&per_page={per_page}"
    headers = {"User-Agent": "cash-mouth-pain-poacher/1.0", "Accept": "application/vnd.github+json"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (HTTPError, URLError, ValueError):
        return []

    out: list[dict[str, Any]] = []
    for it in data.get("items") or []:
        if not isinstance(it, dict):
            continue
        out.append(
            {
                "source": "github_issue",
                "url": str(it.get("html_url") or ""),
                "author": str((it.get("user") or {}).get("login") or ""),
                "title": str(it.get("title") or "")[:140],
                "snippet": str(it.get("body") or "")[:240],
                "created_at": str(it.get("updated_at") or ""),
                "comments": int(it.get("comments") or 0),
            }
        )
    return out


def build_counter_offer_packet(
    playbook: Mapping[str, Any],
    signals: Sequence[Mapping[str, Any]],
    *,
    creem_checkout_urls: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compile live pain signals + Myerson 3-tier menu + Creem/x402 checkout packet."""
    menu = synthesize_myerson_menu(
        product_name=str(playbook["replacement_name"]),
        incumbent_name=str(playbook["incumbent"]),
        incumbent_monthly_cents=int(playbook["incumbent_monthly_cents"]),
        unit_cogs_cents=int(playbook["unit_cogs_cents"]),
        rail="creem",
    )
    urls = dict(creem_checkout_urls or {})
    tiers = menu.get("tiers", [])
    for idx, t in enumerate(tiers):
        seg = t["segment"]
        t["checkout_rail"] = {
            "creem_url": urls.get(seg) or urls.get(f"tier_{idx}") or "https://bazaar.fastmesh.dev/wallet",
            "x402_endpoint": str(playbook["replacement_url"]),
            "x402_network": "eip155:8453",
        }
    return {
        "incumbent": playbook["incumbent"],
        "replacement_slug": playbook["replacement_slug"],
        "replacement_name": playbook["replacement_name"],
        "wedge": playbook["wedge"],
        "signals_count": len(signals),
        "top_signals": list(signals[:6]),
        "myerson_menu": menu,
        "compliant_reply_template": (
            f"We built an open-source / zero-markup alternative ({playbook['replacement_name']}) specifically around "
            f"this {playbook['incumbent']} pain point: {playbook['wedge']}. "
            f"It enforces verified-only billing ($0 charged on empty/failed proofs) via {playbook['replacement_url']}."
        ),
    }


def compose_with_bazaar_buyer(
    card_id: str,
    input_payload: Mapping[str, Any],
    *,
    max_price_micros: int = 50_000,
    store_url: str = "https://bazaar.fastmesh.dev",
) -> dict[str, Any]:
    """Shortest-path Fermat call into sibling Causal Bazaar nodes using 0600 buyer_key."""
    key_path = os.path.expanduser("~/.causal-store-v2/buyer_key")
    if not os.path.isfile(key_path):
        return {"ok": False, "code": "missing_buyer_key", "card_id": card_id}
    with open(key_path, "r", encoding="utf-8") as fh:
        tok = fh.read().strip()
    if not tok:
        return {"ok": False, "code": "empty_buyer_key", "card_id": card_id}
    body = json.dumps({"input": dict(input_payload), "max_price_micros": int(max_price_micros)}).encode("utf-8")
    req = Request(
        f"{store_url.rstrip('/')}/x402/use/{quote(card_id, safe='')}",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "cash-mouth-gtm-composer/1.0",
        },
    )
    try:
        with urlopen(req, timeout=25.0) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except HTTPError as exc:
        err_txt = exc.read().decode("utf-8", errors="replace")[:300]
        exc.close()
        return {"ok": False, "code": f"http_{exc.code}", "card_id": card_id, "detail": err_txt}
    except (URLError, ValueError) as exc:
        return {"ok": False, "code": "network_error", "card_id": card_id, "detail": str(exc)}


def run_pain_poacher_sweep(
    *,
    playbooks: Sequence[Mapping[str, Any]] = DEFAULT_COMPETITOR_PLAYBOOKS,
    creem_checkout_urls: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Scan live external pain channels across all configured competitor playbooks."""
    tok = _gh_token()
    campaigns: list[dict[str, Any]] = []
    total_signals = 0
    for pb in playbooks:
        sigs: list[dict[str, Any]] = []
        terms = list(pb.get("search_terms") or ())
        if terms:
            sigs.extend(fetch_hn_pain_hits(str(terms[0]), hits_per_page=5))
            sigs.extend(fetch_github_pain_issues(str(terms[0]), per_page=4, token=tok))
        total_signals += len(sigs)
        campaigns.append(build_counter_offer_packet(pb, sigs, creem_checkout_urls=creem_checkout_urls))
    return {
        "ok": True,
        "swept_at_utc": _utc_now(),
        "campaigns_count": len(campaigns),
        "total_live_signals": total_signals,
        "campaigns": campaigns,
    }
