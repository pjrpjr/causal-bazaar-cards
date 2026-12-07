"""Stateless Causal Organism: Live Angry-Buyer Interceptor & Myerson Checkout Converter."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from pain_poacher_gtm_engine import (
    DEFAULT_COMPETITOR_PLAYBOOKS,
    build_counter_offer_packet,
    fetch_github_pain_issues,
    fetch_hn_pain_hits,
)

CREEM_LINKS_BY_SLUG: dict[str, dict[str, str]] = {
    "irongate-cleanroom": {
        "starter_pro": "https://www.creem.io/product/prod_5YTmBS1AJVStf0nTYjKaP2",
        "growth_insured": "https://www.creem.io/product/prod_4TXd1wGn4p1yOlHy9YEfqe",
        "enterprise_sovereign": "https://www.creem.io/product/prod_3eyoWKwE8jQm6LHceGFjKn",
    },
    "bazaar-poach-suite": {
        "starter_pro": "https://www.creem.io/product/prod_78iwVZ0B5ygYFnKJ4YLVy6",
        "growth_insured": "https://www.creem.io/product/prod_1RSlPWlFoJERYZh34pVYRh",
        "enterprise_sovereign": "https://www.creem.io/product/prod_1P0CEbPtMLCevQ4mty4XR9",
    },
    "bazaar-seo-zero-ram": {
        "starter_pro": "https://www.creem.io/product/prod_5YTmBS1AJVStf0nTYjKaP2",
        "growth_insured": "https://www.creem.io/product/prod_4TXd1wGn4p1yOlHy9YEfqe",
        "enterprise_sovereign": "https://www.creem.io/product/prod_3eyoWKwE8jQm6LHceGFjKn",
    },
    "bazaar-people-outcome": {
        "starter_pro": "https://www.creem.io/product/prod_78iwVZ0B5ygYFnKJ4YLVy6",
        "growth_insured": "https://www.creem.io/product/prod_1RSlPWlFoJERYZh34pVYRh",
        "enterprise_sovereign": "https://www.creem.io/product/prod_1P0CEbPtMLCevQ4mty4XR9",
    },
    "sovereign-dd2vm": {
        "starter_pro": "https://www.creem.io/product/prod_dSJzhskuczwmXFNUQrBcj",
        "growth_insured": "https://www.creem.io/product/prod_6A983quhQWiEb8d2R163H0",
        "enterprise_sovereign": "https://www.creem.io/product/prod_N8uVpvCs1AFkXfw2rWkeZ",
    },
}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    inc_query = str(req.get("incumbent") or "Arcade.dev").strip()
    pb = next(
        (p for p in DEFAULT_COMPETITOR_PLAYBOOKS if inc_query.lower() in str(p["incumbent"]).lower() or str(p["replacement_slug"]) == inc_query.lower()),
        None,
    )
    if pb is None:
        pb = {
            "incumbent": inc_query,
            "search_terms": (inc_query,),
            "incumbent_monthly_cents": max(2500, int(req.get("incumbent_monthly_cents") or 9900)),
            "replacement_slug": "bazaar-poach-suite",
            "replacement_name": str(req.get("replacement_name") or f"{inc_query} Cleanroom Verified-Only Alternative"),
            "replacement_url": "https://bazaar.fastmesh.dev/tools",
            "unit_cogs_cents": max(50, int(req.get("unit_cogs_cents") or 200)),
            "wedge": str(req.get("wedge") or "$0 billed on empty/failed proofs; ArchiveCache 90% discount on repeat hits"),
        }

    terms = list(pb.get("search_terms") or (pb["incumbent"],))
    sigs: list[dict[str, Any]] = []
    sigs.extend(fetch_hn_pain_hits(str(terms[0]), hits_per_page=8))
    if bool(req.get("include_github", True)):
        sigs.extend(fetch_github_pain_issues(str(terms[0]), per_page=5, token=str(req.get("github_token") or "")))

    if not sigs and not bool(req.get("allow_menu_only", False)):
        return {
            "ok": False,
            "card_id": "cash_mouth_pain_poach_converter",
            "incumbent": pb["incumbent"],
            "error": "no_live_pain_signals_found",
            "billing": {"verified_only": True, "charged": False},
        }

    creem_map = CREEM_LINKS_BY_SLUG.get(str(pb["replacement_slug"]), CREEM_LINKS_BY_SLUG["bazaar-poach-suite"])
    packet = build_counter_offer_packet(pb, sigs, creem_checkout_urls=creem_map)
    out = {
        "ok": True,
        "card_id": "cash_mouth_pain_poach_converter",
        "incumbent": pb["incumbent"],
        "signals_count": len(sigs),
        "counter_offer_packet": packet,
        "billing": {"verified_only": True, "zero_charge_on_fail": True},
    }
    raw_canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(raw_canon).hexdigest()
    return out
