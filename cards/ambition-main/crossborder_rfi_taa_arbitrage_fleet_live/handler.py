"""Stateless Causal Hand (`L2_sovereign_organism`): crossborder_rfi_taa_arbitrage_fleet_live ($0.50)."""

from __future__ import annotations

from fractions import Fraction
from pathlib import Path
import re
import sys
from typing import Any

_CARD_DIR = Path(__file__).resolve().parent
if str(_CARD_DIR) not in sys.path:
    sys.path.insert(0, str(_CARD_DIR))

from _core_tariff import (  # noqa: E402
    TAA_DESIGNATED_ISO2,
    fetch_sam_and_ted,
    sha256_obj,
    to_fraction,
    utc_now,
)

CARD_ID = "crossborder_rfi_taa_arbitrage_fleet_live"
HAND_ID = "h_crossborder_rfi_taa_arbitrage_v1"
PRICE_MICROS = 500000
USED_CARDS = [
    "us_govcon_renewal_cliff_and_pricing_intel",
    "sg_un_comtrade_wits_hs_tariff_trade_flow",
    "gleif_iso17442_lei_graph_quark_live",
]
_ISO2_RE = re.compile(r"^[A-Z]{2}$")


def _fail(reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": reason,
        "billing": {"billable": False, "charged_micros": 0, "policy": "verified_only_fail_closed"},
    }


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    query = str(req.get("query") or "").strip()
    if len(query) < 2 or len(query) > 120 or query.lower() in ("invalid", "none", "null"):
        return _fail("invalid_query")

    origin = str(req.get("proposed_origin_iso2") or "MX").strip().upper()
    if not _ISO2_RE.match(origin):
        return _fail(f"invalid_iso2_origin:{origin}")

    subst_trans = bool(req.get("substantial_transformation_verified", True))
    taa_designated = origin in TAA_DESIGNATED_ISO2
    taa_violations: list[str] = []
    if not taa_designated:
        taa_violations.append("FAR_25_4_NON_TAA_DESIGNATED_ORIGIN")
    if not subst_trans:
        taa_violations.append("FAR_25_001_NO_SUBSTANTIAL_TRANSFORMATION")
    taa_verified = len(taa_violations) == 0

    try:
        bench = to_fraction(req.get("incumbent_benchmark_unit_usd", 1000))
        cost = to_fraction(req.get("our_landed_taa_unit_usd", 520))
    except Exception as exc:
        return _fail(f"invalid_unit_economics:{exc}")
    if bench <= 0 or cost <= 0:
        return _fail("non_positive_pricing")

    live = fetch_sam_and_ted(query)
    if not live.get("ok"):
        return _fail("upstream_sam_and_ted_unavailable")

    optimal_bid = min(bench * Fraction(88, 100), max(cost * Fraction(118, 100), bench * Fraction(82, 100)))
    unit_margin = optimal_bid - cost
    spread_pct = ((bench - optimal_bid) / bench) * 100

    ranked: list[dict[str, Any]] = []
    for o in live["opportunities"]:
        is_rfi = bool(o.get("is_rfi_capture"))
        spec_brief = ""
        if is_rfi:
            spec_brief = (
                f"RFI_SPEC_CAPTURE({o['notice_id']}): Propose TAA-compliant {origin} modular assembly "
                f"(48 CFR 25.4) collapsing incumbent price floor by {float(round(spread_pct, 1))}%."
            )
        ranked.append({
            **o,
            "taa_compliant_under_origin": taa_verified,
            "optimal_bid_usd": float(round(optimal_bid, 2)),
            "projected_unit_margin_usd": float(round(unit_margin, 2)),
            "cost_collapse_vs_incumbent_pct": float(round(spread_pct, 2)),
            "rfi_spec_capture_brief": spec_brief,
        })

    ranked.sort(key=lambda x: (not x["is_rfi_capture"], x["source"] != "SAM_GOV"))
    out = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "query": query,
        "proposed_origin_iso2": origin,
        "taa_designated": taa_designated,
        "taa_verified": taa_verified,
        "taa_violations": taa_violations,
        "opportunities_analyzed": len(ranked),
        "rfi_spec_capture_count": sum(1 for r in ranked if r["is_rfi_capture"]),
        "ranked_opportunities": ranked,
        "loper_bright_alerts": live.get("loper_bright_alerts", []),
        "citations": ["48 CFR Subpart 25.4 (FAR TAA)", "FAR Part 10 (Sources Sought / RFI)", "EU TED v3"],
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "generated_at_utc": utc_now(),
    }
    out["proof_sha256"] = sha256_obj(out)
    return out
