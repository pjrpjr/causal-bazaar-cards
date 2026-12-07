"""Stateless Causal Hand (`L2_sovereign_organism` v2.0): crossborder_rfi_taa_arbitrage_fleet_live ($0.50)."""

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
    parse_optional_fraction,
    sha256_obj,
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

    # Zero synthetic pricing defaults: only compute FAR-15 bid cliff when caller supplies real quotes
    raw_bench = req.get("incumbent_benchmark_unit_usd")
    raw_cost = req.get("our_landed_taa_unit_usd")
    bench = parse_optional_fraction(raw_bench)
    cost = parse_optional_fraction(raw_cost)
    if (raw_bench is not None and bench is None) or (raw_cost is not None and cost is None):
        return _fail("invalid_unit_economics")
    if (bench is not None and bench <= 0) or (cost is not None and cost <= 0):
        return _fail("non_positive_pricing")

    live = fetch_sam_and_ted(query)
    if not live.get("ok"):
        return _fail("upstream_sam_and_ted_unavailable")

    optimal_bid: float | None = None
    unit_margin: float | None = None
    spread_pct: float | None = None
    pricing_status = "requires_caller_bom_and_incumbent_quote"
    if bench is not None and cost is not None:
        min_bid = cost * Fraction(118, 100)
        max_bid = bench * Fraction(88, 100)
        if min_bid <= max_bid:
            optimal_bid = float(round(max_bid, 2))
            unit_margin = float(round(max_bid - cost, 2))
            spread_pct = float(round(((bench - max_bid) / bench) * 100, 2))
            pricing_status = "far15_bid_cliff_solved"
        else:
            pricing_status = "unsat_margin_floor_exceeds_incumbent_cliff"

    ranked: list[dict[str, Any]] = []
    for o in live["opportunities"]:
        is_rfi = bool(o.get("is_rfi_capture"))
        spec_brief = ""
        if is_rfi:
            spread_txt = f"collapsing incumbent benchmark by {spread_pct:.1f}%" if spread_pct is not None else "pending caller BOM/quote calibration"
            spec_brief = (
                f"RFI_SPEC_CAPTURE({o['notice_id']}): Propose TAA-compliant {origin} modular assembly "
                f"(48 CFR 25.4) ({spread_txt})."
            )
        ranked.append({
            **o,
            "taa_compliant_under_origin": taa_verified,
            "incumbent_benchmark_unit_usd": float(round(bench, 2)) if bench is not None else None,
            "our_landed_taa_unit_usd": float(round(cost, 2)) if cost is not None else None,
            "optimal_bid_usd": optimal_bid,
            "projected_unit_margin_usd": unit_margin,
            "cost_collapse_vs_incumbent_pct": spread_pct,
            "pricing_status": pricing_status,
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
        "citations": ["48 CFR Subpart 25.4 (FAR TAA)", "FAR Part 10 (Sources Sought / RFI)", "USASpending API v2", "EU TED v3"],
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "generated_at_utc": utc_now(),
    }
    out["proof_sha256"] = sha256_obj(out)
    return out
