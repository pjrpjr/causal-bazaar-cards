"""Stateless Causal Hand (`L2_sovereign_organism` v2.1.1): crossborder_rfi_taa_arbitrage_fleet_live ($0.50)."""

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
    FTA_ZERO_RATES,
    TAA_DESIGNATED_ISO2,
    compute_ch99_rate_for_hub,
    fetch_sam_and_ted,
    fetch_usitc,
    normalize_hts,
    parse_optional_fraction,
    sha256_obj,
    solve_hts_rate_frontier,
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

    # Optional live USITC HTS + Chapter 99 U.S. Notes tariff comparison when hts_code is supplied
    hts_raw = str(req.get("hts_code") or "").strip()
    hts_ch99_profile: dict[str, Any] | None = None
    if hts_raw:
        if len(normalize_hts(hts_raw)) < 6:
            return _fail(f"invalid_hts_code:{hts_raw}")
        hubs_arg = tuple(dict.fromkeys([origin, "CN", "MX", "CA", "SG", "KR", "PL", "VN", "GB", "JP", "TW"]))
        usitc = fetch_usitc(hts_raw, candidate_hubs=hubs_arg)
        if not usitc.get("ok"):
            return _fail(f"usitc_unavailable:{usitc.get('error')}")
        frontier = solve_hts_rate_frontier(usitc)
        all_routes = frontier.get("all_routes") or []
        cn_route = next((r for r in all_routes if r.get("assembly_hub") == "CN"), None)
        origin_eval = next((r for r in all_routes if r.get("assembly_hub") == origin), None)
        if origin_eval is None:
            primary = usitc.get("primary_row") or {}
            mfn_pct = primary.get("general_mfn_pct")
            mfn = Fraction(str(mfn_pct)) / 100 if mfn_pct is not None else Fraction(0)
            special_set = set(primary.get("special_fta_iso2") or [])
            if mfn == 0:
                base_hub = Fraction(0)
                prog_lbl = FTA_ZERO_RATES.get(origin, "MFN_FREE")
            elif origin in FTA_ZERO_RATES and origin in special_set:
                base_hub = Fraction(0)
                prog_lbl = FTA_ZERO_RATES[origin]
            else:
                base_hub = mfn
                prog_lbl = f"{FTA_ZERO_RATES[origin]}_NOT_LISTED_FREE_IN_USITC_SPECIAL" if origin in FTA_ZERO_RATES else "MFN_DEFAULT"
            hub_ch99, tags = compute_ch99_rate_for_hub(usitc.get("ch99_rows") or [], base_hub, origin)
            eff = base_hub + hub_ch99
            cn_eff_pct = cn_route.get("effective_rate_pct") if cn_route else float(round((mfn + hub_ch99) * 100, 4))
            cn_eff = Fraction(str(cn_eff_pct)) / 100
            origin_eval = {
                "assembly_hub": origin,
                "program": prog_lbl,
                "effective_rate_pct": float(round(eff * 100, 4)),
                "applied_ch99_rate_pct": float(round(hub_ch99 * 100, 4)),
                "applied_ch99_headings": tags,
                "rate_reduction_vs_observed_baseline_bps": float(round((cn_eff - eff) * 10000, 2)),
                "taa_compliant": origin in TAA_DESIGNATED_ISO2,
                "listed_free_in_usitc_special": origin in special_set,
            }
        best_route = frontier.get("best_lawful_route") or {}
        hts_ch99_profile = {
            "resolved_hts8": usitc.get("resolved_hts8"),
            "usitc_ch99_notes_status": usitc.get("ch99_notes_status"),
            "ch99_release_name": frontier.get("ch99_release_name"),
            "ch99_release_date": frontier.get("ch99_release_date"),
            "live_general_mfn_rate_pct": frontier.get("live_general_mfn_rate_pct"),
            "live_observed_ch99_add_rate_pct": frontier.get("live_observed_ch99_add_rate_pct"),
            "observed_cn_baseline_effective_rate_pct": cn_route.get("effective_rate_pct") if cn_route else None,
            "proposed_origin_evaluation": origin_eval,
            "best_lawful_route": best_route,
            "rate_reduction_vs_observed_baseline_bps": origin_eval.get("rate_reduction_vs_observed_baseline_bps"),
            "ch99_exclusion_notices": frontier.get("ch99_exclusion_notices", []),
            "ch99_conditional_notices": frontier.get("ch99_conditional_notices", []),
            "usitc_ch99_rows": (usitc.get("ch99_rows") or [])[:8],
        }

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
        "hts_ch99_duty_profile": hts_ch99_profile,
        "loper_bright_alerts": live.get("loper_bright_alerts", []),
        "citations": [
            "48 CFR Subpart 25.4 (FAR TAA)",
            "FAR Part 10 (Sources Sought / RFI)",
            "USITC HTSUS Chapter 99 Subchapter III U.S. Notes",
            "USASpending API v2",
            "EU TED v3",
        ],
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "generated_at_utc": utc_now(),
    }
    out["proof_sha256"] = sha256_obj(out)
    return out
