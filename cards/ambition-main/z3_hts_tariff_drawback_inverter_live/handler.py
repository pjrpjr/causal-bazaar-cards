"""Stateless Causal Hand (`L2_sovereign_organism` v2.1.0): z3_hts_tariff_drawback_inverter_live ($0.25)."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

_CARD_DIR = Path(__file__).resolve().parent
if str(_CARD_DIR) not in sys.path:
    sys.path.insert(0, str(_CARD_DIR))

from _core_tariff import (  # noqa: E402
    fetch_sec_filers,
    fetch_usitc,
    invert_origin_and_ftz,
    normalize_hts,
    sha256_obj,
    solve_hts_drawback_frontier,
    solve_hts_rate_frontier,
    to_fraction,
    utc_now,
    verify_drawback_pairs,
)

CARD_ID = "z3_hts_tariff_drawback_inverter_live"
HAND_ID = "h_z3_hts_tariff_drawback_inverter_v1"
PRICE_MICROS = 250000
USED_CARDS = [
    "sg_un_comtrade_wits_hs_tariff_trade_flow",
    "sg_crossborder_hs_tariff_dual_use_customs_arbitrage",
    "verifiable_savings_x402_invoice_molecule",
    "multi_tsa_rfc3161_failover_molecule",
]
ALLOWED_MODES = frozenset({"xray", "drawback", "origin_invert"})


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
    mode = str(req.get("mode") or "xray").strip().lower()
    if mode not in ALLOWED_MODES:
        return _fail(f"invalid_mode:{mode}")

    if mode == "drawback":
        imps = req.get("imports") or []
        exps = req.get("exports") or []
        if not imps or not exps:
            return _fail("missing_imports_or_exports")
        try:
            s1 = verify_drawback_pairs(imps, exps, int(req.get("contingency_fee_bps", 2500)))
        except Exception as exc:
            return _fail(f"invalid_drawback_payload:{exc}")
        hts8 = normalize_hts(str(imps[0].get("hts_code") or ""))[:8]
        out: dict[str, Any] = {
            "ok": True,
            "card_id": CARD_ID,
            "hand_id": HAND_ID,
            "mode": mode,
            "resolved_hts8": hts8,
            "usitc_hts_rows": [],
            "sec_edgar_filers": [],
            "stage1_drawback": s1,
            "stage2_origin_inversion": {},
            "citations": ["19 U.S.C. § 1313(j)(2)", "19 CFR §§ 190.3, 190.32, 190.33, 190.82"],
            "used_cards": USED_CARDS,
            "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
            "generated_at_utc": utc_now(),
        }
        out["proof_sha256"] = sha256_obj(out)
        return out

    if mode == "origin_invert":
        hts_raw = str(req.get("finished_hts_code") or "").strip()
        comps = req.get("components") or []
        if len(normalize_hts(hts_raw)) < 6 or not comps or not req.get("total_retail_or_b2b_price_usd"):
            return _fail("invalid_origin_invert_inputs")
        try:
            s2 = invert_origin_and_ftz(
                finished_hts=hts_raw,
                finished_mfn_rate=to_fraction(req.get("finished_mfn_rate", "0%")),
                finished_sec301_rate=to_fraction(req.get("finished_sec301_rate_if_cn", "25%")),
                total_price=to_fraction(req["total_retail_or_b2b_price_usd"]),
                components=comps,
                local_kwh=int(req.get("local_substance_kwh_monthly", 6000)),
                local_ftes=int(req.get("local_substance_ftes", 10)),
                standalone_hw=bool(req.get("hardware_standalone_base_utility", True)),
                optional_ai=bool(req.get("post_import_ai_optional", True)),
                not_cond_sale=bool(req.get("software_not_condition_of_sale", True)),
                ai_value=to_fraction(req.get("post_import_intelligence_value_usd", 0)),
            )
        except Exception as exc:
            return _fail(f"invalid_bom_math:{exc}")
        out = {
            "ok": True,
            "card_id": CARD_ID,
            "hand_id": HAND_ID,
            "mode": mode,
            "resolved_hts8": normalize_hts(hts_raw)[:8],
            "usitc_hts_rows": [],
            "sec_edgar_filers": [],
            "stage1_drawback": {},
            "stage2_origin_inversion": s2,
            "citations": ["19 CFR § 146.65 (US FTZ)", "19 CFR Part 182 (USMCA)", "WTO Customs Valuation Art. 8(1)(c)"],
            "used_cards": USED_CARDS,
            "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
            "generated_at_utc": utc_now(),
        }
        out["proof_sha256"] = sha256_obj(out)
        return out

    # mode == "xray": live USITC HTS/Ch.99 + SEC EDGAR XBRL + real statutory frontiers (ZERO synthetic lots/BOMs)
    q = str(req.get("hts_or_keyword") or "").strip()
    if len(q) < 2 or len(q) > 100 or q.lower() in ("invalid", "none", "null"):
        return _fail("invalid_hts_or_keyword")

    usitc = fetch_usitc(q)
    if not usitc.get("ok"):
        return _fail(f"usitc_unavailable:{usitc.get('error')}")
    rows = usitc["rows"]
    resolved_hts = usitc.get("resolved_hts8")
    if not resolved_hts:
        for r in rows:
            d = r.get("hts_digits") or ""
            if len(d) >= 8:
                resolved_hts = d[:8]
                break
    if not resolved_hts:
        return _fail("no_8digit_hts_match")

    sec = fetch_sec_filers(str(req.get("sec_query") or '"Section 301" "tariff" "China"'), limit=4)

    # Use real caller lots/BOM if supplied; otherwise compute live USITC statutory frontiers with None USD
    if req.get("imports") and req.get("exports"):
        s1 = verify_drawback_pairs(req["imports"], req["exports"], int(req.get("contingency_fee_bps", 2500)))
    else:
        s1 = solve_hts_drawback_frontier(usitc)

    if isinstance(req.get("origin_scenario"), dict) and req["origin_scenario"].get("components"):
        sc = req["origin_scenario"]
        primary = usitc.get("primary_row") or {}
        s2 = invert_origin_and_ftz(
            finished_hts=str(sc.get("finished_hts_code") or resolved_hts),
            finished_mfn_rate=to_fraction(sc.get("finished_mfn_rate", f"{primary.get('general_mfn_pct') or 0}%")),
            finished_sec301_rate=to_fraction(sc.get("finished_sec301_rate_if_cn", "25%")),
            total_price=to_fraction(sc["total_retail_or_b2b_price_usd"]),
            components=sc["components"],
            local_kwh=int(sc.get("local_substance_kwh_monthly", 6000)),
            local_ftes=int(sc.get("local_substance_ftes", 10)),
            standalone_hw=bool(sc.get("hardware_standalone_base_utility", True)),
            optional_ai=bool(sc.get("post_import_ai_optional", True)),
            not_cond_sale=bool(sc.get("software_not_condition_of_sale", True)),
            ai_value=to_fraction(sc.get("post_import_intelligence_value_usd", 0)),
            usitc_special_fta_iso2=frozenset(primary.get("special_fta_iso2") or ()),
        )
    else:
        s2 = solve_hts_rate_frontier(usitc)

    out = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "mode": mode,
        "query": q,
        "resolved_hts8": resolved_hts,
        "usitc_hts_rows": rows[:4],
        "usitc_ch99_rows": (usitc.get("ch99_rows") or [])[:8],
        "usitc_ch99_notes_status": usitc.get("ch99_notes_status"),
        "usitc_raw_sha256": usitc.get("raw_sha256"),
        "sec_edgar_filers": sec.get("filers", []),
        "stage1_drawback": s1,
        "stage2_origin_inversion": s2,
        "citations": [
            "19 U.S.C. § 1313(j)(2) & 19 CFR §§ 190.3, 190.32, 190.33",
            "19 CFR § 146.65 (US FTZ) & 19 CFR Part 182 (USMCA)",
            "WTO Customs Valuation Agreement Art. 8(1)(c)",
        ],
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "generated_at_utc": utc_now(),
    }
    out["proof_sha256"] = sha256_obj(out)
    return out
