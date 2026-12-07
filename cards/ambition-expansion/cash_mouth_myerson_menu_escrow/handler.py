"""Stateless Causal Hand: Myerson 3-Tier Menu & Exact-Fraction Waterfall Compiler."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from escrow_waterfall_clearinghouse import (
    DEFAULT_REVENUE_WATERFALL,
    WaterfallRecipient,
    allocate_exact_waterfall,
)
from myerson_pricing_engine import synthesize_myerson_menu


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    product_name = str(req.get("product_name") or "IronGate Cleanroom").strip()
    incumbent_name = str(req.get("incumbent_name") or "Arcade.dev").strip()
    try:
        incumbent_cents = int(req.get("incumbent_monthly_cents") or 2500)
        cogs_cents = int(req.get("unit_cogs_cents") or 150)
        gross_micros = int(req.get("gross_micros") or max(100, incumbent_cents) * 10_000)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "card_id": "cash_mouth_myerson_menu_escrow", "error": f"invalid_integer_input: {exc}"}

    if incumbent_cents <= 0 or cogs_cents < 0 or gross_micros <= 0:
        return {"ok": False, "card_id": "cash_mouth_myerson_menu_escrow", "error": "inputs must be strictly positive"}

    rail = str(req.get("rail") or "creem").strip().lower()
    segments = req.get("segments") if isinstance(req.get("segments"), list) else None
    menu = synthesize_myerson_menu(
        product_name=product_name,
        incumbent_name=incumbent_name,
        incumbent_monthly_cents=incumbent_cents,
        unit_cogs_cents=cogs_cents,
        segments=segments,
        rail=rail,
    )

    custom_wf = req.get("waterfall")
    if isinstance(custom_wf, list) and custom_wf:
        try:
            recipients = [
                WaterfallRecipient(
                    recipient_id=str(item["recipient_id"]),
                    role=str(item.get("role") or "custom"),
                    bps=int(item["bps"]),
                    wallet_or_card=str(item.get("wallet_or_card") or ""),
                )
                for item in custom_wf
                if isinstance(item, dict)
            ]
            alloc = allocate_exact_waterfall(gross_micros, recipients)
        except Exception as exc:
            return {"ok": False, "card_id": "cash_mouth_myerson_menu_escrow", "error": f"invalid_waterfall: {exc}"}
    else:
        alloc = allocate_exact_waterfall(gross_micros, DEFAULT_REVENUE_WATERFALL)

    out = {
        "ok": bool(menu.get("ok")),
        "card_id": "cash_mouth_myerson_menu_escrow",
        "product_name": product_name,
        "incumbent_name": incumbent_name,
        "myerson_menu": menu,
        "waterfall_allocation": alloc,
        "conservation_verified": sum(a["amount_micros"] for a in alloc) == gross_micros,
        "settlement_rails": {
            "bazaar_wallet_url": "https://bazaar.fastmesh.dev/wallet",
            "creem_tiers": {
                "starter_19": "https://www.creem.io/product/prod_5YTmBS1AJVStf0nTYjKaP2",
                "pro_79": "https://www.creem.io/product/prod_4TXd1wGn4p1yOlHy9YEfqe",
                "scale_249": "https://www.creem.io/product/prod_3eyoWKwE8jQm6LHceGFjKn",
            },
            "x402_network": "eip155:8453",
            "x402_pay_to": "0x3A12566500467fa34987BB54791E450680Aa4d7B",
        },
        "billing": {"verified_only": True, "zero_charge_on_fail": True},
    }
    raw_canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(raw_canon).hexdigest()
    return out
