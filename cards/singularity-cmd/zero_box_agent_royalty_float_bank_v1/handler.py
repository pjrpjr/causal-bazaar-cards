"""Stateless Causal Hand (`L1_meta_routed`): Base Aave V3 Float Yield & Exact-Fraction Royalty/Factoring."""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
from typing import Any, Callable
import urllib.request

CARD_ID = "zero_box_agent_royalty_float_bank_v1"
HAND_ID = "h_zero_box_royalty_bank_v1"
PRICE_MICROS = 150000

BASE_RPC_URLS = ("https://base-rpc.publicnode.com", "https://mainnet.base.org")
BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
AAVE_V3_BASE_POOL = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
RAY = 10**27
USER_AGENT = "CausalBazaar-RoyaltyFloatBank/1.0"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pad32_addr(addr: str) -> str:
    return addr.lower().removeprefix("0x").rjust(64, "0")


def _default_rpc_call(rpc_url: str, payload: dict[str, Any], timeout_s: int = 10) -> tuple[int, bytes]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(262_144)


def _fail_closed(error: str, detail: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": error,
        "billing": {"billable": False, "charge_micros": 0, "verified_only": True},
    }
    if detail:
        out["detail"] = detail
    return out


def _decode_aave_liquidity_rate(raw_hex: str) -> dict[str, Any]:
    clean = str(raw_hex or "").removeprefix("0x")
    words = [clean[i : i + 64] for i in range(0, len(clean), 64)]
    if len(words) < 3:
        raise RuntimeError(f"unexpected_getReserveData_len:{len(words)}")
    liq_ray = int(words[2], 16)
    apr = float(Fraction(liq_ray, RAY))
    apy = ((1.0 + apr / 365.0) ** 365) - 1.0
    return {
        "liquidity_rate_ray": str(liq_ray),
        "supply_apr_pct": round(apr * 100.0, 4),
        "supply_apy_pct": round(apy * 100.0, 4),
    }


def _query_live_aave_usdc(rpc_caller: Callable[..., tuple[int, bytes]], float_usd: Fraction) -> dict[str, Any]:
    call_data = "0x35ea6a75" + _pad32_addr(BASE_USDC_CONTRACT)
    rpc_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{"to": AAVE_V3_BASE_POOL, "data": call_data}, "latest"],
    }
    last_err = ""
    for rpc_url in BASE_RPC_URLS:
        try:
            st, raw = rpc_caller(rpc_url, rpc_payload, timeout_s=10)
            if not (200 <= st < 300) or not raw:
                last_err = f"http_{st}"
                continue
            j = json.loads(raw.decode("utf-8"))
            res_hex = j.get("result")
            if not res_hex:
                last_err = str(j.get("error") or "empty_result")
                continue
            decoded = _decode_aave_liquidity_rate(str(res_hex))
            apy_pct = decoded["supply_apy_pct"]
            daily_yield = float(float_usd) * (apy_pct / 100.0) / 365.0
            return {
                "rpc_url": rpc_url,
                "pool_address": AAVE_V3_BASE_POOL,
                "asset_address": BASE_USDC_CONTRACT,
                **decoded,
                "projected_daily_float_yield_usd": round(daily_yield, 6),
                "projected_annual_float_yield_usd": round(daily_yield * 365.0, 2),
                "rpc_response_sha256": hashlib.sha256(raw).hexdigest(),
            }
        except Exception as exc:
            last_err = str(exc)
    raise RuntimeError(f"base_aave_v3_rpc_failed:{last_err}")


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    if any(k in req for k in ("url", "target_url", "rpc_url", "endpoint")):
        return _fail_closed("ssrf_arbitrary_url_rejected", "Fixed Base Mainnet RPCs only")

    try:
        gross = Fraction(str(req.get("gross_revenue_usd") if req.get("gross_revenue_usd") is not None else "10000"))
        advance = Fraction(str(req.get("outstanding_advance_usd") if req.get("outstanding_advance_usd") is not None else "2500"))
        face = Fraction(str(req.get("receivable_face_usd") if req.get("receivable_face_usd") is not None else "100000"))
        discount_pct = Fraction(str(req.get("discount_pct") if req.get("discount_pct") is not None else "48"))
        recovery_days = int(req.get("recovery_days") if req.get("recovery_days") is not None else 45)
    except Exception as exc:
        return _fail_closed("invalid_numeric_parameters", str(exc))

    if gross <= 0 or advance < 0 or face <= 0 or not (0 < discount_pct < 100) or recovery_days <= 0:
        return _fail_closed(
            "out_of_range_parameters",
            "Require gross_revenue_usd > 0, outstanding_advance_usd >= 0, receivable_face_usd > 0, 0 < discount_pct < 100, recovery_days > 0",
        )

    is_funded = bool(req.get("is_funded", advance > 0))
    royalty_bps = int(req.get("royalty_bps")) if req.get("royalty_bps") is not None else (5000 if is_funded else 3000)
    if not (0 <= royalty_bps <= 10_000):
        return _fail_closed("invalid_royalty_bps", "royalty_bps must be within 0..10000")

    context = dict(ctx or {})
    rpc_caller = context.get("rpc_call") if callable(context.get("rpc_call")) else _default_rpc_call

    try:
        aave_live = _query_live_aave_usdc(rpc_caller, gross)
    except Exception as exc:
        return _fail_closed("live_chain_query_failed", str(exc))

    # Exact-Fraction 10,000-bps conservation waterfall
    principal_repaid = min(gross, advance)
    residual = gross - principal_repaid
    bank_royalty = (residual * Fraction(royalty_bps, 10_000))
    creator_payout = residual - bank_royalty
    conservation_ok = (principal_repaid + bank_royalty + creator_payout) == gross

    # Deterministic receivable factoring math
    buyout = face * (discount_pct / Fraction(100))
    spread = face - buyout
    turnover_x = Fraction(365, recovery_days)
    simple_apr_pct = (spread / buyout) * turnover_x * Fraction(100)

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "computed_at_utc": _utc_now(),
        "aave_v3_base_usdc": aave_live,
        "waterfall_settlement": {
            "gross_revenue_usd": round(float(gross), 4),
            "royalty_bps": royalty_bps,
            "principal_repaid_usd": round(float(principal_repaid), 4),
            "bank_royalty_usd": round(float(bank_royalty), 4),
            "creator_payout_usd": round(float(creator_payout), 4),
            "exact_conservation_holds": conservation_ok,
        },
        "factoring_buyout": {
            "receivable_face_usd": round(float(face), 2),
            "buyout_pct": round(float(discount_pct), 2),
            "buyout_price_usd": round(float(buyout), 2),
            "net_spread_usd": round(float(spread), 2),
            "recovery_days": recovery_days,
            "annualized_turnover_x": round(float(turnover_x), 2),
            "implied_simple_apr_pct": round(float(simple_apr_pct), 2),
        },
        "billing": {"billable": True, "price_micros": PRICE_MICROS, "verified_only": True},
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(canon).hexdigest()
    return out
