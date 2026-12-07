"""L1 Meta-Routed Molecule: Super-40 4-Tier Waterfall Cost & Margin Planner."""

from __future__ import annotations

import hashlib
import json
from typing import Any

DEFAULT_REPEAT_CACHE_RATIO = 0.10
DEFAULT_MIN_MARGIN_RATIO = 0.30


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def plan_waterfall_route(
    *,
    job_id: str,
    required_inputs: list[str],
    inputs: dict[str, Any],
    price_micros: int,
    max_cost_micros: int,
    byok_provider: str = "",
    cache_hit: bool = False,
    free_tier_available: bool = True,
    wholesale_id: str = "",
    wholesale_cost_micros: int = 0,
    min_margin_ratio: float = DEFAULT_MIN_MARGIN_RATIO,
    repeat_ratio: float = DEFAULT_REPEAT_CACHE_RATIO,
    waterfall: bool = True,
) -> dict[str, Any]:
    clean_job = (job_id or "").strip().lower()
    if not clean_job:
        return {"ok": False, "status_code": 422, "error": "MISSING_JOB_ID", "charged_micros": 0}

    missing = [k for k in required_inputs if inputs.get(k) in (None, "", [], {})]
    if missing:
        out = {
            "ok": False,
            "status_code": 422,
            "error": "MISSING_REQUIRED_INPUTS",
            "missing": missing,
            "selected_tier": "UNBILLED_422",
            "charged_micros": 0,
            "upstream_cost_micros": 0,
            "margin_pct": 0.0,
            "billable": False,
        }
        out["receipt_sha256"] = _sha256_canonical(out)
        return out

    base_price = max(0, int(price_micros))
    budget_cap = max(0, int(max_cost_micros))
    is_byok = bool((byok_provider or "").strip())
    cache_price = max(1000, int(base_price * repeat_ratio)) if base_price > 0 else 0

    if not is_byok and budget_cap > 0 and base_price > budget_cap and not (cache_hit and cache_price <= budget_cap):
        out = {
            "ok": False,
            "status_code": 402,
            "error": "EXCEEDS_MAX_COST_MICROS",
            "job_id": clean_job,
            "selected_tier": "BUDGET_GUARD_402",
            "price_micros": base_price,
            "max_cost_micros": budget_cap,
            "charged_micros": 0,
            "upstream_cost_micros": 0,
            "margin_pct": 0.0,
            "billable": False,
        }
        out["receipt_sha256"] = _sha256_canonical(out)
        return out

    cache_key = _sha256_canonical({"job_id": clean_job, "inputs": inputs})

    if is_byok:
        selected_tier = "BYOK"
        charged = 0
        upstream_cost = 0
        rationale = f"BYOK provider '{byok_provider.strip()}' bypasses platform toll ($0)."
    elif cache_hit:
        selected_tier = "ARCHIVE_CACHE"
        charged = cache_price
        upstream_cost = 0
        rationale = "Verified ArchiveCache repeat hit (10% repeat price, $0 upstream COGS)."
    elif free_tier_available:
        selected_tier = "FREE_SWALLOW_TIER"
        charged = base_price
        upstream_cost = 0
        rationale = "Served via $0-COGS public/free-tier connector."
    elif waterfall and wholesale_id.strip():
        max_allowed_cogs = int(base_price * (1.0 - float(min_margin_ratio)))
        wcost = max(0, int(wholesale_cost_micros))
        if wcost <= max_allowed_cogs and (budget_cap == 0 or base_price <= budget_cap):
            selected_tier = "WHOLESALE_FALLBACK"
            charged = base_price
            upstream_cost = wcost
            rationale = f"Routed to wholesale '{wholesale_id.strip()}' within >= {int(min_margin_ratio * 100)}% margin breaker."
        else:
            out = {
                "ok": False,
                "status_code": 502,
                "error": "MARGIN_CIRCUIT_BREAKER_TRIPPED",
                "job_id": clean_job,
                "selected_tier": "UNBILLED_CIRCUIT_BREAK",
                "wholesale_id": wholesale_id.strip(),
                "wholesale_cost_micros": wcost,
                "max_allowed_cogs_micros": max_allowed_cogs,
                "charged_micros": 0,
                "upstream_cost_micros": 0,
                "margin_pct": 0.0,
                "billable": False,
            }
            out["receipt_sha256"] = _sha256_canonical(out)
            return out
    else:
        out = {
            "ok": False,
            "status_code": 502,
            "error": "NO_VIABLE_ROUTE",
            "job_id": clean_job,
            "selected_tier": "UNBILLED_MISS",
            "charged_micros": 0,
            "upstream_cost_micros": 0,
            "margin_pct": 0.0,
            "billable": False,
        }
        out["receipt_sha256"] = _sha256_canonical(out)
        return out

    margin_pct = round(((charged - upstream_cost) / charged) * 100.0, 2) if charged > 0 else 0.0
    out = {
        "ok": True,
        "status_code": 200,
        "job_id": clean_job,
        "selected_tier": selected_tier,
        "cache_key": cache_key,
        "charged_micros": charged,
        "upstream_cost_micros": upstream_cost,
        "net_margin_micros": charged - upstream_cost,
        "margin_pct": margin_pct,
        "rationale": rationale,
        "billable": True,
    }
    out["receipt_sha256"] = _sha256_canonical(out)
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    try:
        return plan_waterfall_route(
            job_id=str(req.get("job_id") or ""),
            required_inputs=[str(x) for x in (req.get("required_inputs") or [])],
            inputs=req.get("inputs") if isinstance(req.get("inputs"), dict) else {},
            price_micros=int(req.get("price_micros", 10000)),
            max_cost_micros=int(req.get("max_cost_micros", 0)),
            byok_provider=str(req.get("byok_provider") or ""),
            cache_hit=bool(req.get("cache_hit", False)),
            free_tier_available=bool(req.get("free_tier_available", True)),
            wholesale_id=str(req.get("wholesale_id") or ""),
            wholesale_cost_micros=int(req.get("wholesale_cost_micros", 0)),
            min_margin_ratio=float(req.get("min_margin_ratio", DEFAULT_MIN_MARGIN_RATIO)),
            repeat_ratio=float(req.get("repeat_ratio", DEFAULT_REPEAT_CACHE_RATIO)),
            waterfall=bool(req.get("waterfall", True)),
        )
    except Exception as exc:
        return {"ok": False, "status_code": 422, "error": "INVALID_INPUT", "detail": str(exc), "charged_micros": 0}
