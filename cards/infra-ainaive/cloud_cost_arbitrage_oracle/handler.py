"""Stateless Causal Hand: Multi-Tier Cloud Offload & Unit-Economics Arbitrage Router."""

from __future__ import annotations

from typing import Any

# Reference unit economics ($/sec) across sovereign tiers vs standard hyperscaler baseline
TIER_CATALOG: dict[str, dict[str, Any]] = {
    "racknerd_bazaar_hand_runner": {
        "execution_class": "stateless_inline",
        "max_ram_mb": 192,
        "usd_per_sec": 0.00000035,  # ~$11/yr 4GB VPS amortized across 1,000+ lazy cards
        "idle_ram_mb": 0.0,
    },
    "daytona_airgap_lite": {
        "execution_class": "offload_daytona",
        "max_ram_mb": 1024,
        "usd_per_sec": 0.000014,
        "idle_ram_mb": 0.0,
    },
    "daytona_foundry_fullstack": {
        "execution_class": "offload_daytona",
        "max_ram_mb": 8192,
        "usd_per_sec": 0.000083,
        "idle_ram_mb": 0.0,
    },
    "codespace_16g_burst": {
        "execution_class": "offload_codespace",
        "max_ram_mb": 16384,
        "usd_per_sec": 0.0,  # $0 within 120 free core-hours/month
        "idle_ram_mb": 0.0,
    },
}

BASELINE_HYPERSCALER_USD_PER_GB_HR = 0.052  # AWS Fargate / managed container comparable


def route_workload(
    *,
    workload_type: str = "stateless_hand",
    ram_mb: int = 64,
    duration_sec: int = 30,
    needs_untrusted_isolation: bool = False,
    needs_browser: bool = False,
    needs_rust_z3_lean: bool = False,
    codespace_free_hours_remaining: float = 20.0,
) -> dict[str, Any]:
    ram = max(16, int(ram_mb))
    dur = max(1, int(duration_sec))
    wtype = str(workload_type or "stateless_hand").strip().lower()

    if needs_rust_z3_lean:
        tier = "daytona_foundry_fullstack"
        rationale = "Pre-baked omega-foundry-fullstack-v2 (gcc/clang/rustc/z3/Lean4) run-and-burn offload."
    elif needs_untrusted_isolation:
        tier = "daytona_airgap_lite" if ram <= 1024 else "daytona_foundry_fullstack"
        rationale = "Untrusted code requires networkBlockAll=true air-gapped Daytona sandbox destroyed in finally."
    elif needs_browser or ram > 192 or wtype in ("playwright", "docker_build", "heavy_compile"):
        if codespace_free_hours_remaining > 0.5:
            tier = "codespace_16g_burst"
            rationale = "Heavy >192MB / browser workload offloaded to $0 4C/16GB US-West Codespace burst."
        else:
            tier = "daytona_foundry_fullstack"
            rationale = "Codespace free tier exhausted; bursting to ephemeral Daytona 4C/8GB sandbox."
    else:
        tier = "racknerd_bazaar_hand_runner"
        rationale = "Stateless <=192MB hand routed to RackNerd bazaar-hand-runner (0 MB idle RAM, <30ms cold spawn)."

    spec = TIER_CATALOG[tier]
    est_usd = round(spec["usd_per_sec"] * dur, 8)
    baseline_gb = max(0.5, ram / 1024.0)
    baseline_usd = round(BASELINE_HYPERSCALER_USD_PER_GB_HR * baseline_gb * (dur / 3600.0) + 0.0002, 8)
    savings_pct = round(max(0.0, (1.0 - (est_usd / baseline_usd)) * 100.0), 2) if baseline_usd > 0 else 0.0

    return {
        "ok": True,
        "schema_version": "cloud_cost_arbitrage_oracle.v1",
        "workload_type": wtype,
        "recommended_tier": tier,
        "execution_class": spec["execution_class"],
        "idle_ram_mb": spec["idle_ram_mb"],
        "estimated_cost_usd": est_usd,
        "baseline_cloud_usd": baseline_usd,
        "savings_pct": savings_pct,
        "rationale": rationale,
    }


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    try:
        return route_workload(
            workload_type=str(req.get("workload_type") or "stateless_hand"),
            ram_mb=int(req.get("ram_mb", 64)),
            duration_sec=int(req.get("duration_sec", 30)),
            needs_untrusted_isolation=bool(req.get("needs_untrusted_isolation", False)),
            needs_browser=bool(req.get("needs_browser", False)),
            needs_rust_z3_lean=bool(req.get("needs_rust_z3_lean", False)),
            codespace_free_hours_remaining=float(req.get("codespace_free_hours_remaining", 20.0)),
        )
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "INVALID_INPUT", "detail": str(exc)}
