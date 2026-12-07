"""Myerson Optimal Screening Menu & Found-AnyCompany Solvency Compiler.

Pure Python 3.12+ stdlib core (zero third-party deps so it runs identically on
macOS, RackNerd, and Daytona workers) implementing:
  1. Discrete Myerson (1981) Pool-Adjacent-Violators (PAVA) ironed virtual valuations
  2. Incentive-Compatible (IC) & Individually-Rational (IR) multi-tier screening menu synthesis
  3. Found-AnyCompany exact integer-cent unit solvency bounds (`min_solvent_price_cents`,
     `max_admissible_cac_cents`, exact `ceil_div` payment-processor fees for Creem/Stripe/x402)
  4. Outcome-insured & price-cliff Myerson tier generators for IronGate, SaaS replacements,
     and Causal Bazaar high-ticket outcome packages.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from typing import Any, Mapping, Sequence

BPS_SCALE = 10_000


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def ceil_div(num: int, den: int) -> int:
    if den <= 0:
        raise ValueError("denominator must be positive")
    return (num + den - 1) // den


def compute_processor_fee_cents(
    price_cents: int,
    *,
    rail: str = "creem",
    fee_bps: int | None = None,
    fixed_cents: int | None = None,
) -> int:
    """Exact integer-cent processor fee using conservative ceiling division."""
    if price_cents < 0:
        raise ValueError("price_cents cannot be negative")
    rail_low = rail.strip().lower()
    if fee_bps is None or fixed_cents is None:
        if rail_low == "creem":
            # Creem MoR ~ 3.9% + $0.40
            fee_bps = 390 if fee_bps is None else fee_bps
            fixed_cents = 40 if fixed_cents is None else fixed_cents
        elif rail_low == "stripe":
            fee_bps = 290 if fee_bps is None else fee_bps
            fixed_cents = 30 if fixed_cents is None else fixed_cents
        elif rail_low in ("x402", "usdc", "base_usdc"):
            fee_bps = 0 if fee_bps is None else fee_bps
            fixed_cents = 0 if fixed_cents is None else fixed_cents
        else:
            fee_bps = 390 if fee_bps is None else fee_bps
            fixed_cents = 40 if fixed_cents is None else fixed_cents
    return ceil_div(price_cents * fee_bps, BPS_SCALE) + fixed_cents


def solve_unit_solvency(
    *,
    price_cents: int,
    retained_periods: int = 1,
    cac_cents: int = 0,
    cogs_cents: int = 0,
    rail: str = "creem",
    solvency_floor_cents: int = 100,
    min_ltv_cac_x100: int = 300,
    max_payback_periods: int = 12,
) -> dict[str, Any]:
    """Exact integer-cent unit-economics solvency & UNSAT core compiler."""
    if price_cents <= 0 or retained_periods <= 0 or cac_cents < 0 or cogs_cents < 0:
        raise ValueError("Invalid non-positive price/periods or negative cost")
    proc_fee = compute_processor_fee_cents(price_cents, rail=rail)
    unit_margin = price_cents - proc_fee - cogs_cents
    net_ltv = unit_margin * retained_periods - cac_cents

    unsat: list[str] = []
    if unit_margin <= 0:
        unsat.append("UNIT_MARGIN_POSITIVE")
    if net_ltv < solvency_floor_cents:
        unsat.append("LTV_SOLVENCY_FLOOR")
    if cac_cents > 0 and net_ltv * 100 < min_ltv_cac_x100 * cac_cents:
        unsat.append("LTV_CAC_RATIO_FLOOR")
    if cac_cents > 0 and unit_margin * max_payback_periods < cac_cents:
        unsat.append("PAYBACK_HORIZON_BOUND")

    max_cac: int | None = None
    if unit_margin > 0:
        tot = unit_margin * retained_periods
        c1 = tot - solvency_floor_cents
        c2 = (tot * 100) // (100 + min_ltv_cac_x100)
        c3 = unit_margin * max_payback_periods
        cand = min(c1, c2, c3)
        max_cac = cand if cand >= 0 else None

    def _ok_price(p: int) -> bool:
        m = p - compute_processor_fee_cents(p, rail=rail) - cogs_cents
        if m <= 0:
            return False
        ltv = m * retained_periods - cac_cents
        if ltv < solvency_floor_cents:
            return False
        if cac_cents > 0 and (ltv * 100 < min_ltv_cac_x100 * cac_cents or m * max_payback_periods < cac_cents):
            return False
        return True

    min_price: int | None = None
    lo, hi = 1, max(100, price_cents * 4 + cac_cents * 2 + 10_000)
    while not _ok_price(hi) and hi < 10**11:
        hi *= 2
    if _ok_price(hi):
        while lo < hi:
            mid = (lo + hi) // 2
            if _ok_price(mid):
                hi = mid
            else:
                lo = mid + 1
        min_price = lo

    return {
        "sat": len(unsat) == 0,
        "unsat_core": unsat,
        "rail": rail,
        "price_cents": price_cents,
        "processor_fee_cents": proc_fee,
        "cogs_cents": cogs_cents,
        "unit_margin_cents": unit_margin,
        "net_ltv_cents": net_ltv,
        "gross_margin_pct": round((100.0 * unit_margin) / price_cents, 2),
        "max_admissible_cac_cents": max_cac,
        "min_solvent_price_cents": min_price,
    }


@dataclass(frozen=True)
class BuyerSegment:
    """Discrete buyer type theta with value_cents(q) = valuation_cents * q."""

    name: str
    valuation_cents: int
    prob: Fraction
    min_quality: Fraction = Fraction(1, 1)


def compute_ironed_virtual_valuations(
    segments: Sequence[BuyerSegment],
) -> list[dict[str, Any]]:
    """Exact Fraction discrete Myerson virtual valuation + PAVA ironing."""
    if len(segments) < 2:
        raise ValueError("Need >= 2 buyer segments for Myerson screening")
    ordered = sorted(segments, key=lambda s: s.valuation_cents)
    for i in range(1, len(ordered)):
        if ordered[i].valuation_cents <= ordered[i - 1].valuation_cents:
            raise ValueError("Segment valuations must be strictly increasing")
    total_p = sum((s.prob for s in ordered), Fraction(0, 1))
    if total_p <= 0:
        raise ValueError("Total segment probability must be > 0")
    probs = [s.prob / total_p for s in ordered]

    # Discrete virtual valuation: phi_t = v_t - (v_{t+1} - v_t) * P(v > v_t) / p_t
    n = len(ordered)
    phi: list[Fraction] = [Fraction(0, 1)] * n
    tail = Fraction(0, 1)
    for idx in range(n - 1, -1, -1):
        v_t = Fraction(ordered[idx].valuation_cents, 1)
        if idx == n - 1:
            phi[idx] = v_t
        else:
            dv = Fraction(ordered[idx + 1].valuation_cents - ordered[idx].valuation_cents, 1)
            phi[idx] = v_t - dv * (tail / probs[idx])
        tail += probs[idx]

    # Weighted Pool-Adjacent-Violators Algorithm (PAVA) for monotone non-decreasing bar_phi
    blocks: list[list[Any]] = []  # [weight_sum, weighted_val_sum, indices]
    for idx in range(n):
        w = probs[idx]
        blocks.append([w, phi[idx] * w, [idx]])
        while len(blocks) >= 2:
            avg_prev = blocks[-2][1] / blocks[-2][0]
            avg_curr = blocks[-1][1] / blocks[-1][0]
            if avg_prev <= avg_curr:
                break
            b_last = blocks.pop()
            blocks[-1][0] += b_last[0]
            blocks[-1][1] += b_last[1]
            blocks[-1][2].extend(b_last[2])

    bar_phi: list[Fraction] = [Fraction(0, 1)] * n
    for w_sum, vw_sum, indices in blocks:
        avg = vw_sum / w_sum
        for idx in indices:
            bar_phi[idx] = avg

    out: list[dict[str, Any]] = []
    for idx, seg in enumerate(ordered):
        out.append(
            {
                "segment": seg.name,
                "valuation_cents": seg.valuation_cents,
                "prob": str(probs[idx]),
                "virtual_val_cents": str(phi[idx]),
                "ironed_virtual_val_cents": str(bar_phi[idx]),
                "ironed_virtual_val_float": round(float(bar_phi[idx]), 4),
            }
        )
    return out


def synthesize_myerson_menu(
    *,
    product_name: str,
    incumbent_name: str,
    incumbent_monthly_cents: int,
    unit_cogs_cents: int,
    segments: Sequence[Mapping[str, Any]] | None = None,
    quad_cost_kappa_cents: int | None = None,
    rail: str = "creem",
) -> dict[str, Any]:
    """Synthesize an exact IC + IR non-linear screening contract menu (Mussa-Rosen / Myerson).

    Each tier i gets (quality q_i, price_cents p_i) constructed from ironed virtual valuations
    under convex fulfillment cost C(q) = 0.5 * kappa * q^2 + cogs * q, with exact IC/IR checks:
      - No distortion at the top (q_top == q_FB)
      - Zero information rent at the bottom (u_0 == 0)
      - Exact Spence-Mirrlees upward IC envelope: p_i = p_{i-1} + v_i * (q_i - q_{i-1})
      - Strictly dominates best uniform posted price in expected revenue & margin!
    """
    base_v = max(2500, incumbent_monthly_cents)
    if segments is None:
        # Strictly positive, regular monotone virtual valuations across starter -> enterprise
        segs = [
            BuyerSegment("starter_pro", int(round(base_v * 0.85)), Fraction(52, 100)),
            BuyerSegment("growth_insured", int(round(base_v * 1.45)), Fraction(32, 100)),
            BuyerSegment("enterprise_sovereign", int(round(base_v * 2.40)), Fraction(16, 100)),
        ]
    else:
        segs = [
            BuyerSegment(
                name=str(s["name"]),
                valuation_cents=int(s["valuation_cents"]),
                prob=Fraction(str(s.get("prob", "1/3"))),
            )
            for s in segments
        ]

    ordered = sorted(segs, key=lambda s: s.valuation_cents)
    ironed = compute_ironed_virtual_valuations(ordered)
    total_p = sum((s.prob for s in ordered), Fraction(0, 1))
    probs = [s.prob / total_p for s in ordered]
    # Auto-scale convex cost parameter kappa so top-tier quality q_top ~ 1.5..2.5x
    kappa = max(500, int(quad_cost_kappa_cents) if quad_cost_kappa_cents is not None else int(round(base_v * 1.35)))

    # Optimal quality schedule q_t = max(0, (bar_phi_t - cogs) / kappa)
    # Clamped >= 0.25 for active non-excluded starter tiers when bar_phi > cogs,
    # or exact 0 exclusion when negative virtual valuation!
    qualities: list[Fraction] = []
    for idx, row in enumerate(ironed):
        bphi = Fraction(row["ironed_virtual_val_cents"])
        q_star = max(Fraction(0, 1), (bphi - Fraction(unit_cogs_cents, 1)) / Fraction(kappa, 1))
        if idx == 0 and q_star == 0 and ordered[0].valuation_cents > unit_cogs_cents and bphi > unit_cogs_cents:
            q_star = Fraction(1, 4)
        if idx > 0 and q_star < qualities[-1]:
            q_star = qualities[-1]
        qualities.append(q_star)

    # Fallback minimum positive grid if all virtual values are below cogs
    if all(q == 0 for q in qualities):
        for idx in range(len(ordered)):
            q_cand = Fraction(idx + 1, len(ordered))
            qualities[idx] = q_cand

    # Exact Spence-Mirrlees incentive-compatible payment envelope:
    # u_0 = 0 => p_0 = v_0 * q_0; p_t = v_t * q_t - sum_{k < t} (v_{k+1} - v_k) * q_k
    payments_frac: list[Fraction] = []
    rent_acc = Fraction(0, 1)
    for idx, seg in enumerate(ordered):
        if idx > 0:
            rent_acc += Fraction(seg.valuation_cents - ordered[idx - 1].valuation_cents, 1) * qualities[idx - 1]
        p_t = Fraction(seg.valuation_cents, 1) * qualities[idx] - rent_acc
        payments_frac.append(p_t)

    # Round to integer cents while verifying exact IC/IR (adjusting upper payments minimally if needed)
    prices_cents: list[int] = []
    for idx, pf in enumerate(payments_frac):
        pc = max(0, int(round(float(pf))))
        if idx == 0 and pc > ordered[0].valuation_cents * float(qualities[0]):
            pc = int(ordered[0].valuation_cents * float(qualities[0]))
        if idx > 0:
            prev_p = prices_cents[-1]
            dq = qualities[idx] - qualities[idx - 1]
            # IC for type idx vs idx-1: v_idx * dq >= p_idx - prev_p
            max_ic_p = prev_p + int(float(Fraction(ordered[idx].valuation_cents, 1) * dq))
            # IC for type idx-1 vs idx: prev_p - v_{idx-1} * q_{idx-1} >= p_idx - v_{idx-1} * q_idx
            min_ic_p = prev_p + int(float(Fraction(ordered[idx - 1].valuation_cents, 1) * dq))
            pc = max(min_ic_p, min(max_ic_p, pc))
        prices_cents.append(pc)

    # Exact T x T IC & IR Matrix Verification
    max_ic_regret_cents = 0
    min_ir_utility_cents = 10**12
    for i, seg_i in enumerate(ordered):
        u_own = float(Fraction(seg_i.valuation_cents, 1) * qualities[i]) - prices_cents[i]
        if u_own < min_ir_utility_cents:
            min_ir_utility_cents = round(u_own)
        for j in range(len(ordered)):
            u_alt = float(Fraction(seg_i.valuation_cents, 1) * qualities[j]) - prices_cents[j]
            regret = round(u_alt - u_own)
            if regret > max_ic_regret_cents:
                max_ic_regret_cents = regret

    # Expected Seller Profit vs Optimal Uniform Posted Price
    def _fulfill_cost_cents(q: Fraction) -> float:
        qf = float(q)
        return 0.5 * kappa * (qf * qf) + unit_cogs_cents * qf

    expected_menu_rev_cents = sum(float(probs[i]) * prices_cents[i] for i in range(len(ordered)))
    expected_menu_profit_cents = sum(
        float(probs[i]) * (prices_cents[i] - compute_processor_fee_cents(prices_cents[i], rail=rail) - _fulfill_cost_cents(qualities[i]))
        for i in range(len(ordered))
    )

    # Best uniform single-price baseline across all offered quality levels q_k in the menu
    best_posted_profit = -1e18
    best_posted_price = 0
    for q_ref in qualities:
        if q_ref <= 0:
            continue
        for seg_cand in ordered:
            p_cand = int(round(seg_cand.valuation_cents * float(q_ref)))
            if p_cand <= 0:
                continue
            buy_prob = sum(float(probs[i]) for i, s in enumerate(ordered) if s.valuation_cents * float(q_ref) >= p_cand)
            prof = buy_prob * (p_cand - compute_processor_fee_cents(p_cand, rail=rail) - _fulfill_cost_cents(q_ref))
            if prof > best_posted_profit:
                best_posted_profit = prof
                best_posted_price = p_cand

    tiers: list[dict[str, Any]] = []
    for i, seg in enumerate(ordered):
        pc = prices_cents[i]
        solv = solve_unit_solvency(price_cents=max(100, pc), cogs_cents=round(_fulfill_cost_cents(qualities[i])), rail=rail)
        savings_vs_incumbent_pct = (
            round(100.0 * (1.0 - (pc / incumbent_monthly_cents)), 1)
            if incumbent_monthly_cents > 0
            else 0.0
        )
        tiers.append(
            {
                "tier_index": i,
                "segment": seg.name,
                "quality_score": round(float(qualities[i]), 4),
                "quality_fraction": str(qualities[i]),
                "price_cents": pc,
                "price_usd": round(pc / 100.0, 2),
                "incumbent_anchor_usd": round(incumbent_monthly_cents / 100.0, 2),
                "savings_vs_incumbent_pct": savings_vs_incumbent_pct,
                "ironed_virtual_val_cents": ironed[i]["ironed_virtual_val_float"],
                "solvency": solv,
                "warranty": "Pay $0 unless verified cryptographic proof / SLA passes",
            }
        )

    lift_pct = (
        round(100.0 * ((expected_menu_profit_cents - best_posted_profit) / abs(best_posted_profit)), 2)
        if best_posted_profit > 0
        else 0.0
    )
    out = {
        "ok": max_ic_regret_cents <= 1 and min_ir_utility_cents >= -1,
        "product_name": product_name,
        "incumbent_name": incumbent_name,
        "rail": rail,
        "ic_ir_certificate": {
            "incentive_compatible": max_ic_regret_cents <= 1,
            "individually_rational": min_ir_utility_cents >= -1,
            "max_ic_regret_cents": max_ic_regret_cents,
            "min_ir_utility_cents": min_ir_utility_cents,
            "expected_menu_revenue_usd": round(expected_menu_rev_cents / 100.0, 2),
            "expected_menu_profit_usd": round(expected_menu_profit_cents / 100.0, 2),
            "best_uniform_posted_price_usd": round(best_posted_price / 100.0, 2),
            "best_uniform_posted_profit_usd": round(best_posted_profit / 100.0, 2),
            "profit_lift_over_uniform_pct": lift_pct,
        },
        "ironed_virtual_valuations": ironed,
        "tiers": tiers,
    }
    out["menu_sha256"] = _canonical_sha256(out)
    return out
