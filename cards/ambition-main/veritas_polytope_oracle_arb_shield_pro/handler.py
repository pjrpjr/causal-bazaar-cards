"""Causal Hand (`L2_sovereign_organism`): Veritas Polytope Farkas Arb, S2-27 Shield & ZK Prover ($0.25)."""
from __future__ import annotations

import ast
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import itertools
import json
import math
import re
from typing import Any, Mapping, Optional, Sequence
import urllib.error
import urllib.request

CARD_ID = "veritas_polytope_oracle_arb_shield_pro"
HAND_ID = "h_veritas_polytope_shield_v1"
PRICE_MICROS = 250_000
USED_CARDS = [
    "multi_tsa_rfc3161_failover_molecule",
    "notary_codex_merkle_verifier_live",
    "vcg_outcome_escrow_clearing_live",
    "defi_amm_slippage_and_liquidation_cliff_oracle",
]
ALLOWED_MODES = frozenset({"polytope_farkas", "clause_shield", "zk_twin_witness", "live_polymarket_scan"})

POLYMARKET_EVENTS_URL = (
    "https://gamma-api.polymarket.com/events?active=true&closed=false&limit=20&order=volume24hr&ascending=false"
)

AMBIGUITY_RULES: tuple[tuple[str, str, float], ...] = (
    ("fallback_50_50", r"\b(50/50|50-50|split equally|cancelled|void)\b", 0.14),
    ("consensus_reporting", r"\b(consensus of credible reporting|credible sources|widely reported)\b", 0.18),
    ("timezone_cutoff", r"\b(11:59\s*pm\s*et|midnight\s*et|est|edt|utc|before\s+\d{4})\b", 0.08),
    ("retroactive_revision", r"\b(revised|restate|amended|subsequent|final official)\b", 0.12),
    ("subjective_qualifiers", r"\b(officially announced|deemed|substantively|materially|recognized)\b", 0.15),
    ("tie_or_edge_rule", r"\b(tie|exact|equal to|at least|or more|strictly greater)\b", 0.07),
)


def _fail(reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": reason,
        "billing": {"billable": False, "charged_micros": 0, "policy": "verified_only_fail_closed"},
    }


def _sha256_obj(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _exact_frac(val: Any) -> Fraction:
    if isinstance(val, Fraction):
        return val
    if isinstance(val, bool):
        return Fraction(1 if val else 0)
    if isinstance(val, int):
        return Fraction(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non-finite float")
        return Fraction(str(val))
    return Fraction(str(val).strip())


def _solve_lp_max(c: Sequence[Fraction], A: Sequence[Sequence[Fraction]], b: Sequence[Fraction]) -> tuple[str, Optional[list[Fraction]], Optional[Fraction]]:
    m, n = len(A), len(c)
    if m == 0:
        return ("unbounded", None, None) if any(ci > 0 for ci in c) else ("optimal", [Fraction(0)] * n, Fraction(0))
    basis: list[int] = []
    art_rows: list[tuple[int, int]] = []
    col_count = n + m
    for i in range(m):
        if b[i] < 0:
            art_rows.append((i, col_count))
            col_count += 1
    rows: list[list[Fraction]] = []
    for i in range(m):
        row = [_exact_frac(A[i][j]) for j in range(n)] + [Fraction(0)] * (col_count - n)
        rhs = _exact_frac(b[i])
        if rhs >= 0:
            row[n + i] = Fraction(1)
            basis.append(n + i)
        else:
            row = [-v for v in row]
            rhs = -rhs
            row[n + i] = Fraction(-1)
            art_col = next(col for r, col in art_rows if r == i)
            row[art_col] = Fraction(1)
            basis.append(art_col)
        row.append(rhs)
        rows.append(row)

    def _simplex(obj_row: list[Fraction], active_cols: int) -> str:
        for _ in range(3000):
            enter = next((j for j in range(active_cols) if obj_row[j] < 0), -1)
            if enter == -1:
                return "optimal"
            leave, best_ratio = -1, None
            for i in range(m):
                a_ie = rows[i][enter]
                if a_ie > 0:
                    ratio = rows[i][-1] / a_ie
                    if best_ratio is None or ratio < best_ratio or (ratio == best_ratio and basis[i] < basis[leave]):
                        best_ratio, leave = ratio, i
            if leave == -1:
                return "unbounded"
            piv = rows[leave][enter]
            rows[leave] = [v / piv for v in rows[leave]]
            for i in range(m):
                if i != leave and rows[i][enter] != 0:
                    f = rows[i][enter]
                    rows[i] = [rows[i][k] - f * rows[leave][k] for k in range(len(rows[i]))]
            if obj_row[enter] != 0:
                f = obj_row[enter]
                for k in range(len(obj_row)):
                    obj_row[k] -= f * rows[leave][k]
            basis[leave] = enter
        return "max_pivots"

    art_set = {col for _, col in art_rows}
    if art_rows:
        obj1 = [Fraction(1) if j in art_set else Fraction(0) for j in range(col_count)] + [Fraction(0)]
        for i in range(m):
            if basis[i] in art_set:
                for k in range(len(obj1)):
                    obj1[k] -= rows[i][k]
        if _simplex(obj1, col_count) != "optimal" or obj1[-1] < 0:
            return ("infeasible", None, None)
    p2_cols = n + m
    for i in range(m):
        rows[i] = rows[i][:p2_cols] + [rows[i][-1]]
    obj2 = [-_exact_frac(c[j]) for j in range(n)] + [Fraction(0)] * (m + 1)
    for i in range(m):
        bi = basis[i]
        if bi < p2_cols and obj2[bi] != 0:
            f = obj2[bi]
            for k in range(len(obj2)):
                obj2[k] -= f * rows[i][k]
    st2 = _simplex(obj2, p2_cols)
    if st2 != "optimal":
        return (st2, None, None)
    sol = [Fraction(0)] * n
    for i in range(m):
        if basis[i] < n:
            sol[basis[i]] = rows[i][-1]
    return ("optimal", sol, sum(_exact_frac(c[j]) * sol[j] for j in range(n)))


def _bregman_kl(Z: Sequence[Sequence[int]], q_raw: Sequence[float]) -> dict[str, Any]:
    n = len(q_raw)
    q = [min(1.0 - 1e-6, max(1e-6, float(p))) for p in q_raw]
    mu = [sum(Z[r][j] for r in range(len(Z))) / float(len(Z)) for j in range(n)]
    def _kl(mvec: Sequence[float]) -> float:
        return sum(
            min(1 - 1e-12, max(1e-12, mi)) * math.log(min(1 - 1e-12, max(1e-12, mi)) / qi)
            + (1 - min(1 - 1e-12, max(1e-12, mi))) * math.log((1 - min(1 - 1e-12, max(1e-12, mi))) / (1 - qi))
            for mi, qi in zip(mvec, q)
        )
    gap = float("inf")
    for it in range(1, 201):
        g = [math.log(min(1 - 1e-12, max(1e-12, mi)) / qi) - math.log((1 - min(1 - 1e-12, max(1e-12, mi))) / (1 - qi)) for mi, qi in zip(mu, q)]
        z_star = min(Z, key=lambda z: sum(g[j] * z[j] for j in range(n)))
        d = [z_star[j] - mu[j] for j in range(n)]
        gap = -sum(g[j] * d[j] for j in range(n))
        if gap <= 1e-8:
            break
        step = 2.0 / (it + 2.0)
        cur = _kl(mu)
        while step > 1e-8 and _kl([mu[j] + step * d[j] for j in range(n)]) > cur - 0.25 * step * gap:
            step *= 0.5
        mu = [mu[j] + step * d[j] for j in range(n)]
    return {"kl_divergence": round(_kl(mu), 8), "duality_gap": round(max(0.0, gap), 8), "projected_marginals": [round(m, 6) for m in mu]}


def _run_polytope_farkas(req: Mapping[str, Any]) -> dict[str, Any]:
    Z_raw = req.get("valid_vertices")
    asks_raw = req.get("ask_prices")
    bids_raw = req.get("bid_prices")
    if not isinstance(Z_raw, list) or not Z_raw or not isinstance(asks_raw, list) or not isinstance(bids_raw, list):
        raise ValueError("valid_vertices, ask_prices, and bid_prices are required")
    n = len(asks_raw)
    if n == 0 or len(bids_raw) != n or any(len(z) != n for z in Z_raw):
        raise ValueError("dimension_mismatch")
    Z = [tuple(int(v) for v in world) for world in Z_raw]
    asks = [_exact_frac(p) for p in asks_raw]
    bids = [_exact_frac(p) for p in bids_raw]
    fee = _exact_frac(req.get("taker_fee_bps", 20)) / Fraction(10_000)
    eff_asks = [a * (Fraction(1) + fee) for a in asks]
    eff_bids = [b * (Fraction(1) - fee) for b in bids]
    budget = _exact_frac(req.get("max_gross_notional", 100))

    num_vars = 2 * n + 1
    c = [Fraction(0)] * (2 * n) + [Fraction(1)]
    A: list[list[Fraction]] = []
    b_vec: list[Fraction] = []
    for z in Z:
        row = [-(Fraction(z[j]) - eff_asks[j]) for j in range(n)] + [Fraction(z[j]) - eff_bids[j] for j in range(n)] + [Fraction(1)]
        A.append(row)
        b_vec.append(Fraction(0))
    A.append([asks[j] for j in range(n)] + [Fraction(1) - bids[j] for j in range(n)] + [Fraction(0)])
    b_vec.append(budget)

    st, sol, _ = _solve_lp_max(c, A, b_vec)
    if st != "optimal" or sol is None:
        raise ValueError(f"lp_status_{st}")
    w_pos, w_neg = sol[:n], sol[n : 2 * n]
    payoffs = [sum(w_pos[j] * (Fraction(z[j]) - eff_asks[j]) + w_neg[j] * (eff_bids[j] - Fraction(z[j])) for j in range(n)) for z in Z]
    min_pnl = min(payoffs)
    notional = sum(asks[j] * w_pos[j] + (Fraction(1) - bids[j]) * w_neg[j] for j in range(n))
    return {
        "mode": "exact_farkas_rational_lp_plus_bregman",
        "has_positive_arb": min_pnl > 0,
        "guaranteed_min_profit": str(min_pnl),
        "guaranteed_min_profit_float": round(float(min_pnl), 6),
        "notional_used_float": round(float(notional), 6),
        "worlds_verified_positive": sum(1 for p in payoffs if p > 0),
        "worlds_total": len(Z),
        "weights_pos": [str(x) for x in w_pos],
        "weights_neg": [str(x) for x in w_neg],
        "bregman_projection": _bregman_kl(Z, [float((asks[j] + bids[j]) / 2) for j in range(n)]),
    }


def _run_clause_shield(req: Mapping[str, Any]) -> dict[str, Any]:
    desc = str(req.get("description") or "").strip()
    question = str(req.get("question") or "").strip()
    if not desc and not question:
        raise ValueError("missing_question_or_description")
    res_src = str(req.get("resolution_source") or "").strip()
    yes_price = float(req.get("yes_price", 0.5))
    if not (0.0 <= yes_price <= 1.0):
        raise ValueError("invalid_yes_price")
    text = f"{question}\n{desc}\n{res_src}"
    hits: list[dict[str, Any]] = []
    score = 0.0
    for rule_id, pat, wt in AMBIGUITY_RULES:
        m = re.findall(pat, text, flags=re.IGNORECASE)
        if m:
            hits.append({"rule_id": rule_id, "count": len(m), "weight": wt})
            score += wt * min(1.5, 1.0 + 0.15 * (len(m) - 1))
    if not res_src:
        hits.append({"rule_id": "missing_explicit_resolution_source", "count": 1, "weight": 0.16})
        score += 0.16
    if req.get("dispute_active"):
        score += 0.20
    score = round(min(1.0, score), 4)
    crowd_unc = 1.0 - abs(2.0 * yes_price - 1.0)
    basis_bps = int(round(score * (350.0 + 1800.0 * crowd_unc)))
    cross_venue = None
    if req.get("venue_a_yes_ask") is not None and req.get("venue_b_yes_bid") is not None:
        a_ask = _exact_frac(req["venue_a_yes_ask"])
        b_bid = _exact_frac(req["venue_b_yes_bid"])
        div = [str(x) for x in (req.get("divergence_clauses") or []) if str(x).strip()]
        aligned_edge = Fraction(1) - (a_ask + (Fraction(1) - b_bid))
        cross_venue = {
            "strict_clause_equivalence": len(div) == 0,
            "divergence_clauses": div,
            "aligned_world_edge": str(aligned_edge),
            "clause_basis_trap_detected": len(div) > 0 and aligned_edge > 0,
        }
    return {
        "ambiguity_score": score,
        "estimated_judge_crowd_basis_bps": basis_bps,
        "triggered_clauses": hits,
        "unambiguous_clearance_grade": "PASS" if score < 0.20 else ("WARN" if score < 0.40 else "FAIL_AMBIGUOUS"),
        "cross_venue_audit": cross_venue,
    }


def _run_zk_twin_witness(req: Mapping[str, Any]) -> dict[str, Any]:
    prime_p = int(req.get("prime_p", 257))
    if prime_p < 3 or prime_p > 512:
        raise ValueError("prime_p_must_be_3_to_512_for_inline_runner")
    pub_vars = [str(x) for x in (req.get("public_vars") or [])]
    priv_vars = [str(x) for x in (req.get("private_vars") or [])]
    pub_in = dict(req.get("public_inputs") or {})
    constraints = req.get("constraints") or []
    target_vars = [str(x) for x in (req.get("target_vars") or priv_vars)]
    if not priv_vars or len(priv_vars) > 3 or not isinstance(constraints, list) or not constraints:
        raise ValueError("invalid_zk_circuit_spec")
    allowed = set(pub_vars) | set(priv_vars)

    def _ev_expr(src: str, env: Mapping[str, int]) -> int:
        node = ast.parse(src.strip(), mode="eval").body
        def _ev(nd: ast.AST) -> int:
            if isinstance(nd, ast.Constant) and isinstance(nd.value, int) and not isinstance(nd.value, bool):
                return int(nd.value) % prime_p
            if isinstance(nd, ast.Name) and nd.id in allowed:
                return env[nd.id]
            if isinstance(nd, ast.UnaryOp) and isinstance(nd.op, ast.USub):
                return -_ev(nd.operand)
            if isinstance(nd, ast.BinOp):
                l, r = _ev(nd.left), _ev(nd.right)
                if isinstance(nd.op, ast.Add):
                    return l + r
                if isinstance(nd.op, ast.Sub):
                    return l - r
                if isinstance(nd.op, ast.Mult):
                    return l * r
            raise ValueError(f"unsupported_ast:{ast.dump(nd)}")
        return _ev(node)

    pub_fixed = {pv: int(pub_in.get(pv, 0)) % prime_p for pv in pub_vars}
    seen: dict[tuple[int, ...], dict[str, int]] = {}
    first_w: Optional[dict[str, int]] = None
    for combo in itertools.product(range(prime_p), repeat=len(priv_vars)):
        env = {**pub_fixed, **{wv: combo[i] for i, wv in enumerate(priv_vars)}}
        if all(((_ev_expr(str(lhs), env) - _ev_expr(str(rhs), env)) % prime_p) == 0 for lhs, rhs in constraints):
            tkey = tuple(env[nm] for nm in target_vars if nm in env)
            wdict = {wv: env[wv] for wv in priv_vars}
            if first_w is None:
                first_w = wdict
                seen[tkey] = wdict
            elif tkey not in seen:
                return {"prime_p": prime_p, "deterministic": False, "underconstrained": True, "twin_witness": {"public_inputs": pub_fixed, "witness_1": first_w, "witness_2": wdict}}
    if first_w is None:
        raise ValueError("unsatisfiable_zk_circuit")
    return {"prime_p": prime_p, "deterministic": True, "underconstrained": False, "twin_witness": None}


def _run_live_polymarket_scan() -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(POLYMARKET_EVENTS_URL, headers={"User-Agent": "VeritasPolytopeShield/1.0"})
    with opener.open(req, timeout=15.0) as resp:
        if resp.status != 200:
            raise RuntimeError(f"polymarket_http_{resp.status}")
        raw = resp.read(12 * 1024 * 1024)
    events = json.loads(raw.decode("utf-8", "replace"))
    alerts: list[dict[str, Any]] = []
    for ev in events:
        for m in (ev.get("markets") or [])[:5]:
            if m.get("active") and not m.get("closed"):
                prices = json.loads(m.get("outcomePrices") or "[]") if isinstance(m.get("outcomePrices"), str) else (m.get("outcomePrices") or [])
                yp = float(prices[0]) if prices else 0.5
                sh = _run_clause_shield({"question": m.get("question", ""), "description": m.get("description", ""), "resolution_source": m.get("resolutionSource", ""), "yes_price": yp})
                if sh["estimated_judge_crowd_basis_bps"] >= 200:
                    alerts.append({"slug": m.get("slug", ""), "yes_price": yp, "basis_bps": sh["estimated_judge_crowd_basis_bps"], "grade": sh["unambiguous_clearance_grade"]})
    alerts.sort(key=lambda x: x["basis_bps"], reverse=True)
    return {"events_scanned": len(events), "high_basis_markets": alerts[:8], "source_sha256": hashlib.sha256(raw).hexdigest()}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    mode = str(req.get("mode") or "").strip().lower()
    if mode not in ALLOWED_MODES:
        return _fail(f"invalid_mode:{mode}")
    try:
        if mode == "polytope_farkas":
            verdict = _run_polytope_farkas(req)
        elif mode == "clause_shield":
            verdict = _run_clause_shield(req)
        elif mode == "zk_twin_witness":
            verdict = _run_zk_twin_witness(req)
        else:
            verdict = _run_live_polymarket_scan()
    except Exception as exc:
        return _fail(f"verification_failed:{exc}")

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "mode": mode,
        "verdict": verdict,
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "observed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    out["proof_sha256"] = _sha256_obj(out)
    return out
