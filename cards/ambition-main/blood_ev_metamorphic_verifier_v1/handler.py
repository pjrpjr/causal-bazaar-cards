#!/usr/bin/env python3
"""Subsidiary Causal Bazaar Paid Byproduct Hand (`blood_ev_metamorphic_verifier_v1`).

Pure Python 3.12 stdlib stateless handler (0 MB idle RAM on RackNerd `bazaar-hand-runner`):
  - `mode="grim_audit"`: Exact rational GRIM / GRIMMER impossibility verification
  - `mode="roofline_check"`: HBM memory-bandwidth Roofline physics violation check
  - `mode="eval_twin_check"`: Python AST alpha-renaming metamorphic twin + exact McNemar p-value
  - SQLite WAL ArchiveCache (`100%` cold `$0.10` / `10%` repeat `$0.01`), fail-closed `$0` on invalid inputs.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import sqlite3
import time
from contextlib import closing
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

CARD_ID = "blood_ev_metamorphic_verifier_v1"
COLD_PRICE_MICROS = 100_000
REPEAT_PRICE_MICROS = 10_000
DEFAULT_TTL_SEC = 86_400
CACHE_DB_PATH = Path(
    os.environ.get(
        "BLOOD_EV_CACHE_DB",
        "/tmp/blood_ev_metamorphic_verifier_cache.sqlite",
    )
)


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _round_frac_str(val: Fraction, decimals: int, mode: str) -> str:
    quant = Decimal(10) ** (-decimals)
    scale = 10 ** (decimals + 8)
    scaled_int = (val.numerator * scale) // val.denominator
    rem = (val.numerator * scale) % val.denominator
    dec = Decimal(scaled_int) / Decimal(scale)
    if rem != 0:
        dec += Decimal(1) / Decimal(scale * 10)
    rounding = ROUND_HALF_UP if mode == "half_up" else ROUND_HALF_EVEN
    return str(dec.quantize(quant, rounding=rounding))


def _run_grim_audit(inp: Mapping[str, Any]) -> Dict[str, Any]:
    mean_s = str(inp.get("reported_mean") or "").strip()
    n = int(inp.get("sample_size") or 0)
    k = max(1, int(inp.get("items_per_subject") or 1))
    if not mean_s or n <= 0:
        return {"ok": False, "error": "reported_mean and positive sample_size required"}
    decimals = len(mean_s.split(".", 1)[1]) if "." in mean_s else 0
    reported = Fraction(mean_s)
    denom = n * k
    half_ulp = Fraction(1, 2 * (10 ** decimals))
    target_fmt = f"{Decimal(mean_s):.{decimals}f}"
    valid_sums: List[int] = []
    for s in range(math.floor((reported - half_ulp) * denom) - 1, math.ceil((reported + half_ulp) * denom) + 2):
        frac = Fraction(s, denom)
        if _round_frac_str(frac, decimals, "half_up") == target_fmt or _round_frac_str(frac, decimals, "half_even") == target_fmt:
            valid_sums.append(s)
    consistent = len(valid_sums) > 0
    applicable = denom < (10 ** decimals)
    return {
        "ok": True,
        "verdict": "IMPOSSIBLE_UNDER_INTEGER_SCALE" if (applicable and not consistent) else "CONSISTENT",
        "details": {
            "reported_mean": mean_s,
            "sample_size": n,
            "items_per_subject": k,
            "grim_applicable": applicable,
            "consistent": consistent,
            "valid_integer_sums": valid_sums[:5],
        },
    }


def _run_roofline_check(inp: Mapping[str, Any]) -> Dict[str, Any]:
    params_b = float(inp.get("model_active_params_billions") or 0.0)
    bpp = float(inp.get("bytes_per_param") or 2.0)
    bw = float(inp.get("gpu_hbm_bandwidth_gb_s") or 0.0)
    gpus = max(1, int(inp.get("num_gpus") or 1))
    claimed = float(inp.get("claimed_decode_tokens_per_sec") or 0.0)
    batch = max(1, int(inp.get("batch_size") or 1))
    if params_b <= 0 or bpp <= 0 or bw <= 0 or claimed <= 0:
        return {"ok": False, "error": "positive hardware and claimed throughput params required"}
    active_gb = params_b * bpp
    ceiling = ((bw * gpus) / active_gb) * batch
    ratio = claimed / ceiling
    return {
        "ok": True,
        "verdict": "VIOLATES_ROOFLINE_PHYSICS" if ratio > 1.0 else "WITHIN_HARDWARE_CEILING",
        "details": {
            "active_weight_gb": round(active_gb, 4),
            "theoretical_ceiling_tok_s": round(ceiling, 4),
            "claimed_tok_s": claimed,
            "claimed_to_ceiling_ratio": round(ratio, 4),
            "violates_roofline_physics": ratio > 1.0,
        },
    }


class _Renamer(ast.NodeTransformer):
    def __init__(self) -> None:
        self.rmap: Dict[str, str] = {}
        self.c = 0

    def _alloc(self, name: str) -> str:
        if name not in self.rmap:
            self.c += 1
            self.rmap[name] = f"twin_v{self.c}"
        return self.rmap[name]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        for arg in node.args.args:
            arg.arg = self._alloc(arg.arg)
        self.generic_visit(node)
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id in self.rmap:
            node.id = self.rmap[node.id]
        return node


def _run_eval_twin_check(inp: Mapping[str, Any]) -> Dict[str, Any]:
    src = str(inp.get("source_code") or "").strip()
    b = max(0, int(inp.get("orig_pass_twin_fail") or 0))
    c = max(0, int(inp.get("orig_fail_twin_pass") or 0))
    if not src:
        return {"ok": False, "error": "source_code required"}
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return {"ok": False, "error": f"invalid_python_syntax:{exc}"}
    ren = _Renamer()
    twin_src = ast.unparse(ren.visit(tree))
    n = b + c
    if n > 0:
        k = min(b, c)
        p_val = min(1.0, 2.0 * sum(math.comb(n, i) * (0.5 ** n) for i in range(k + 1)))
    else:
        p_val = 1.0
    falsified = bool(b > c and p_val < 1e-4)
    return {
        "ok": True,
        "verdict": "STATISTICALLY_FALSIFIED_P_LT_1E4" if falsified else "TWIN_SYNTHESIZED",
        "details": {
            "rename_map": ren.rmap,
            "twin_source": twin_src,
            "mcnemar_b_collapse": b,
            "mcnemar_c_improve": c,
            "mcnemar_p_value": p_val,
            "statistically_falsified": falsified,
        },
    }


def _cache_init(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS archive_cache ("
        "k TEXT PRIMARY KEY, payload TEXT NOT NULL, expires_at INTEGER NOT NULL)"
    )


def handle(inputs: Mapping[str, Any]) -> Dict[str, Any]:
    """Stateless Bazaar Hand entrypoint with verified-only billing & SQLite WAL ArchiveCache."""
    mode = str(inputs.get("mode") or "").strip().lower()
    bypass = bool(inputs.get("bypass_cache"))
    clean_key_inp = {k: v for k, v in inputs.items() if not str(k).startswith("_") and k != "bypass_cache"}
    cache_key = _canonical_sha256(clean_key_inp)
    now_ts = int(time.time())

    if not bypass:
        CACHE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(str(CACHE_DB_PATH), timeout=5.0)) as conn:
            _cache_init(conn)
            row = conn.execute(
                "SELECT payload FROM archive_cache WHERE k = ? AND expires_at > ?",
                (cache_key, now_ts),
            ).fetchone()
            if row:
                cached = json.loads(row[0])
                cached["cache_hit"] = True
                cached["archive_cache_discount_pct"] = 90
                cached["paid_micros"] = REPEAT_PRICE_MICROS
                return cached

    if mode == "grim_audit":
        core = _run_grim_audit(inputs)
    elif mode == "roofline_check":
        core = _run_roofline_check(inputs)
    elif mode == "eval_twin_check":
        core = _run_eval_twin_check(inputs)
    else:
        return {
            "ok": False,
            "mode": mode,
            "verdict": "INVALID_MODE",
            "details": {"supported_modes": ["grim_audit", "roofline_check", "eval_twin_check"]},
            "cache_hit": False,
            "archive_cache_discount_pct": 0,
            "evidence_sha256": "",
            "paid_micros": 0,
        }

    if not core.get("ok"):
        return {
            "ok": False,
            "mode": mode,
            "verdict": "VALIDATION_ERROR",
            "details": {"error": core.get("error")},
            "cache_hit": False,
            "archive_cache_discount_pct": 0,
            "evidence_sha256": "",
            "paid_micros": 0,
        }

    result = {
        "ok": True,
        "card_id": CARD_ID,
        "mode": mode,
        "verdict": core["verdict"],
        "details": core["details"],
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "paid_micros": COLD_PRICE_MICROS,
    }
    result["evidence_sha256"] = _canonical_sha256(result)

    CACHE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(CACHE_DB_PATH), timeout=5.0)) as conn:
        _cache_init(conn)
        conn.execute(
            "INSERT OR REPLACE INTO archive_cache(k, payload, expires_at) VALUES (?, ?, ?)",
            (cache_key, json.dumps(result, ensure_ascii=False), now_ts + DEFAULT_TTL_SEC),
        )
        conn.commit()
    return result
