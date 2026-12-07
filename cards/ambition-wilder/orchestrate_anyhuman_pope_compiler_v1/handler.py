"""Orchestrate-AnyHuman PoPE Verifier & Partitioned Arbitrage DAG Compiler (Python 3.12 stdlib)."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
import json
import math
import re
from typing import Any, Dict, List, Optional
import unicodedata
import urllib.request

_CONFUSABLES = frozenset({"а", "е", "о", "р", "с", "у", "х", "і", "А", "В", "Е", "К", "М", "Н", "О", "Р", "С", "Т", "Х"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _jcs(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non_finite")
        return json.dumps(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(_jcs(x) for x in val) + "]"
    if isinstance(val, dict):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + _jcs(val[k]) for k in sorted(val.keys(), key=str)) + "}"
    return json.dumps(str(val), ensure_ascii=False)


def _sha256(val: Any) -> str:
    return hashlib.sha256(_jcs(val).encode("utf-8")).hexdigest()


def _haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6_371_000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def _verify_gs1(gtin: str) -> bool:
    digits = re.sub(r"\D+", "", str(gtin or ""))
    if len(digits) not in (8, 12, 13, 14, 17, 18):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits[:-1])):
        total += int(ch) * (3 if idx % 2 == 0 else 1)
    return (10 - (total % 10)) % 10 == int(digits[-1])


def _verify_pope(challenge: Dict[str, Any], submission: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []
    exp_nonce = str(challenge.get("nonce") or "").strip()
    got_nonce = str(submission.get("nonce") or "").strip()
    if exp_nonce and got_nonce != exp_nonce:
        reasons.append("nonce_mismatch")

    try:
        tlat = float(challenge.get("target_lat", 0.0))
        tlon = float(challenge.get("target_lon", 0.0))
        slat = float(submission["lat"])
        slon = float(submission["lon"])
        rad = float(challenge.get("radius_meters", 500.0))
        dist_m = round(_haversine_m(tlat, tlon, slat, slon), 2)
        if dist_m > rad:
            reasons.append(f"geofence_exceeded:{dist_m}m>{rad}m")
    except Exception:
        dist_m = None
        reasons.append("invalid_gps_coordinates")

    if challenge.get("prev_lat") is not None and challenge.get("prev_lon") is not None and dist_m is not None:
        try:
            t1 = datetime.fromisoformat(str(challenge["prev_at_utc"]).replace("Z", "+00:00"))
            t2 = datetime.fromisoformat(str(submission["observed_at_utc"]).replace("Z", "+00:00"))
            dt = max(1e-3, (t2 - t1).total_seconds())
            d_prev = _haversine_m(float(challenge["prev_lat"]), float(challenge["prev_lon"]), float(submission["lat"]), float(submission["lon"]))
            if d_prev / dt > 95.0:
                reasons.append(f"anti_teleportation_violation:{d_prev / dt:.1f}mps")
        except Exception:
            reasons.append("invalid_kinematic_timestamps")

    gtin = str(submission.get("gs1_gtin") or "").strip()
    if gtin and not _verify_gs1(gtin):
        reasons.append("invalid_gs1_check_digit")

    receipt = submission.get("receipt") or {}
    if isinstance(receipt, dict) and receipt:
        merchant = unicodedata.normalize("NFKC", str(receipt.get("merchant_name") or ""))
        if any(ch in _CONFUSABLES for ch in merchant):
            reasons.append("unicode_homoglyph_detected")
        try:
            sub = Decimal(str(receipt.get("subtotal_usd", "0")))
            tax = Decimal(str(receipt.get("tax_usd", "0")))
            tip = Decimal(str(receipt.get("tip_usd", "0")))
            tot = Decimal(str(receipt.get("total_usd", "0")))
            if abs((sub + tax + tip) - tot) > Decimal("0.02") or tot <= Decimal("0"):
                reasons.append("receipt_arithmetic_mismatch")
        except (InvalidOperation, TypeError):
            reasons.append("receipt_parse_error")

    return {"passed": len(reasons) == 0, "reasons": reasons, "distance_meters": dist_m}


def _compile_arb(arb: Dict[str, Any]) -> Dict[str, Any]:
    buy = float(arb.get("buy_cost_usd") or 0.0)
    sell = float(arb.get("sell_proceeds_usd") or 0.0)
    gates = [str(g).strip() for g in (arb.get("physical_gates") or []) if str(g).strip()]
    cap_bps = int(arb.get("human_budget_bps_cap") or 2400)
    if sell <= buy or not gates:
        return {"ok": False, "error": "non_positive_spread_or_missing_gates"}
    if not (500 <= cap_bps <= 3000):
        return {"ok": False, "error": "human_cap_violates_70pct_ai_floor"}

    gross_f = Fraction(str(round(sell - buy, 2)))
    hum_bps = min(cap_bps, len(gates) * 700 + 300)
    ai_bps = 10000 - hum_bps
    if ai_bps < 7000:
        return {"ok": False, "error": "ai_margin_below_70pct"}

    ai_usd = gross_f * Fraction(ai_bps, 10000)
    hum_usd = gross_f * Fraction(hum_bps, 10000)
    per_gate_bps = hum_bps // len(gates)
    nodes = [{"node_id": f"gate_{i+1}", "blind_task": g, "blind_partition": True, "bounty_bps": per_gate_bps if i < len(gates)-1 else hum_bps - per_gate_bps*(len(gates)-1)} for i, g in enumerate(gates)]
    return {
        "ok": True,
        "asset_name": str(arb.get("asset_name") or "arbitrage_block"),
        "net_gross_spread_usd": round(float(gross_f), 2),
        "ai_share_bps": ai_bps,
        "ai_retained_pct": round(ai_bps / 100.0, 2),
        "ai_net_spread_usd": round(float(ai_usd), 2),
        "human_share_bps": hum_bps,
        "human_total_bounty_usd": round(float(hum_usd), 2),
        "blind_custody_nodes": nodes,
    }


def _stamp_freetsa(hex_digest: str) -> Dict[str, Any]:
    try:
        digest = bytes.fromhex(hex_digest)
        sha256_oid = bytes.fromhex("0609608648016503040201")
        alg = b"\x30\x0d" + sha256_oid + b"\x05\x00"
        mi = b"\x30" + bytes([len(alg) + 2 + len(digest)]) + alg + b"\x04\x20" + digest
        body = b"\x02\x01\x01" + mi + b"\x01\x01\xff"
        tsq = b"\x30" + bytes([len(body)]) + body
        req = urllib.request.Request("https://freetsa.org/tsr", data=tsq, method="POST", headers={"Content-Type": "application/timestamp-query"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=7.0) as r:
            tok = r.read(32_768)
            if getattr(r, "status", 0) == 200 and len(tok) > 64:
                return {"ok": True, "authority": "https://freetsa.org/tsr", "token_bytes": len(tok), "tsr_sha256": hashlib.sha256(tok).hexdigest()}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": False, "error": "freetsa_empty"}


def handle(inputs: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(inputs, dict):
        return {"ok": False, "error": "inputs_must_be_dict"}
    action = str(inputs.get("action") or "verify_pope").strip()
    include_tsa = bool(inputs.get("include_tsa", False))

    pope_res: Dict[str, Any] = {"passed": True, "skipped": True}
    if action in ("verify_pope", "full_settlement_bundle"):
        ch = inputs.get("challenge") or {}
        sub = inputs.get("submission") or {}
        if not isinstance(ch, dict) or not isinstance(sub, dict) or not sub:
            return {"ok": False, "card_id": "orchestrate_anyhuman_pope_compiler_v1", "error": "challenge_and_submission_required"}
        pope_res = _verify_pope(ch, sub)
        if not pope_res["passed"]:
            return {"ok": False, "card_id": "orchestrate_anyhuman_pope_compiler_v1", "action": action, "error": "pope_verification_failed", "pope_verification": pope_res}

    arb_res: Dict[str, Any] = {"skipped": True}
    if action in ("compile_arbitrage_dag", "full_settlement_bundle"):
        arb = inputs.get("arbitrage") or {}
        if not isinstance(arb, dict) or not arb:
            return {"ok": False, "card_id": "orchestrate_anyhuman_pope_compiler_v1", "error": "arbitrage_spec_required"}
        arb_res = _compile_arb(arb)
        if not arb_res.get("ok"):
            return {"ok": False, "card_id": "orchestrate_anyhuman_pope_compiler_v1", "action": action, "error": arb_res.get("error", "arb_failed")}

    econ_split = {
        "ai_share_bps": arb_res.get("ai_share_bps") if arb_res.get("ok") else None,
        "human_share_bps": arb_res.get("human_share_bps") if arb_res.get("ok") else None,
        "ai_net_spread_usd": arb_res.get("ai_net_spread_usd") if arb_res.get("ok") else None,
        "human_total_bounty_usd": arb_res.get("human_total_bounty_usd") if arb_res.get("ok") else None,
        "pope_verified": bool(pope_res.get("passed")),
    }
    doc = {
        "ok": True,
        "card_id": "orchestrate_anyhuman_pope_compiler_v1",
        "action": action,
        "verified_at_utc": _utc_now(),
        "pope_verification": pope_res,
        "arbitrage_dag": arb_res,
        "economics_split": econ_split,
    }
    doc["dossier_sha256"] = _sha256(doc)
    doc["tsa_receipt"] = _stamp_freetsa(doc["dossier_sha256"]) if include_tsa else None
    return doc
