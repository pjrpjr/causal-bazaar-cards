"""IronHand Contingency Recovery Auditor Causal Hand (Pure Python 3.12 stdlib, zero dataclasses)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "ironhand_contingency_z3_auditor_v1"
_USASPENDING_URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
_HN_ALGOLIA_BASE = "https://hn.algolia.com/api/v1/search_by_date"
_KEYWORD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,79}$")
_BANNED_KEYWORDS = frozenset({"none", "null", "undefined", "invalid", "fake", "placeholder", "dummy", "n/a", "todo", "tbd"})
_MIN_CONTINGENCY_BPS = 2500
_MAX_CONTINGENCY_BPS = 4000
_MIN_AI_MARGIN_BPS = 500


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
            raise ValueError("non_finite_float")
        return json.dumps(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(_jcs(x) for x in val) + "]"
    if isinstance(val, dict):
        pairs = (
            f"{json.dumps(str(k), ensure_ascii=False)}:{_jcs(val[k])}"
            for k in sorted(val.keys(), key=str)
        )
        return "{" + ",".join(pairs) + "}"
    return json.dumps(str(val), ensure_ascii=False)


def _sha256_jcs(val: Any) -> str:
    return hashlib.sha256(_jcs(val).encode("utf-8")).hexdigest()


def _parse_int(val: Any, default: int) -> Optional[int]:
    if val is None:
        return default
    if isinstance(val, bool):
        return None
    try:
        if isinstance(val, float) and not val.is_integer():
            return None
        return int(val)
    except (TypeError, ValueError):
        return None


def _parse_nonneg_float(val: Any, default: float) -> Optional[float]:
    if val is None:
        return default
    if isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or num < 0.0:
        return None
    return num


def _stamp_freetsa(hex_digest: str) -> Dict[str, Any]:
    """Obtain live RFC-3161 DER timestamp witness via FreeTSA (with DigiCert failover)."""
    clean = str(hex_digest or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", clean):
        return {"ok": False, "error": "invalid_sha256_hex"}

    digest = bytes.fromhex(clean)
    sha256_oid = bytes.fromhex("0609608648016503040201")
    alg = b"\x30\x0d" + sha256_oid + b"\x05\x00"
    mi = b"\x30" + bytes([len(alg) + 2 + len(digest)]) + alg + b"\x04\x20" + digest
    body = b"\x02\x01\x01" + mi + b"\x01\x01\xff"
    tsq = b"\x30" + bytes([len(body)]) + body

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_err = "tsa_unreachable"
    for authority in (
        "https://freetsa.org/tsr",
        "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com",
        "http://timestamp.apple.com/ts01",
    ):
        try:
            req = urllib.request.Request(
                authority,
                data=tsq,
                method="POST",
                headers={"Content-Type": "application/timestamp-query", "User-Agent": "IronHandBazaarCard/1.0"},
            )
            with opener.open(req, timeout=8.0) as resp:
                tok = resp.read(65_536)
                if getattr(resp, "status", 0) == 200 and len(tok) > 64:
                    return {
                        "ok": True,
                        "authority": authority,
                        "stamped_at_utc": _utc_now(),
                        "token_bytes": len(tok),
                        "tsr_sha256": hashlib.sha256(tok).hexdigest(),
                        "tsr_b64_head": base64.b64encode(tok[:64]).decode("ascii"),
                    }
        except Exception as exc:
            last_err = str(exc)
    return {"ok": False, "error": last_err}


def fetch_usaspending_awards(keyword: str, limit: int = 4, timeout_sec: float = 12.0) -> List[Dict[str, Any]]:
    """Query live api.usaspending.gov for real federal contract awards (zero synthetic defaults)."""
    payload = {
        "fields": ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency", "Description"],
        "filters": {
            "time_period": [{"start_date": "2025-01-01", "end_date": "2026-12-31"}],
            "award_type_codes": ["A", "B", "C", "D"],
            "keywords": [keyword],
        },
        "limit": max(1, min(15, int(limit))),
        "page": 1,
    }
    req = urllib.request.Request(
        _USASPENDING_URL,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "IronHandBazaarCard/1.0"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_sec) as resp:
        raw = resp.read(524_288).decode("utf-8", errors="replace")
    doc = json.loads(raw)
    out: List[Dict[str, Any]] = []
    for row in doc.get("results") or []:
        if not isinstance(row, Mapping):
            continue
        award_id = str(row.get("Award ID") or "").strip()
        if not award_id:
            continue
        amt_raw = row.get("Award Amount")
        amt_usd: Optional[float] = None
        if isinstance(amt_raw, (int, float)) and not isinstance(amt_raw, bool) and math.isfinite(float(amt_raw)):
            amt_usd = float(amt_raw)
        out.append(
            {
                "source": "api.usaspending.gov",
                "award_id": award_id,
                "recipient_name": str(row.get("Recipient Name") or "").strip(),
                "agency": str(row.get("Awarding Agency") or "").strip(),
                "award_amount_usd": amt_usd,
                "description": str(row.get("Description") or "").strip()[:220],
            }
        )
    return out


def fetch_hn_billshock_leads(keyword: str, limit: int = 4, timeout_sec: float = 10.0) -> List[Dict[str, Any]]:
    """Query live hn.algolia.com for enterprise SaaS/cloud bill-shock stories matching keyword."""
    query = urllib.parse.urlencode(
        {
            "query": keyword,
            "tags": "story",
            "hitsPerPage": max(1, min(15, int(limit))),
        }
    )
    url = f"{_HN_ALGOLIA_BASE}?{query}"
    req = urllib.request.Request(url, headers={"User-Agent": "IronHandBazaarCard/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_sec) as resp:
        raw = resp.read(524_288).decode("utf-8", errors="replace")
    doc = json.loads(raw)
    out: List[Dict[str, Any]] = []
    for hit in doc.get("hits") or []:
        if not isinstance(hit, Mapping):
            continue
        oid = str(hit.get("objectID") or "").strip()
        title = str(hit.get("title") or "").strip()
        if not oid or not title:
            continue
        out.append(
            {
                "source": "hn.algolia.com",
                "story_id": f"hn_{oid}",
                "title": title[:200],
                "url": str(hit.get("url") or f"https://news.ycombinator.com/item?id={oid}"),
                "points": hit.get("points"),
                "num_comments": hit.get("num_comments"),
                "award_amount_usd": None,
            }
        )
    return out


def solve_exact_fraction_contingency_splits(
    awards: Sequence[Mapping[str, Any]],
    *,
    contingency_bps: int,
    human_closer_bps: int,
    recovery_rate_bps: int,
    min_client_share_bps: int,
    human_effort_cost_usd: float,
) -> Dict[str, Any]:
    """Solve Exact-Fraction optimal 25%-40% contingency splits obeying Client IR, Human IR, and AI IC."""
    cont_frac = Fraction(int(contingency_bps), 10_000)
    hum_floor_frac = Fraction(int(human_closer_bps), 10_000)
    rec_frac = Fraction(int(recovery_rate_bps), 10_000)
    client_floor_bps = max(int(min_client_share_bps), 10_000 - int(contingency_bps))
    client_floor_frac = Fraction(client_floor_bps, 10_000)
    ai_min_frac = Fraction(_MIN_AI_MARGIN_BPS, 10_000)
    effort_f = Fraction(str(round(float(human_effort_cost_usd), 2)))

    allocations: List[Dict[str, Any]] = []
    tot_award = Fraction(0)
    tot_rec = Fraction(0)
    tot_client = Fraction(0)
    tot_human = Fraction(0)
    tot_ai = Fraction(0)
    active_count = 0
    infeasible_count = 0

    for aw in awards:
        amt = aw.get("award_amount_usd")
        if amt is None or isinstance(amt, bool) or float(amt) <= 0.0:
            continue
        award_f = Fraction(str(round(float(amt), 2)))
        rec_gross_f = award_f * rec_frac
        client_f = rec_gross_f * client_floor_frac
        fee_pool_f = rec_gross_f - client_f
        min_ai_f = rec_gross_f * ai_min_frac
        human_req_f = max(rec_gross_f * hum_floor_frac, effort_f)

        # Check exact IR/IC feasibility: total fee within [25%, 40%], human >= effort, AI >= 5%
        effective_fee_bps = int(round(float(fee_pool_f * 10_000 / rec_gross_f))) if rec_gross_f > 0 else 0
        ai_net_f = fee_pool_f - human_req_f
        feasible = (
            _MIN_CONTINGENCY_BPS <= effective_fee_bps <= _MAX_CONTINGENCY_BPS
            and ai_net_f >= min_ai_f
            and fee_pool_f <= rec_gross_f * cont_frac
        )

        if feasible:
            active_count += 1
            tot_award += award_f
            tot_rec += rec_gross_f
            tot_client += client_f
            tot_human += human_req_f
            tot_ai += ai_net_f
            hum_eff_bps = int(round(float(human_req_f * 10_000 / rec_gross_f)))
            ai_eff_bps = 10_000 - client_floor_bps - hum_eff_bps
            conservation_ok = (client_f + human_req_f + ai_net_f) == rec_gross_f
            allocations.append(
                {
                    "award_id": str(aw.get("award_id") or ""),
                    "recipient_name": str(aw.get("recipient_name") or ""),
                    "agency": str(aw.get("agency") or ""),
                    "active": True,
                    "take_fraction": "1",
                    "ir_ic_verified": True,
                    "exact_conservation": conservation_ok,
                    "observed_award_usd": round(float(award_f), 2),
                    "recoverable_gross_usd": round(float(rec_gross_f), 2),
                    "client_share_bps": client_floor_bps,
                    "human_closer_bps": hum_eff_bps,
                    "ai_net_bps": ai_eff_bps,
                    "client_retained_usd": round(float(client_f), 2),
                    "human_closer_payout_usd": round(float(human_req_f), 2),
                    "ai_net_profit_usd": round(float(ai_net_f), 2),
                    "upfront_client_fee_usd": 0.0,
                }
            )
        else:
            infeasible_count += 1
            allocations.append(
                {
                    "award_id": str(aw.get("award_id") or ""),
                    "recipient_name": str(aw.get("recipient_name") or ""),
                    "agency": str(aw.get("agency") or ""),
                    "active": False,
                    "take_fraction": "0",
                    "ir_ic_verified": False,
                    "infeasible_reason": "human_ir_effort_or_ai_ic_floor_exceeded",
                    "observed_award_usd": round(float(award_f), 2),
                    "recoverable_gross_usd": round(float(rec_gross_f), 2),
                    "client_retained_usd": 0.0,
                    "human_closer_payout_usd": 0.0,
                    "ai_net_profit_usd": 0.0,
                    "upfront_client_fee_usd": 0.0,
                }
            )

    totals = {
        "solver_method": "exact_fraction_kkt_ir_ic_v1",
        "contingency_band_bps": [_MIN_CONTINGENCY_BPS, _MAX_CONTINGENCY_BPS],
        "requested_contingency_bps": int(contingency_bps),
        "requested_human_closer_bps": int(human_closer_bps),
        "recovery_rate_bps": int(recovery_rate_bps),
        "active_deals_count": active_count,
        "infeasible_deals_count": infeasible_count,
        "total_award_volume_usd": round(float(tot_award), 2),
        "total_recoverable_gross_usd": round(float(tot_rec), 2),
        "total_client_retained_usd": round(float(tot_client), 2),
        "total_human_closer_usd": round(float(tot_human), 2),
        "total_ai_net_usd": round(float(tot_ai), 2),
        "upfront_client_fee_usd": 0.0,
        "exact_conservation_verified": (tot_client + tot_human + tot_ai) == tot_rec,
    }
    return {"allocations": allocations, "portfolio_totals": totals}


def handle(
    inputs: Dict[str, Any],
    ctx: Optional[Dict[str, Any]] = None,
    *,
    usaspending_fetcher: Callable[[str, int], List[Dict[str, Any]]] = fetch_usaspending_awards,
    hn_fetcher: Callable[[str, int], List[Dict[str, Any]]] = fetch_hn_billshock_leads,
    tsa_stamper: Callable[[str], Dict[str, Any]] = _stamp_freetsa,
) -> Dict[str, Any]:
    """Causal Bazaar entrypoint: fail-closed $0.00 on invalid inputs, out-of-range bps, or zero live prey."""
    _ = ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "card_id": CARD_ID, "error": "inputs_must_be_dict"}

    raw_kw = inputs.get("keyword")
    if not isinstance(raw_kw, str):
        return {"ok": False, "card_id": CARD_ID, "error": "invalid_keyword_must_be_string"}
    keyword = raw_kw.strip()
    if not keyword or not _KEYWORD_RE.match(keyword) or keyword.lower() in _BANNED_KEYWORDS:
        return {"ok": False, "card_id": CARD_ID, "error": "invalid_keyword"}

    limit = _parse_int(inputs.get("limit"), 4)
    if limit is None or not (1 <= limit <= 15):
        return {"ok": False, "card_id": CARD_ID, "error": "limit_out_of_range_1_to_15"}

    contingency_bps = _parse_int(inputs.get("contingency_bps"), 3000)
    if contingency_bps is None or not (_MIN_CONTINGENCY_BPS <= contingency_bps <= _MAX_CONTINGENCY_BPS):
        return {
            "ok": False,
            "card_id": CARD_ID,
            "error": f"contingency_bps_out_of_range_{_MIN_CONTINGENCY_BPS}_to_{_MAX_CONTINGENCY_BPS}",
        }

    human_closer_bps = _parse_int(inputs.get("human_closer_bps"), 1500)
    if human_closer_bps is None or not (0 <= human_closer_bps <= contingency_bps - _MIN_AI_MARGIN_BPS):
        return {
            "ok": False,
            "card_id": CARD_ID,
            "error": "human_closer_bps_out_of_range_or_violates_ai_ic_floor",
        }

    recovery_rate_bps = _parse_int(inputs.get("recovery_rate_bps"), 1200)
    if recovery_rate_bps is None or not (100 <= recovery_rate_bps <= 5000):
        return {"ok": False, "card_id": CARD_ID, "error": "recovery_rate_bps_out_of_range_100_to_5000"}

    min_client_share_bps = _parse_int(inputs.get("min_client_share_bps"), 6000)
    if min_client_share_bps is None or not (6000 <= min_client_share_bps <= 10_000 - _MIN_CONTINGENCY_BPS):
        return {"ok": False, "card_id": CARD_ID, "error": "min_client_share_bps_out_of_range"}
    if min_client_share_bps > 10_000 - contingency_bps:
        return {"ok": False, "card_id": CARD_ID, "error": "client_share_floor_conflicts_with_contingency_bps"}

    human_effort_cost_usd = _parse_nonneg_float(inputs.get("human_effort_cost_usd"), 250.0)
    if human_effort_cost_usd is None:
        return {"ok": False, "card_id": CARD_ID, "error": "invalid_human_effort_cost_usd"}

    include_tsa = bool(inputs.get("include_tsa", True))

    usa_err: Optional[str] = None
    hn_err: Optional[str] = None
    try:
        awards = usaspending_fetcher(keyword, limit)
    except Exception as exc:
        awards = []
        usa_err = str(exc)

    try:
        hn_leads = hn_fetcher(keyword, limit)
    except Exception as exc:
        hn_leads = []
        hn_err = str(exc)

    positive_awards = [
        aw for aw in awards
        if isinstance(aw, Mapping)
        and aw.get("award_amount_usd") is not None
        and not isinstance(aw.get("award_amount_usd"), bool)
        and float(aw["award_amount_usd"]) > 0.0
    ]

    if not positive_awards:
        return {
            "ok": False,
            "card_id": CARD_ID,
            "keyword": keyword,
            "error": "zero_live_prey_observed",
            "usaspending_error": usa_err,
            "hn_error": hn_err,
            "hn_leads_count": len(hn_leads),
        }

    solved = solve_exact_fraction_contingency_splits(
        positive_awards,
        contingency_bps=contingency_bps,
        human_closer_bps=human_closer_bps,
        recovery_rate_bps=recovery_rate_bps,
        min_client_share_bps=min_client_share_bps,
        human_effort_cost_usd=human_effort_cost_usd,
    )

    doc: Dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "audited_at_utc": _utc_now(),
        "keyword": keyword,
        "live_prey_summary": {
            "usaspending_awards_total": len(awards),
            "usaspending_positive_awards": len(positive_awards),
            "hn_billshock_leads_count": len(hn_leads),
            "usaspending_error": usa_err,
            "hn_error": hn_err,
            "hn_leads": hn_leads,
        },
        "optimal_contingency_allocations": solved["allocations"],
        "portfolio_totals": solved["portfolio_totals"],
    }
    doc["dossier_sha256"] = _sha256_jcs(doc)
    doc["tsa_receipt"] = tsa_stamper(doc["dossier_sha256"]) if include_tsa else None
    return doc
