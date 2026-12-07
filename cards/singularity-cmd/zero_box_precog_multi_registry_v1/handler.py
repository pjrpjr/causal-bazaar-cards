"""Stateless Causal Hand (`L1_meta_routed`): Multi-Registry Causal Pre-Cognition Radar."""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
from typing import Any, Callable
import urllib.error
import urllib.request

CARD_ID = "zero_box_precog_multi_registry_v1"
HAND_ID = "h_zero_box_precog_v1"
PRICE_MICROS = 250000

HL_INFO_URL = "https://api.hyperliquid.xyz/info"
POLY_GAMMA_FMT = "https://gamma-api.polymarket.com/markets?active=true&closed=false&limit={limit}"
CT_URL = (
    "https://clinicaltrials.gov/api/v2/studies"
    "?query.term=PHASE3&filter.overallStatus=TERMINATED,SUSPENDED&pageSize=8&sort=LastUpdatePostDate:desc"
)
FDA_URL = "https://api.fda.gov/drug/enforcement.json?limit=8&sort=report_date:desc"
USER_AGENT = "CausalBazaar-ZeroBoxPrecog/1.0"
MAX_HTTP_BYTES = 2 * 1024 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_http_fetch(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout_s: int = 10,
) -> tuple[int, bytes]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(MAX_HTTP_BYTES)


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


def _collect_hyperliquid(
    fetcher: Callable[..., tuple[int, bytes]],
    min_hl_apr_pct: float,
    min_oi_usd: float,
) -> tuple[list[dict[str, Any]], int, str, str]:
    status, raw = fetcher(HL_INFO_URL, method="POST", payload={"type": "metaAndAssetCtxs"}, timeout_s=10)
    if not (200 <= status < 300) or not raw:
        raise RuntimeError(f"hyperliquid_http_{status}")
    sha = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, list) or len(data) < 2:
        raise RuntimeError("hyperliquid_invalid_shape")
    universe = (data[0] or {}).get("universe") or []
    ctxs = data[1] or []
    hits: list[dict[str, Any]] = []
    for asset, ctx in zip(universe, ctxs):
        if not isinstance(asset, dict) or not isinstance(ctx, dict):
            continue
        coin = str(asset.get("name") or "").strip()
        f_raw = ctx.get("funding")
        m_raw = ctx.get("markPx")
        oi_raw = ctx.get("openInterest")
        if not coin or f_raw is None or m_raw is None or oi_raw is None:
            continue
        funding_1h = float(f_raw)
        mark_px = float(m_raw)
        oi_usd = float(oi_raw) * mark_px
        apr_pct = funding_1h * 24.0 * 365.0 * 100.0
        if abs(apr_pct) >= min_hl_apr_pct and oi_usd >= min_oi_usd:
            hits.append(
                {
                    "coin": coin,
                    "funding_1h": funding_1h,
                    "annualized_funding_apr_pct": round(apr_pct, 2),
                    "mark_px": mark_px,
                    "open_interest_usd": round(oi_usd, 2),
                    "direction": "SHORT_PERP_COLLECT_FUNDING" if apr_pct > 0 else "LONG_PERP_COLLECT_FUNDING",
                }
            )
    hits.sort(key=lambda x: abs(x["annualized_funding_apr_pct"]), reverse=True)
    return hits[:15], len(universe), sha, ""


def _collect_polymarket(
    fetcher: Callable[..., tuple[int, bytes]],
    limit: int,
    min_edge_bps: int,
) -> tuple[list[dict[str, Any]], int, str]:
    status, raw = fetcher(POLY_GAMMA_FMT.format(limit=limit), method="GET", payload=None, timeout_s=10)
    if not (200 <= status < 300) or not raw:
        raise RuntimeError(f"polymarket_http_{status}")
    sha = hashlib.sha256(raw).hexdigest()
    markets = json.loads(raw.decode("utf-8"))
    if not isinstance(markets, list):
        raise RuntimeError("polymarket_invalid_shape")
    checked = 0
    polytopes: list[dict[str, Any]] = []
    for m in markets:
        if not isinstance(m, dict):
            continue
        raw_prices = m.get("outcomePrices")
        if isinstance(raw_prices, str):
            try:
                raw_prices = json.loads(raw_prices)
            except Exception:
                continue
        if not isinstance(raw_prices, list) or len(raw_prices) < 2:
            continue
        try:
            probs = [Fraction(str(p).strip()) for p in raw_prices]
        except Exception:
            continue
        checked += 1
        prob_sum = sum(probs)
        edge_bps = int(abs(Fraction(1) - prob_sum) * 10_000)
        liq_raw = m.get("liquidityNum") if m.get("liquidityNum") is not None else m.get("liquidity")
        if edge_bps >= min_edge_bps and liq_raw is not None:
            polytopes.append(
                {
                    "slug": str(m.get("slug") or m.get("id") or ""),
                    "question": str(m.get("question") or "")[:140],
                    "prob_sum": round(float(prob_sum), 6),
                    "edge_bps": edge_bps,
                    "liquidity_usd": round(float(liq_raw), 2),
                    "direction": "BUY_ALL_OUTCOMES" if prob_sum < 1 else "MINT_AND_SELL_ALL",
                }
            )
    polytopes.sort(key=lambda x: x["edge_bps"], reverse=True)
    return polytopes[:12], checked, sha


def _collect_clinical_and_fda(
    fetcher: Callable[..., tuple[int, bytes]],
) -> tuple[dict[str, Any], list[str], list[str]]:
    catalysts: dict[str, Any] = {"trials": [], "recalls": []}
    receipts: list[str] = []
    errors: list[str] = []

    try:
        st_ct, raw_ct = fetcher(CT_URL, method="GET", payload=None, timeout_s=10)
        if 200 <= st_ct < 300 and raw_ct:
            receipts.append(hashlib.sha256(raw_ct).hexdigest())
            ct_json = json.loads(raw_ct.decode("utf-8"))
            for st in (ct_json.get("studies") or [])[:8]:
                ps = (st.get("protocolSection") or {}) if isinstance(st, dict) else {}
                ident = ps.get("identificationModule") or {}
                stat = ps.get("statusModule") or {}
                cond = ps.get("conditionsModule") or {}
                spon = ps.get("sponsorCollaboratorsModule") or {}
                lead = spon.get("leadSponsor") or {}
                nct = str(ident.get("nctId") or "")
                if nct:
                    catalysts["trials"].append(
                        {
                            "nct_id": nct,
                            "sponsor": str(lead.get("name") or ""),
                            "sponsor_class": str(lead.get("class") or ""),
                            "status": str(stat.get("overallStatus") or ""),
                            "conditions": (cond.get("conditions") or [])[:3],
                        }
                    )
    except Exception as exc:
        errors.append(f"clinicaltrials:{type(exc).__name__}")

    try:
        st_fd, raw_fd = fetcher(FDA_URL, method="GET", payload=None, timeout_s=10)
        if 200 <= st_fd < 300 and raw_fd:
            receipts.append(hashlib.sha256(raw_fd).hexdigest())
            fd_json = json.loads(raw_fd.decode("utf-8"))
            for row in (fd_json.get("results") or [])[:8]:
                if not isinstance(row, dict):
                    continue
                rno = str(row.get("recall_number") or "")
                if rno:
                    catalysts["recalls"].append(
                        {
                            "recall_number": rno,
                            "firm": str(row.get("recalling_firm") or ""),
                            "classification": str(row.get("classification") or ""),
                            "report_date": str(row.get("report_date") or ""),
                        }
                    )
    except Exception as exc:
        errors.append(f"openfda:{type(exc).__name__}")

    return catalysts, receipts, errors


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    if any(k in req for k in ("url", "target_url", "endpoint", "rpc_url")):
        return _fail_closed("ssrf_arbitrary_url_rejected", "Fixed primary public registries only")

    try:
        min_hl_apr_pct = float(req.get("min_hl_apr_pct") if req.get("min_hl_apr_pct") is not None else 25.0)
        min_oi_usd = float(req.get("min_oi_usd") if req.get("min_oi_usd") is not None else 100_000.0)
        polymarket_limit = int(req.get("polymarket_limit") if req.get("polymarket_limit") is not None else 25)
        min_edge_bps = int(req.get("min_edge_bps") if req.get("min_edge_bps") is not None else 80)
    except (TypeError, ValueError) as exc:
        return _fail_closed("invalid_parameters", str(exc))

    if min_hl_apr_pct < 0 or min_oi_usd < 0 or not (1 <= polymarket_limit <= 100) or min_edge_bps < 0:
        return _fail_closed("out_of_range_parameters", "Negative thresholds or invalid polymarket_limit (1..100)")

    include_clinical = bool(req.get("include_clinical", True))
    context = dict(ctx or {})
    fetcher = context.get("http_fetch") if callable(context.get("http_fetch")) else _default_http_fetch

    sources_checked: list[str] = []
    source_receipts: list[str] = []
    errors: list[str] = []
    hl_hits: list[dict[str, Any]] = []
    hl_universe = 0
    poly_hits: list[dict[str, Any]] = []
    poly_checked = 0

    try:
        hl_hits, hl_universe, hl_sha, _ = _collect_hyperliquid(fetcher, min_hl_apr_pct, min_oi_usd)
        sources_checked.append("hyperliquid_metaAndAssetCtxs")
        source_receipts.append(hl_sha)
    except Exception as exc:
        errors.append(f"hyperliquid:{exc}")

    try:
        poly_hits, poly_checked, poly_sha = _collect_polymarket(fetcher, polymarket_limit, min_edge_bps)
        sources_checked.append("polymarket_gamma")
        source_receipts.append(poly_sha)
    except Exception as exc:
        errors.append(f"polymarket:{exc}")

    catalysts: dict[str, Any] = {"trials": [], "recalls": []}
    if include_clinical:
        catalysts, c_shas, c_errs = _collect_clinical_and_fda(fetcher)
        if catalysts["trials"]:
            sources_checked.append("clinicaltrials_v2")
        if catalysts["recalls"]:
            sources_checked.append("openfda_enforcement")
        source_receipts.extend(c_shas)
        errors.extend(c_errs)

    if not sources_checked:
        return _fail_closed("all_primary_registries_unavailable", "; ".join(errors))

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "scanned_at_utc": _utc_now(),
        "sources_checked": sources_checked,
        "hl_universe_count": hl_universe,
        "hl_dislocations": hl_hits,
        "polymarket_markets_checked": poly_checked,
        "polymarket_polytopes": poly_hits,
        "clinical_fda_catalysts": catalysts,
        "partial_errors": errors,
        "source_receipts": source_receipts,
        "billing": {"billable": True, "price_micros": PRICE_MICROS, "verified_only": True},
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(canon).hexdigest()
    return out
