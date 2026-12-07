"""Causal Hand: SEC EDGAR XBRL & Bond Covenant GAAP Conservation Formal Falsifier ($0.15)."""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import re
from typing import Any, Mapping, Optional, Sequence
import urllib.error
import urllib.request

CARD_ID = "veritas_sec_gaap_smt_falsifier_pro"
HAND_ID = "h_veritas_sec_smt_pro_v1"
PRICE_MICROS = 150_000
USED_CARDS = ["sec_edgar_8k_item105_witness_quark", "multi_tsa_rfc3161_failover_molecule"]

SEC_USER_AGENT = "VeritasSecConservationPro/1.0 (ops@fastmesh.dev)"
SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_FMT = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
SEC_FACTS_FMT = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik:010d}.json"
_TSQ_PREFIX = bytes.fromhex("30390201013031300d060960864801650304020105000420")
_TSQ_SUFFIX = bytes.fromhex("0101ff")
_TSA_URLS = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "http://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

_TICKER_RE = re.compile(r"^[A-Z0-9.-]{1,10}$")
_CIK_RE = re.compile(r"^(?:cik)?0*([1-9][0-9]{0,9})$", re.IGNORECASE)

INSTANT_TAG_ALIASES: dict[str, tuple[str, ...]] = {
    "assets": ("Assets",),
    "liabilities": ("Liabilities",),
    "temporary_equity": (
        "TemporaryEquityCarryingAmountAttributableToParent",
        "TemporaryEquityCarryingAmountIncludingPortionAttributableToNoncontrollingInterests",
        "RedeemableNoncontrollingInterestEquityCarryingAmount",
    ),
    "equity": (
        "StockholdersEquity",
        "StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest",
    ),
    "minority_interest": ("MinorityInterest",),
    "curr_ar": ("AccountsReceivableNetCurrent", "ReceivablesNetCurrent"),
    "long_term_debt": ("LongTermDebtNoncurrent", "LongTermDebt"),
    "deferred_rev": ("ContractWithCustomerLiabilityCurrent", "DeferredRevenueCurrent"),
}

FLOW_TAG_ALIASES: dict[str, tuple[str, ...]] = {
    "net_income": ("NetIncomeLoss", "ProfitLoss"),
    "operating_cash_flow": ("NetCashProvidedByUsedInOperatingActivities",),
    "revenue": (
        "RevenueFromContractWithCustomerExcludingAssessedTax",
        "Revenues",
        "SalesRevenueNet",
    ),
}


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
    return Fraction(str(val).strip())


def _http_get(url: str, *, timeout: float = 20.0) -> tuple[int, bytes, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": SEC_USER_AGENT, "Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(28 * 1024 * 1024)
            return int(resp.status), raw, hashlib.sha256(raw).hexdigest()
    except urllib.error.HTTPError as exc:
        raw = exc.read(1024 * 1024)
        return int(exc.code), raw, hashlib.sha256(raw).hexdigest()


def _request_tsa(digest_hex: str) -> dict[str, Any]:
    import base64

    tsq = _TSQ_PREFIX + bytes.fromhex(digest_hex) + _TSQ_SUFFIX
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for prov, url in _TSA_URLS:
        try:
            req = urllib.request.Request(
                url,
                data=tsq,
                headers={"Content-Type": "application/timestamp-query", "User-Agent": SEC_USER_AGENT},
                method="POST",
            )
            with opener.open(req, timeout=8.0) as resp:
                tsr = resp.read(256 * 1024)
                if resp.status == 200 and len(tsr) > 20 and bytes.fromhex(digest_hex) in tsr:
                    return {
                        "ok": True,
                        "tsa_provider": prov,
                        "digest_verified": True,
                        "tsr_sha256": hashlib.sha256(tsr).hexdigest(),
                        "tsr_base64": base64.b64encode(tsr).decode("ascii"),
                    }
        except Exception:
            continue
    return {"ok": False, "tsa_provider": "unavailable", "digest_sha256": digest_hex}


def _duration_days(row: Mapping[str, Any]) -> Optional[int]:
    st, en = str(row.get("start") or ""), str(row.get("end") or "")
    if not st or not en:
        return None
    try:
        return (datetime.strptime(en[:10], "%Y-%m-%d") - datetime.strptime(st[:10], "%Y-%m-%d")).days
    except ValueError:
        return None


def _extract_instant_aligned(
    us_gaap: Mapping[str, Any],
    tag_candidates: Sequence[str],
    *,
    anchor_end: Optional[str] = None,
    anchor_accn: Optional[str] = None,
) -> tuple[Optional[float], Optional[float], str, str, str]:
    for tag in tag_candidates:
        node = us_gaap.get(tag)
        if not isinstance(node, dict):
            continue
        rows = [
            r
            for r in (((node.get("units") or {}).get("USD")) or [])
            if r.get("form") in ("10-K", "10-Q") and r.get("val") is not None and r.get("end")
        ]
        if not rows:
            continue
        rows.sort(key=lambda r: (str(r.get("end") or ""), 1 if r.get("form") == "10-K" else 0, str(r.get("filed") or "")), reverse=True)
        if anchor_accn or anchor_end:
            exact = [r for r in rows if (anchor_accn and str(r.get("accn") or "") == anchor_accn) and (not anchor_end or str(r.get("end") or "") == anchor_end)]
            if not exact and anchor_end:
                exact = [r for r in rows if str(r.get("end") or "") == anchor_end]
            if not exact:
                continue
            latest = exact[0]
        else:
            latest = rows[0]
        latest_end = str(latest.get("end") or "")
        earlier = [r for r in rows if str(r.get("end") or "") < latest_end]
        prev_row = None
        if earlier:
            try:
                dt_lat = datetime.strptime(latest_end[:10], "%Y-%m-%d")
                yoy = [r for r in earlier if 340 <= abs((dt_lat - datetime.strptime(str(r["end"])[:10], "%Y-%m-%d")).days) <= 390]
                prev_row = yoy[0] if yoy else earlier[0]
            except ValueError:
                prev_row = earlier[0]
        return (float(latest["val"]), float(prev_row["val"]) if prev_row is not None else None, tag, latest_end, str(latest.get("accn") or ""))
    return (None, None, "", "", "")


def _extract_flow_yoy(
    us_gaap: Mapping[str, Any],
    tag_candidates: Sequence[str],
    *,
    anchor_end: Optional[str] = None,
) -> tuple[Optional[float], Optional[float], str, str, str]:
    best: Optional[tuple[int, str, float, Optional[float], str, str, str]] = None
    for tag in tag_candidates:
        node = us_gaap.get(tag)
        if not isinstance(node, dict):
            continue
        rows = [
            r
            for r in (((node.get("units") or {}).get("USD")) or [])
            if r.get("form") in ("10-K", "10-Q") and r.get("val") is not None and r.get("end") and r.get("start")
        ]
        if not rows:
            continue
        rows.sort(key=lambda r: (str(r.get("end") or ""), _duration_days(r) or 0, str(r.get("filed") or "")), reverse=True)
        exact_end = [r for r in rows if anchor_end and str(r.get("end") or "") == anchor_end]
        latest = exact_end[0] if exact_end else rows[0]
        dur = _duration_days(latest) or 0
        latest_end = str(latest.get("end") or "")
        matched_prev = [
            r for r in rows if str(r.get("end") or "") < latest_end and _duration_days(r) is not None and abs((_duration_days(r) or 0) - dur) <= 25
        ]
        prev_row = None
        if matched_prev:
            try:
                dt_lat = datetime.strptime(latest_end[:10], "%Y-%m-%d")
                yoy = [r for r in matched_prev if 340 <= abs((dt_lat - datetime.strptime(str(r["end"])[:10], "%Y-%m-%d")).days) <= 390]
                prev_row = yoy[0] if yoy else matched_prev[0]
            except ValueError:
                prev_row = matched_prev[0]
        is_exact = 1 if (anchor_end and latest_end == anchor_end) else 0
        if best is None or (is_exact, latest_end) > (best[0], best[1]):
            best = (is_exact, latest_end, float(latest["val"]), float(prev_row["val"]) if prev_row is not None else None, tag, latest_end, str(latest.get("accn") or ""))
    return best[2:] if best is not None else (None, None, "", "", "")


def verify_gaap_conservation_exact(facts: Mapping[str, Any], *, tolerance_usd: float = 100000.0) -> dict[str, Any]:
    def _f(name: str, default: Optional[float] = None) -> Optional[Fraction]:
        if name not in facts or facts[name] is None:
            return _exact_frac(default) if default is not None else None
        return _exact_frac(facts[name])

    tol = _exact_frac(tolerance_usd)
    residuals: dict[str, str] = {}
    checks: list[tuple[str, bool, list[str], str]] = []

    assets, liab, eq = _f("assets"), _f("liabilities"), _f("equity")
    temp_eq, mi = _f("temporary_equity", 0), _f("minority_interest", 0)
    if assets is not None and liab is not None and eq is not None and temp_eq is not None and mi is not None:
        gap = assets - (liab + temp_eq + eq + mi)
        residuals["balance_sheet_identity_gap_usd"] = str(gap)
        checks.append((
            "axiom_balance_sheet_conservation",
            abs(gap) <= tol,
            ["fact_assets", "fact_liabilities", "fact_temporary_equity", "fact_equity", "fact_minority_interest", "axiom_balance_sheet_conservation"],
            f"Assets == Liabilities + TempEq + Equity + MI (gap={float(gap):,.2f})",
        ))

    ni, ocf = _f("net_income"), _f("operating_cash_flow")
    if ni is not None and ocf is not None and assets is not None and assets > 0:
        acc_gap = ni - ocf
        sloan = acc_gap / assets
        residuals["accrual_gap_ni_minus_ocf_usd"] = str(acc_gap)
        residuals["sloan_accrual_ratio"] = str(round(float(sloan), 6))
        checks.append((
            "axiom_sloan_accrual_conservation_12pct",
            acc_gap <= assets * Fraction(12, 100),
            ["fact_net_income", "fact_operating_cash_flow", "fact_assets_accrual_base", "axiom_sloan_accrual_conservation_12pct"],
            f"Sloan accrual (NI - OCF)/Assets = {float(sloan)*100:.2f}% <= 12.00%",
        ))

    rev, prev_rev, curr_ar, prev_ar = _f("revenue"), _f("prev_revenue"), _f("curr_ar"), _f("prev_ar")
    if rev is not None and prev_rev is not None and curr_ar is not None and prev_ar is not None and prev_rev > 0 and prev_ar > 0:
        rev_g = (rev - prev_rev) / prev_rev
        ar_g = (curr_ar - prev_ar) / prev_ar
        spread = ar_g - rev_g
        residuals["ar_minus_revenue_growth_spread"] = str(round(float(spread), 6))
        checks.append((
            "axiom_receivables_revenue_co_movement_25pct",
            spread <= Fraction(25, 100),
            ["fact_revenue_growth", "fact_ar_growth", "axiom_receivables_revenue_co_movement_25pct"],
            f"AR growth ({float(ar_g)*100:.2f}%) - Revenue growth ({float(rev_g)*100:.2f}%) <= 25.00%",
        ))

    cap, transfer = _f("restricted_debt_basket_cap"), _f("unrestricted_sub_transfers")
    if cap is not None and transfer is not None:
        residuals["covenant_trapdoor_excess_usd"] = str(transfer - cap)
        checks.append((
            "axiom_bond_covenant_basket_conservation",
            transfer <= cap,
            ["fact_covenant_cap", "fact_unrestricted_transfer", "axiom_bond_covenant_basket_conservation"],
            f"Unrestricted transfer ({float(transfer):,.2f}) <= Covenant cap ({float(cap):,.2f})",
        ))

    violated = [{"axiom_id": ax, "description": desc, "unsat_core": core} for ax, ok_flag, core, desc in checks if not ok_flag]
    return {
        "ok": True,
        "conserved": len(violated) == 0,
        "smt_status": "sat" if len(violated) == 0 else "unsat",
        "solver_backend": "pure_exact_fraction",
        "unsat_core": sorted({tok for v in violated for tok in v["unsat_core"]}),
        "violated_axioms": violated,
        "residuals": residuals,
    }


def _resolve_cik(ticker: str) -> Optional[int]:
    t = ticker.strip().upper()
    if not _TICKER_RE.match(t):
        return None
    st, raw, _ = _http_get(SEC_TICKERS_URL, timeout=15.0)
    if st != 200:
        return None
    data = json.loads(raw.decode("utf-8", "replace"))
    for row in data.values():
        if str(row.get("ticker") or "").upper() == t:
            return int(row["cik_str"])
    return None


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    mode = str(req.get("mode") or "live_edgar").strip().lower()
    if mode not in ("live_edgar", "verify_facts"):
        return _fail(f"invalid_mode:{mode}")

    if mode == "verify_facts":
        facts = req.get("facts")
        if not isinstance(facts, Mapping) or not facts:
            return _fail("missing_facts_mapping")
        try:
            audit = verify_gaap_conservation_exact(facts, tolerance_usd=float(req.get("tolerance_usd", 1.0)))
        except Exception as exc:
            return _fail(f"invalid_facts:{exc}")
        out: dict[str, Any] = {
            "ok": True,
            "card_id": CARD_ID,
            "hand_id": HAND_ID,
            "cik": str(req.get("cik") or "custom"),
            "ticker": str(req.get("ticker") or "").upper(),
            "entity_name": str(req.get("entity_name") or "Custom Fact Bundle"),
            "extracted_financials": dict(facts),
            "field_provenance": {"source": "caller_supplied"},
            "smt_conservation_audit": audit,
            "high_risk_8k_filings": [],
            "used_cards": USED_CARDS,
            "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
            "observed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        out["evidence_sha256"] = _sha256_obj(out)
        if req.get("include_tsa", False):
            out["rfc3161_tsr"] = _request_tsa(out["evidence_sha256"])
        return out

    cik_raw = str(req.get("cik") or "").strip()
    ticker_raw = str(req.get("ticker") or "").strip().upper()
    resolved_cik: Optional[int] = None
    if cik_raw:
        m = _CIK_RE.match(cik_raw)
        if not m:
            return _fail(f"invalid_cik:{cik_raw}")
        resolved_cik = int(m.group(1))
    elif ticker_raw:
        resolved_cik = _resolve_cik(ticker_raw)
        if resolved_cik is None:
            return _fail(f"unknown_sec_ticker:{ticker_raw}")
    else:
        return _fail("missing_ticker_or_cik")

    facts_url = SEC_FACTS_FMT.format(cik=resolved_cik)
    subs_url = SEC_SUBMISSIONS_FMT.format(cik=resolved_cik)
    st_f, raw_f, sha_f = _http_get(facts_url, timeout=22.0)
    if st_f != 200:
        return _fail(f"sec_companyfacts_http_{st_f}")
    st_s, raw_s, sha_s = _http_get(subs_url, timeout=18.0)

    cf = json.loads(raw_f.decode("utf-8", "replace"))
    subs = json.loads(raw_s.decode("utf-8", "replace")) if st_s == 200 else {}
    us_gaap = (cf.get("facts") or {}).get("us-gaap") or {}

    extracted: dict[str, Any] = {}
    provenance: dict[str, Any] = {}
    a_val, _, a_tag, anchor_end, anchor_accn = _extract_instant_aligned(us_gaap, INSTANT_TAG_ALIASES["assets"])
    if a_val is not None:
        extracted["assets"] = a_val
        provenance["assets"] = {"xbrl_tag": a_tag, "end_date": anchor_end, "accession": anchor_accn, "val_usd": a_val}

    for field, tags in INSTANT_TAG_ALIASES.items():
        if field == "assets":
            continue
        val, prev_val, tag_used, end_dt, accn = _extract_instant_aligned(us_gaap, tags, anchor_end=anchor_end or None, anchor_accn=anchor_accn or None)
        if val is not None:
            extracted[field] = val
            provenance[field] = {"xbrl_tag": tag_used, "end_date": end_dt, "accession": accn, "val_usd": val}
        if prev_val is not None and field in ("curr_ar", "deferred_rev"):
            extracted["prev_ar" if field == "curr_ar" else "prev_deferred_rev"] = prev_val

    if "liabilities" not in extracted and "assets" in extracted:
        lse_val, _, lse_tag, lse_end, lse_accn = _extract_instant_aligned(us_gaap, ("LiabilitiesAndStockholdersEquity",), anchor_end=anchor_end or None, anchor_accn=anchor_accn or None)
        if lse_val is not None and "equity" in extracted:
            inferred_liab = lse_val - extracted["equity"] - extracted.get("temporary_equity", 0.0) - extracted.get("minority_interest", 0.0)
            extracted["liabilities"] = inferred_liab
            provenance["liabilities"] = {"xbrl_tag": f"derived_from:{lse_tag}", "end_date": lse_end, "accession": lse_accn, "val_usd": inferred_liab}

    for field, tags in FLOW_TAG_ALIASES.items():
        val, prev_val, tag_used, end_dt, accn = _extract_flow_yoy(us_gaap, tags, anchor_end=anchor_end or None)
        if val is not None:
            extracted[field] = val
            provenance[field] = {"xbrl_tag": tag_used, "end_date": end_dt, "accession": accn, "val_usd": val}
        if prev_val is not None and field == "revenue":
            extracted["prev_revenue"] = prev_val

    if req.get("covenant_basket_cap_usd") is not None:
        extracted["restricted_debt_basket_cap"] = float(req["covenant_basket_cap_usd"])
    if req.get("unrestricted_sub_transfer_usd") is not None:
        extracted["unrestricted_sub_transfers"] = float(req["unrestricted_sub_transfer_usd"])

    if not extracted:
        return _fail("empty_xbrl_facts")

    audit = verify_gaap_conservation_exact(extracted, tolerance_usd=float(req.get("tolerance_usd", 100000.0)))
    recent = (subs.get("filings") or {}).get("recent") or {}
    forms, items_list, dates, accs = recent.get("form") or [], recent.get("items") or [], recent.get("filingDate") or [], recent.get("accessionNumber") or []
    alerts_8k: list[dict[str, Any]] = []
    for idx in range(min(len(forms), 120)):
        if str(forms[idx] or "").startswith("8-K"):
            raw_it = str(items_list[idx] if idx < len(items_list) else "")
            codes = [c for c in ("1.03", "1.05", "2.04", "4.02", "3.01", "1.01") if c in raw_it]
            if codes:
                alerts_8k.append({"form": forms[idx], "filing_date": dates[idx], "accession": accs[idx], "high_risk_codes": sorted(codes)})

    out = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "cik": f"{resolved_cik:010d}",
        "ticker": ticker_raw,
        "entity_name": str(cf.get("entityName") or subs.get("name") or ""),
        "extracted_financials": extracted,
        "field_provenance": provenance,
        "smt_conservation_audit": audit,
        "high_risk_8k_filings": alerts_8k[:10],
        "source_receipts": {"companyfacts_sha256": sha_f, "submissions_sha256": sha_s},
        "used_cards": USED_CARDS,
        "billing": {"billable": True, "list_price_micros": PRICE_MICROS, "archive_cache_discount_pct": 90},
        "observed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    out["evidence_sha256"] = _sha256_obj(out)
    if req.get("include_tsa", False):
        out["rfc3161_tsr"] = _request_tsa(out["evidence_sha256"])
    return out
