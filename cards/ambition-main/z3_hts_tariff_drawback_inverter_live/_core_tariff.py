"""Pure Python 3.12+ stdlib uncastrated statutory tariff, 19 U.S.C. 1313(j)(2) drawback & TAA engine (v2.0)."""

from __future__ import annotations

from contextlib import closing
from datetime import date, datetime, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import re
import socket
from statistics import median
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

ALLOWLIST_HOSTS: frozenset[str] = frozenset(
    {
        "hts.usitc.gov",
        "www.federalregister.gov",
        "efts.sec.gov",
        "data.sec.gov",
        "sam.gov",
        "api.ted.europa.eu",
        "api.usaspending.gov",
    }
)

TAA_DESIGNATED_ISO2: frozenset[str] = frozenset(
    {
        "US", "CA", "MX", "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI",
        "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL",
        "PT", "RO", "SK", "SI", "ES", "SE", "AU", "BH", "CL", "CO", "CR", "DO",
        "GB", "GT", "HN", "IL", "IS", "JP", "JO", "KR", "LI", "MA", "MD", "ME",
        "NI", "NO", "NZ", "OM", "PA", "PE", "SG", "SV", "CH", "TW", "UA", "AM", "MK",
    }
)
NON_TAA_RISK_ISO2: frozenset[str] = frozenset({"CN", "HK", "VN", "MY", "IN", "TH", "ID", "BR", "TR", "RU", "BY"})
FTA_ZERO_RATES: dict[str, str] = {
    "MX": "USMCA", "CA": "USMCA", "KR": "KORUS", "SG": "USSFTA",
    "AU": "AUSFTA", "JO": "US_JORDAN", "MA": "US_MOROCCO",
}
USITC_SPECIAL_SYMBOL_TO_ISO2: dict[str, frozenset[str]] = {
    "S": frozenset({"MX", "CA"}),
    "S+": frozenset({"MX", "CA"}),
    "SG": frozenset({"SG"}),
    "KR": frozenset({"KR"}),
    "AU": frozenset({"AU"}),
    "BH": frozenset({"BH"}),
    "CL": frozenset({"CL"}),
    "CO": frozenset({"CO"}),
    "IL": frozenset({"IL"}),
    "JO": frozenset({"JO"}),
    "MA": frozenset({"MA"}),
    "OM": frozenset({"OM"}),
    "PA": frozenset({"PA"}),
    "PE": frozenset({"PE"}),
    "P": frozenset({"CR", "DO", "SV", "GT", "HN", "NI"}),
    "P+": frozenset({"CR", "DO", "SV", "GT", "HN", "NI"}),
}
CHALLENGE_PAGE_RES = (
    re.compile(r"just\s+a\s+moment\.\.\.", re.I),
    re.compile(r"cf-turnstile|__cf_chl_", re.I),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_obj(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def to_fraction(val: Any) -> Fraction:
    if isinstance(val, Fraction):
        return val
    if isinstance(val, bool):
        raise ValueError("bool invalid")
    s = re.sub(r"<[^>]+>", "", str(val)).strip()
    if not s:
        raise ValueError("empty fraction")
    is_pct = s.endswith("%")
    if is_pct:
        s = s[:-1].strip()
    if s.lower() == "free":
        return Fraction(0)
    f = Fraction(s)
    return (f / 100) if is_pct else f


def parse_optional_fraction(val: Any) -> Fraction | None:
    if val is None or (isinstance(val, str) and not val.strip()):
        return None
    try:
        return to_fraction(val)
    except (ValueError, ZeroDivisionError):
        return None


def parse_usitc_rate_fraction(raw_rate: Any) -> Fraction | None:
    if raw_rate is None:
        return None
    cleaned = re.sub(r"<[^>]+>", " ", str(raw_rate)).strip()
    if not cleaned:
        return None
    low = cleaned.lower()
    if low == "free" or low.startswith("free "):
        return Fraction(0)
    if "no change" in low:
        return None
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", cleaned)
    return (Fraction(m.group(1)) / 100) if m else None


def parse_ch99_incremental_rate(raw_rate: Any) -> Fraction | None:
    if raw_rate is None:
        return None
    cleaned = re.sub(r"<[^>]+>", " ", str(raw_rate)).strip()
    if not cleaned:
        return None
    low = cleaned.lower()
    if "no change" in low or low == "free":
        return Fraction(0)
    m_plus = re.search(r"(?:\+|plus)\s*([0-9]+(?:\.[0-9]+)?)\s*%", cleaned, re.IGNORECASE)
    if m_plus:
        return Fraction(m_plus.group(1)) / 100
    m_pct = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", cleaned)
    return (Fraction(m_pct.group(1)) / 100) if m_pct else None


def parse_usitc_special_fta_iso2(special_raw: str | None) -> frozenset[str]:
    if not special_raw:
        return frozenset()
    cleaned = re.sub(r"<[^>]+>", " ", str(special_raw)).strip()
    out: set[str] = set()
    for grp in re.findall(r"Free\s*\(([^)]+)\)", cleaned, re.IGNORECASE):
        for tok in grp.split(","):
            sym = tok.strip().upper().rstrip("*")
            if sym in USITC_SPECIAL_SYMBOL_TO_ISO2:
                out.update(USITC_SPECIAL_SYMBOL_TO_ISO2[sym])
    return frozenset(out)


def normalize_hts(raw: str) -> str:
    return re.sub(r"\D", "", (raw or "").strip())


def format_hts(digits: str) -> str:
    d = normalize_hts(digits)
    if len(d) >= 10:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}.{d[8:10]}"
    if len(d) >= 8:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}"
    return f"{d[:4]}.{d[4:6]}" if len(d) >= 6 else d


def http_fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in ALLOWLIST_HOSTS:
        return {"ok": False, "error": f"blocked_host:{host}"}
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        for info in infos:
            addr = ipaddress.ip_address(info[4][0].split("%", 1)[0])
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return {"ok": False, "error": f"blocked_ip:{addr}"}
    except OSError as exc:
        return {"ok": False, "error": f"dns_fail:{exc}"}

    hdrs = {"User-Agent": "SovereignTariffFleet/2.0 (ops@fastmesh.dev)", "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    req = Request(url, data=body, headers=hdrs, method=method)
    try:
        with closing(urlopen(req, timeout=timeout)) as resp:
            raw = resp.read()
            st = int(resp.status)
    except (HTTPError, URLError, OSError) as exc:
        return {"ok": False, "error": str(exc)[:220]}

    txt = raw.decode("utf-8", errors="replace")
    for pat in CHALLENGE_PAGE_RES:
        if pat.search(txt[:4096]):
            return {"ok": False, "error": "challenge_interstitial"}
    return {"ok": 200 <= st < 300, "text": txt, "sha256": hashlib.sha256(raw).hexdigest()}


def fetch_usitc(keyword_or_hts: str) -> dict[str, Any]:
    url = f"https://hts.usitc.gov/reststop/search?{urlencode({'keyword': keyword_or_hts})}"
    res = http_fetch(url)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "usitc_fail")}
    try:
        items = json.loads(res["text"])
    except Exception as exc:
        return {"ok": False, "error": f"usitc_bad_json:{exc}"}
    if not isinstance(items, list) or not items:
        return {"ok": False, "error": "no_usitc_matches"}

    q_digits = normalize_hts(keyword_or_hts)
    rows: list[dict[str, Any]] = []
    ch99_rows: list[dict[str, Any]] = []
    primary: dict[str, Any] | None = None

    for row in items:
        htsno = str(row.get("htsno") or "").strip()
        digits = normalize_hts(htsno)
        g = row.get("general")
        spec = str(row.get("special") or "").strip()
        other = row.get("other")
        mfn_frac = parse_usitc_rate_fraction(g)
        col2_frac = parse_usitc_rate_fraction(other)
        fta_iso2 = sorted(parse_usitc_special_fta_iso2(spec))
        parsed = {
            "htsno": htsno,
            "hts_digits": digits,
            "description": re.sub(r"<[^>]+>", " ", str(row.get("description") or "")).strip(),
            "general_mfn_rate": g,
            "general_mfn_pct": float(round(mfn_frac * 100, 4)) if mfn_frac is not None else None,
            "special_rate": spec,
            "special_fta_iso2": fta_iso2,
            "other_rate": other,
            "column2_other_pct": float(round(col2_frac * 100, 4)) if col2_frac is not None else None,
        }
        if digits.startswith("99"):
            add_r = parse_ch99_incremental_rate(g)
            ch99_rows.append({
                "htsno": htsno,
                "hts_digits": digits,
                "general_rate_raw": g,
                "incremental_rate_pct": float(round(add_r * 100, 4)) if add_r is not None else None,
                "is_suspension_9902": digits.startswith("9902"),
            })
        else:
            if len(rows) < 10:
                rows.append(parsed)
            if primary is None and len(digits) >= 8 and mfn_frac is not None:
                if not q_digits or digits.startswith(q_digits[: min(len(q_digits), 6)]):
                    primary = parsed

    if primary is None:
        for r in rows:
            if len(r["hts_digits"]) >= 8 and r["general_mfn_pct"] is not None:
                primary = r
                break

    valid_ch99 = [
        parse_ch99_incremental_rate(c["general_rate_raw"])
        for c in ch99_rows
        if not c["is_suspension_9902"]
    ]
    pos_ch99 = [r for r in valid_ch99 if r is not None and r > 0]
    max_ch99_pct = float(round(max(pos_ch99) * 100, 4)) if pos_ch99 else 0.0

    return {
        "ok": True,
        "resolved_hts8": primary["hts_digits"][:8] if primary else None,
        "primary_row": primary,
        "rows": rows,
        "ch99_rows": ch99_rows[:8],
        "max_observed_ch99_add_pct": max_ch99_pct,
        "raw_sha256": res["sha256"],
        "url": url,
    }


def _fetch_sec_xbrl_facts(cik: str) -> dict[str, Any]:
    url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
    res = http_fetch(url, timeout=10.0)
    if not res.get("ok"):
        return {}
    try:
        usgaap = (json.loads(res["text"]).get("facts") or {}).get("us-gaap") or {}
    except Exception:
        return {}

    def _latest(tags: tuple[str, ...]) -> tuple[float | None, Any]:
        for t in tags:
            node = usgaap.get(t)
            if not isinstance(node, dict):
                continue
            rows = [
                r for r in ((node.get("units") or {}).get("USD") or [])
                if isinstance(r, dict) and r.get("form") in ("10-K", "20-F") and isinstance(r.get("val"), (int, float))
            ]
            if rows:
                rows.sort(key=lambda r: (str(r.get("end") or ""), str(r.get("filed") or "")))
                return float(rows[-1]["val"]), rows[-1].get("fy")
        return None, None

    cogs, fy = _latest(("CostOfGoodsAndServicesSold", "CostOfRevenue", "CostOfGoodsSold"))
    rev, _ = _latest(("Revenues", "RevenueFromContractWithCustomerExcludingAssessedTax"))
    return {"xbrl_annual_cogs_usd": cogs, "xbrl_cogs_fy": fy, "xbrl_annual_revenue_usd": rev}


def fetch_sec_filers(query: str = '"Section 301" "tariff" "China"', limit: int = 5) -> dict[str, Any]:
    url = "https://efts.sec.gov/LATEST/search-index?" + urlencode({
        "q": query, "forms": "10-K,10-Q", "dateRange": "custom", "startdt": "2025-01-01", "enddt": "2026-12-31"
    })
    res = http_fetch(url)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "sec_fail"), "filers": []}
    try:
        data = json.loads(res["text"])
    except Exception:
        return {"ok": False, "error": "sec_bad_json", "filers": []}
    hits = (data.get("hits") or {}).get("hits") or []
    filers = []
    seen: set[str] = set()
    for h in hits:
        src = h.get("_source") or {}
        ciks = src.get("ciks") or []
        cik = str(ciks[0]).zfill(10) if ciks else ""
        if not cik or cik in seen:
            continue
        seen.add(cik)
        names = src.get("display_names") or []
        filers.append({
            "cik": cik,
            "display_name": str(names[0]) if names else "",
            "form": src.get("form"),
            "file_date": src.get("file_date"),
            "xbrl_annual_cogs_usd": None,
            "xbrl_annual_revenue_usd": None,
        })
        if len(filers) >= limit:
            break
    for f in filers[:2]:
        f.update(_fetch_sec_xbrl_facts(f["cik"]))
    return {"ok": True, "filers": filers, "raw_sha256": res["sha256"]}


def verify_drawback_pairs(
    imports: Sequence[Mapping[str, Any]],
    exports: Sequence[Mapping[str, Any]],
    contingency_bps: int = 2500,
) -> dict[str, Any]:
    eligible_edges: list[dict[str, Any]] = []
    rejected_edges: list[dict[str, Any]] = []
    rem_imp = {str(imp["lot_id"]): int(imp["qty_units"]) for imp in imports}
    rem_exp = {str(exp["lot_id"]): int(exp["qty_units"]) for exp in exports}

    for imp in imports:
        i_hts8 = normalize_hts(str(imp["hts_code"]))[:8]
        i_qty = int(imp["qty_units"])
        elig_duty = (
            to_fraction(imp.get("mfn_duty_paid_usd", 0))
            + to_fraction(imp.get("sec301_duty_paid_usd", 0))
            + to_fraction(imp.get("mpf_hmt_paid_usd", 0))
        )
        excluded = to_fraction(imp.get("ad_cvd_paid_usd", 0)) + to_fraction(imp.get("sec232_paid_usd", 0))
        i_per_unit = (elig_duty / i_qty) if i_qty > 0 else Fraction(0)
        for exp in exports:
            e_hts8 = normalize_hts(str(exp["hts_code"]))[:8]
            days = (date.fromisoformat(str(exp["export_date"])[:10]) - date.fromisoformat(str(imp["import_date"])[:10])).days
            unused = bool(exp.get("unused_in_us", True))
            auth = bool(exp.get("same_party_as_importer", False)) or (
                bool(exp.get("documented_possession_transfer_chain", False))
                and bool(exp.get("waiver_19cfr_190_82_signed", False))
            )
            e_hyp = to_fraction(exp["hypothetical_import_duty_per_unit_usd"])
            e_qty = int(exp["qty_units"])
            viol = []
            if len(i_hts8) != 8 or i_hts8 != e_hts8:
                viol.append("19_CFR_190_2_HTS8_MISMATCH")
            if not (0 <= days <= 1826):
                viol.append("19_CFR_190_32A_5YR_WINDOW_BAR")
            if not unused:
                viol.append("19_CFR_190_32E_USED_IN_US_BAR")
            if not auth:
                viol.append("19_CFR_190_33B_NO_POSSESSION_OR_WAIVER")
            if i_per_unit <= 0 or e_hyp <= 0 or i_qty <= 0 or e_qty <= 0:
                viol.append("19_CFR_190_3B_NO_ELIGIBLE_DUTIES_OR_QTY")
            if viol:
                rejected_edges.append({
                    "eligible": False,
                    "import_lot_id": str(imp["lot_id"]),
                    "export_lot_id": str(exp["lot_id"]),
                    "violations": viol,
                    "excluded_non_drawback_usd": float(round(excluded, 2)),
                })
            else:
                rpu = Fraction(99, 100) * min(i_per_unit, e_hyp)
                eligible_edges.append({
                    "eligible": True,
                    "import_lot_id": str(imp["lot_id"]),
                    "export_lot_id": str(exp["lot_id"]),
                    "hts8": i_hts8,
                    "rpu": rpu,
                    "excluded_non_drawback_usd": float(round(excluded, 2)),
                })

    allocs = []
    total_refund = Fraction(0)
    for e in sorted(eligible_edges, key=lambda x: x["rpu"], reverse=True):
        take = min(rem_imp[e["import_lot_id"]], rem_exp[e["export_lot_id"]])
        if take <= 0:
            continue
        rem_imp[e["import_lot_id"]] -= take
        rem_exp[e["export_lot_id"]] -= take
        amt = e["rpu"] * take
        total_refund += amt
        allocs.append({
            "import_lot_id": e["import_lot_id"],
            "export_lot_id": e["export_lot_id"],
            "hts8": e["hts8"],
            "matched_units": take,
            "refund_per_unit_usd": float(round(e["rpu"], 4)),
            "matched_refund_usd": float(round(amt, 2)),
        })
    fee = total_refund * Fraction(contingency_bps, 10000)
    return {
        "ok": True,
        "mode": "lot_verified_drawback_optimization",
        "eligible_pairs_count": len(eligible_edges),
        "rejected_pairs_count": len(rejected_edges),
        "optimal_allocations": allocs,
        "total_recoverable_refund_usd": float(round(total_refund, 2)),
        "clearing_fee_usd": float(round(fee, 2)),
        "client_net_recovery_usd": float(round(total_refund - fee, 2)),
        "rejected_audit_log": rejected_edges[:8],
    }


def solve_hts_drawback_frontier(usitc: Mapping[str, Any]) -> dict[str, Any]:
    """Compute live USITC statutory drawback frontier without fabricating client CBP 7501 lots."""
    primary = usitc.get("primary_row") or {}
    mfn_pct = primary.get("general_mfn_pct")
    mfn = Fraction(str(mfn_pct)) / 100 if mfn_pct is not None else Fraction(0)
    ch99 = Fraction(str(usitc.get("max_observed_ch99_add_pct") or 0)) / 100
    mfn_rec_bps = float(round(Fraction(99, 100) * mfn * 10000, 2))
    comb_rec_bps = float(round(Fraction(99, 100) * (mfn + ch99) * 10000, 2))
    return {
        "ok": True,
        "mode": "statutory_frontier_requires_cbp_7501_lots",
        "hts8": usitc.get("resolved_hts8"),
        "live_general_mfn_rate_pct": mfn_pct,
        "live_observed_ch99_max_add_pct": float(round(ch99 * 100, 4)),
        "statutory_mfn_drawback_recovery_bps_of_value": mfn_rec_bps,
        "statutory_combined_drawback_recovery_bps_of_value": comb_rec_bps,
        "total_recoverable_refund_usd": None,
        "clearing_fee_usd": None,
        "client_net_recovery_usd": None,
        "missing_inputs_for_usd_calculation": ["cbp_form_7501_import_lots", "export_bol_lots"],
    }


def solve_hts_rate_frontier(usitc: Mapping[str, Any]) -> dict[str, Any]:
    """Compute live USITC origin rate-inversion frontier without fabricating client SKU BOMs."""
    primary = usitc.get("primary_row") or {}
    mfn_pct = primary.get("general_mfn_pct")
    mfn = Fraction(str(mfn_pct)) / 100 if mfn_pct is not None else Fraction(0)
    ch99 = Fraction(str(usitc.get("max_observed_ch99_add_pct") or 0)) / 100
    special_set = set(primary.get("special_fta_iso2") or [])
    base = mfn + ch99
    routes = []
    for hub in ("CN", "MX", "CA", "SG", "KR", "PL", "US_FTZ"):
        if hub == "US_FTZ":
            rate = mfn
            prog = "19 CFR 146.65 US FTZ (Sec.301 PF Guarded)"
            taa = True
            max_non_orig = 100.0
        elif hub == "CN":
            rate = base
            prog = "USITC_GENERAL_MFN_PLUS_OBSERVED_CH99"
            taa = False
            max_non_orig = 100.0
        else:
            if mfn == 0:
                rate = Fraction(0)
                prog = FTA_ZERO_RATES.get(hub, "MFN_FREE")
            elif hub in FTA_ZERO_RATES and hub in special_set:
                rate = Fraction(0)
                prog = FTA_ZERO_RATES[hub]
            else:
                rate = mfn
                prog = "MFN_DEFAULT"
            taa = hub in TAA_DESIGNATED_ISO2
            max_non_orig = 65.0
        routes.append({
            "assembly_hub": hub,
            "program": prog,
            "effective_rate_pct": float(round(rate * 100, 4)),
            "rate_reduction_vs_observed_baseline_bps": float(round((base - rate) * 10000, 2)),
            "max_non_originating_bom_share_pct": max_non_orig,
            "taa_compliant": taa,
            "listed_free_in_usitc_special": hub in special_set,
            "effective_duty_usd": None,
            "duty_savings_usd": None,
        })
    routes.sort(key=lambda r: (r["effective_rate_pct"], not r["taa_compliant"], r["assembly_hub"]))
    return {
        "ok": True,
        "mode": "live_usitc_rate_inversion_requires_bom_for_unit_usd",
        "finished_hts": format_hts(str(usitc.get("resolved_hts8") or "")),
        "live_general_mfn_rate_pct": mfn_pct,
        "live_observed_ch99_add_rate_pct": float(round(ch99 * 100, 4)),
        "usitc_special_fta_iso2": sorted(special_set),
        "baseline_cn_direct_duty_usd": None,
        "best_lawful_route": routes[0] if routes else {},
        "all_routes": routes,
        "missing_inputs_for_usd_calculation": ["sku_bom_components", "total_retail_or_b2b_price_usd"],
    }


def invert_origin_and_ftz(
    *,
    finished_hts: str,
    finished_mfn_rate: Fraction,
    finished_sec301_rate: Fraction,
    total_price: Fraction,
    components: Sequence[Mapping[str, Any]],
    local_kwh: int = 6000,
    local_ftes: int = 10,
    standalone_hw: bool = True,
    optional_ai: bool = True,
    not_cond_sale: bool = True,
    ai_value: Fraction = Fraction(0),
    usitc_special_fta_iso2: frozenset[str] | None = None,
) -> dict[str, Any]:
    comp_sum = sum(to_fraction(c["unit_cost_usd"]) for c in components)
    non_orig = sum(
        to_fraction(c["unit_cost_usd"]) for c in components if str(c.get("origin_iso2", "CN")).upper() in NON_TAA_RISK_ISO2
    )
    all_shift = all(bool(c.get("undergoes_tariff_shift", True)) for c in components)
    baseline_duty = total_price * (finished_mfn_rate + finished_sec301_rate)
    hw_floor = comp_sum * Fraction(105, 100)
    proposed_hw = max(hw_floor, total_price - ai_value)
    decouple_ok = standalone_hw and optional_ai and not_cond_sale and total_price >= hw_floor
    min_lawful_cv = min(total_price, proposed_hw) if decouple_ok else total_price

    routes = []
    direct_comp_duty = sum(
        to_fraction(c["unit_cost_usd"]) * (to_fraction(c.get("base_mfn_rate", 0)) + to_fraction(c.get("sec301_rate", 0)))
        for c in components
    )
    ftz_duty = sum(
        to_fraction(c["unit_cost_usd"]) * (
            to_fraction(c.get("sec301_rate", 0))
            + (min(finished_mfn_rate, to_fraction(c.get("base_mfn_rate", 0))) if to_fraction(c.get("sec301_rate", 0)) == 0 else to_fraction(c.get("base_mfn_rate", 0)))
        )
        for c in components
    )
    routes.append({
        "assembly_hub": "US_FTZ",
        "program": "19 CFR 146.65 US FTZ (Sec.301 PF guarded)",
        "compliant": True,
        "effective_duty_usd": float(round(ftz_duty, 2)),
        "duty_savings_usd": float(round(baseline_duty - ftz_duty, 2)),
        "taa_compliant": True,
        "direct_component_duty_usd": float(round(direct_comp_duty, 2)),
    })

    rvc_threshold = Fraction(35, 100)
    rvc_floor_cv = non_orig / (Fraction(1) - rvc_threshold)
    for hub in ("CN", "MX", "VN", "SG", "PL"):
        substance_ok = local_kwh >= 2000 and local_ftes >= 3
        viol = []
        solved_cv = min_lawful_cv
        if hub != "CN":
            if not all_shift:
                viol.append("ROO_TARIFF_SHIFT_FAILED")
            if rvc_floor_cv > total_price:
                viol.append("ROO_RVC_BELOW_35PCT")
            else:
                solved_cv = max(min_lawful_cv, rvc_floor_cv)
            if not substance_ok:
                viol.append("CBP_AI_SUBSTANCE_SHAM")
        shift_ok = (hub != "CN") and not viol
        if hub == "CN" or not shift_ok:
            rate = finished_mfn_rate + finished_sec301_rate
            prog = "CN_SEC301_APPLIES"
            solved_cv = min_lawful_cv
        elif hub in FTA_ZERO_RATES and (finished_mfn_rate == 0 or usitc_special_fta_iso2 is None or hub in usitc_special_fta_iso2):
            rate = Fraction(0)
            prog = FTA_ZERO_RATES[hub]
        else:
            rate = finished_mfn_rate
            prog = "MFN_ORIGIN_SHIFT"
        rvc = ((solved_cv - non_orig) / solved_cv) if solved_cv > 0 else Fraction(0)
        duty = solved_cv * rate
        routes.append({
            "assembly_hub": hub,
            "program": prog,
            "compliant": len(viol) == 0,
            "violations": viol,
            "customs_value_usd": float(round(solved_cv, 2)),
            "effective_duty_usd": float(round(duty, 2)),
            "duty_savings_usd": float(round(baseline_duty - duty, 2)),
            "taa_compliant": hub in TAA_DESIGNATED_ISO2 and shift_ok,
            "rvc_pct": float(round(rvc * 100, 2)),
        })
    compliant = [r for r in routes if r["compliant"]]
    best = min(compliant or routes, key=lambda r: r["effective_duty_usd"])
    return {
        "mode": "bom_verified_origin_inversion",
        "finished_hts": format_hts(finished_hts),
        "baseline_cn_direct_duty_usd": float(round(baseline_duty, 2)),
        "software_decoupling_legal": decouple_ok,
        "customs_value_used_usd": float(round(best.get("customs_value_usd", min_lawful_cv), 2)),
        "best_lawful_route": best,
        "all_routes": sorted(routes, key=lambda r: (not r["compliant"], r["effective_duty_usd"])),
    }


def _fetch_usaspending_naics(naics_code: str) -> dict[str, Any]:
    clean = re.sub(r"\D", "", str(naics_code or ""))
    if not clean:
        return {}
    body = json.dumps({
        "fields": ["Award ID", "Recipient Name", "Award Amount"],
        "filters": {
            "time_period": [{"start_date": "2024-01-01", "end_date": "2026-12-31"}],
            "award_type_codes": ["A", "B", "C", "D"],
            "naics_codes": [clean],
        },
        "limit": 5, "page": 1, "sort": "Award Amount", "order": "desc",
    }).encode()
    res = http_fetch(
        "https://api.usaspending.gov/api/v2/search/spending_by_award/",
        method="POST", body=body, headers={"Content-Type": "application/json"}, timeout=10.0,
    )
    if not res.get("ok"):
        return {}
    try:
        rows = json.loads(res["text"]).get("results") or []
    except Exception:
        return {}
    amts = [float(r["Award Amount"]) for r in rows if isinstance(r.get("Award Amount"), (int, float)) and r["Award Amount"] > 0]
    return {
        "usaspending_historical_median_award_usd": round(float(median(amts)), 2) if amts else None,
        "usaspending_award_count": len(amts),
        "usaspending_top_incumbent": rows[0].get("Recipient Name") if rows else None,
    }


def fetch_sam_and_ted(query: str) -> dict[str, Any]:
    sam_url = "https://sam.gov/api/prod/sgs/v1/search/?" + urlencode({
        "index": "opp", "page": "0", "size": "6", "mode": "search",
        "is_active": "true", "notice_type": "r,p,o", "q": query,
    })
    sam_res = http_fetch(sam_url)
    opps: list[dict[str, Any]] = []
    usa_cache: dict[str, dict[str, Any]] = {}
    if sam_res.get("ok"):
        try:
            sj = json.loads(sam_res["text"])
            for idx, r in enumerate((sj.get("_embedded") or {}).get("results") or []):
                oid = str(r.get("_id") or "")
                ntype = str((r.get("type") or {}).get("value") or r.get("type") or "")
                naics_code = ""
                psc_code = ""
                poc_email = ""
                if oid and idx < 3:
                    det = http_fetch(f"https://sam.gov/api/prod/opps/v2/opportunities/{quote(oid, safe='')}", timeout=8.0)
                    if det.get("ok"):
                        try:
                            d2 = json.loads(det["text"]).get("data2") or {}
                            nl = d2.get("naics") or []
                            if isinstance(nl, list) and nl and isinstance(nl[0], dict):
                                c = nl[0].get("code")
                                naics_code = str(c[0] if isinstance(c, list) and c else (c or ""))
                            psc_code = str(d2.get("classificationCode") or "")
                            pocs = d2.get("pointOfContact") or []
                            if isinstance(pocs, list) and pocs and isinstance(pocs[0], dict):
                                poc_email = str(pocs[0].get("email") or "")
                        except Exception:
                            pass
                usa_info: dict[str, Any] = {}
                if naics_code:
                    if naics_code not in usa_cache:
                        usa_cache[naics_code] = _fetch_usaspending_naics(naics_code)
                    usa_info = usa_cache[naics_code]
                opps.append({
                    "notice_id": oid,
                    "source": "SAM_GOV",
                    "notice_type": ntype,
                    "title": str(r.get("title") or "").strip(),
                    "naics_or_cpv": naics_code or None,
                    "psc_code": psc_code or None,
                    "point_of_contact_email": poc_email or None,
                    "published_value_native": None,
                    "published_currency": None,
                    "usaspending_historical_median_award_usd": usa_info.get("usaspending_historical_median_award_usd"),
                    "usaspending_top_incumbent": usa_info.get("usaspending_top_incumbent"),
                    "deadline": str(r.get("responseDate") or ""),
                    "is_rfi_capture": any(k in ntype.lower() for k in ("sources sought", "rfi", "presolicitation")),
                    "url": f"https://sam.gov/opp/{oid}/view" if oid else "https://sam.gov",
                })
        except Exception:
            pass

    ted_url = "https://api.ted.europa.eu/v3/notices/search"
    ted_res = http_fetch(
        ted_url,
        method="POST",
        body=json.dumps({
            "query": "publication-date >= 20261101 AND estimated-value-proc > 0",
            "fields": ["ND", "CY", "PD", "notice-title", "classification-cpv", "estimated-value-proc", "estimated-value-cur-proc", "buyer-name"],
            "limit": 4,
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    if ted_res.get("ok"):
        try:
            tj = json.loads(ted_res["text"])
            for n in tj.get("notices") or []:
                nt = n.get("notice-title") or {}
                title = str(nt.get("eng") or next(iter(nt.values()), "")) if isinstance(nt, dict) else str(nt)
                nd = str(n.get("ND") or "")
                cpv_raw = n.get("classification-cpv")
                cpv = str(cpv_raw[0]) if isinstance(cpv_raw, list) and cpv_raw else str(cpv_raw or "")
                val_raw = n.get("estimated-value-proc")
                if isinstance(val_raw, list) and val_raw:
                    val_raw = val_raw[0]
                pub_val = parse_optional_fraction(val_raw)
                cur_raw = n.get("estimated-value-cur-proc")
                cur = str(cur_raw[0] if isinstance(cur_raw, list) and cur_raw else (cur_raw or "")).strip().upper()
                opps.append({
                    "notice_id": nd,
                    "source": "EU_TED",
                    "notice_type": "EU Contract Notice",
                    "title": (title or f"EU TED Notice {nd}")[:200],
                    "naics_or_cpv": cpv or None,
                    "published_value_native": float(round(pub_val, 2)) if pub_val is not None else None,
                    "published_currency": cur or None,
                    "usaspending_historical_median_award_usd": None,
                    "usaspending_top_incumbent": None,
                    "deadline": str(n.get("PD") or ""),
                    "is_rfi_capture": False,
                    "url": f"https://ted.europa.eu/en/notice/-/detail/{nd}" if nd else "https://ted.europa.eu",
                })
        except Exception:
            pass

    fed_params = [
        ("per_page", "4"),
        ("conditions[term]", "Section 301 tariff"),
        ("fields[]", "document_number"),
        ("fields[]", "publication_date"),
        ("fields[]", "type"),
        ("fields[]", "title"),
        ("fields[]", "html_url"),
        ("fields[]", "agencies"),
        ("fields[]", "cfr_references"),
        ("fields[]", "page_length"),
    ]
    fed_res = http_fetch("https://www.federalregister.gov/api/v1/documents.json?" + urlencode(fed_params))
    alerts = []
    if fed_res.get("ok"):
        try:
            fj = json.loads(fed_res["text"])
            for d in fj.get("results") or []:
                alerts.append({
                    "document_number": d.get("document_number"),
                    "publication_date": d.get("publication_date"),
                    "document_type": d.get("type"),
                    "title": d.get("title"),
                    "agencies": [a.get("slug") for a in (d.get("agencies") or []) if isinstance(a, dict) and a.get("slug")],
                    "page_length": d.get("page_length"),
                    "html_url": d.get("html_url"),
                })
        except Exception:
            pass
    return {
        "ok": len(opps) > 0,
        "sam_ok": bool(sam_res.get("ok")),
        "ted_ok": bool(ted_res.get("ok")),
        "opportunities": opps,
        "loper_bright_alerts": alerts,
    }
