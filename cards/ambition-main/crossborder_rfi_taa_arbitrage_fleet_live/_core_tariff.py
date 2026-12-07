"""Pure Python 3.12+ stdlib statutory tariff, 19 U.S.C. 1313(j)(2) drawback & TAA procurement engine."""

from __future__ import annotations

from contextlib import closing
from datetime import date, datetime, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import re
import socket
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

ALLOWLIST_HOSTS: frozenset[str] = frozenset(
    {
        "hts.usitc.gov",
        "www.federalregister.gov",
        "efts.sec.gov",
        "data.sec.gov",
        "sam.gov",
        "api.ted.europa.eu",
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
FAKE_200_RES = (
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
    s = str(val).strip()
    if not s:
        raise ValueError("empty fraction")
    is_pct = s.endswith("%")
    if is_pct:
        s = s[:-1].strip()
    if s.lower() == "free":
        return Fraction(0)
    f = Fraction(s)
    return (f / 100) if is_pct else f


def normalize_hts(raw: str) -> str:
    return re.sub(r"\D", "", (raw or "").strip())


def format_hts(digits: str) -> str:
    d = normalize_hts(digits)
    if len(d) >= 10:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}.{d[8:10]}"
    if len(d) >= 8:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}"
    return f"{d[:4]}.{d[4:6]}" if len(d) >= 6 else d


def http_fetch(url: str, *, method: str = "GET", body: bytes | None = None, headers: Mapping[str, str] | None = None, timeout: float = 12.0) -> dict[str, Any]:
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

    hdrs = {"User-Agent": "SovereignTariffFleet/1.0 (ops@fastmesh.dev)", "Accept": "application/json, */*"}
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
    for pat in FAKE_200_RES:
        if pat.search(txt[:4096]):
            return {"ok": False, "error": "fake_200_challenge"}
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
    rows = []
    for row in items[:8]:
        g = row.get("general")
        pct = 0.0 if str(g or "").strip().lower() == "free" else None
        if pct is None and g is not None:
            m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", str(g))
            if m:
                pct = float(m.group(1))
        rows.append({
            "htsno": str(row.get("htsno") or "").strip(),
            "hts_digits": normalize_hts(str(row.get("htsno") or "")),
            "description": str(row.get("description") or "").strip(),
            "general_mfn_rate": g,
            "general_mfn_pct": pct,
            "special_rate": row.get("special"),
            "other_rate": row.get("other"),
        })
    return {"ok": True, "rows": rows, "raw_sha256": res["sha256"], "url": url}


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
        })
        if len(filers) >= limit:
            break
    return {"ok": True, "filers": filers, "raw_sha256": res["sha256"]}


def verify_drawback_pairs(imports: Sequence[Mapping[str, Any]], exports: Sequence[Mapping[str, Any]], contingency_bps: int = 2500) -> dict[str, Any]:
    eligible_edges: list[dict[str, Any]] = []
    rejected_edges: list[dict[str, Any]] = []
    rem_imp = {}
    rem_exp = {}
    for imp in imports:
        rem_imp[str(imp["lot_id"])] = int(imp["qty_units"])
    for exp in exports:
        rem_exp[str(exp["lot_id"])] = int(exp["qty_units"])

    for imp in imports:
        i_hts8 = normalize_hts(str(imp["hts_code"]))[:8]
        i_qty = int(imp["qty_units"])
        elig_duty = to_fraction(imp.get("mfn_duty_paid_usd", 0)) + to_fraction(imp.get("sec301_duty_paid_usd", 0)) + to_fraction(imp.get("mpf_hmt_paid_usd", 0))
        excluded = to_fraction(imp.get("ad_cvd_paid_usd", 0)) + to_fraction(imp.get("sec232_paid_usd", 0))
        i_per_unit = (elig_duty / i_qty) if i_qty > 0 else Fraction(0)
        for exp in exports:
            e_hts8 = normalize_hts(str(exp["hts_code"]))[:8]
            days = (date.fromisoformat(str(exp["export_date"])[:10]) - date.fromisoformat(str(imp["import_date"])[:10])).days
            unused = bool(exp.get("unused_in_us", True))
            auth = bool(exp.get("same_party_as_importer", False)) or (
                bool(exp.get("documented_possession_transfer_chain", False)) and bool(exp.get("waiver_19cfr_190_82_signed", False))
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
        "eligible_pairs_count": len(eligible_edges),
        "rejected_pairs_count": len(rejected_edges),
        "optimal_allocations": allocs,
        "total_recoverable_refund_usd": float(round(total_refund, 2)),
        "clearing_fee_usd": float(round(fee, 2)),
        "client_net_recovery_usd": float(round(total_refund - fee, 2)),
        "rejected_audit_log": rejected_edges[:8],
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
) -> dict[str, Any]:
    comp_sum = sum(to_fraction(c["unit_cost_usd"]) for c in components)
    non_orig = sum(
        to_fraction(c["unit_cost_usd"]) for c in components if str(c.get("origin_iso2", "CN")).upper() in NON_TAA_RISK_ISO2
    )
    all_shift = all(bool(c.get("undergoes_tariff_shift", True)) for c in components)
    baseline_duty = total_price * (finished_mfn_rate + finished_sec301_rate)
    hw_floor = comp_sum * Fraction(105, 100)
    proposed_hw = max(hw_floor, total_price - ai_value)
    decouple_ok = standalone_hw and optional_ai and not_cond_sale and proposed_hw >= hw_floor
    customs_val = proposed_hw if decouple_ok else total_price

    routes = []
    # US FTZ (19 CFR 146.65 Sec.301 PF guarded)
    direct_comp_duty = sum(
        to_fraction(c["unit_cost_usd"]) * (to_fraction(c.get("base_mfn_rate", 0)) + to_fraction(c.get("sec301_rate", 0)))
        for c in components
    )
    ftz_duty = sum(
        to_fraction(c["unit_cost_usd"]) * (
            to_fraction(c.get("sec301_rate", 0)) + (finished_mfn_rate if to_fraction(c.get("sec301_rate", 0)) == 0 else to_fraction(c.get("base_mfn_rate", 0)))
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

    for hub in ("CN", "MX", "VN", "SG", "PL"):
        rvc = ((customs_val - non_orig) / customs_val) if customs_val > 0 else Fraction(0)
        substance_ok = local_kwh >= 2000 and local_ftes >= 3
        viol = []
        if hub != "CN":
            if not all_shift:
                viol.append("ROO_TARIFF_SHIFT_FAILED")
            if rvc < Fraction(35, 100):
                viol.append("ROO_RVC_BELOW_35PCT")
            if not substance_ok:
                viol.append("CBP_AI_SUBSTANCE_SHAM")
        shift_ok = (hub != "CN") and not viol
        if hub == "CN" or not shift_ok:
            rate = finished_mfn_rate + finished_sec301_rate
            prog = "CN_SEC301_APPLIES"
        elif hub in FTA_ZERO_RATES:
            rate = Fraction(0)
            prog = FTA_ZERO_RATES[hub]
        else:
            rate = finished_mfn_rate
            prog = "MFN_ORIGIN_SHIFT"
        duty = customs_val * rate
        routes.append({
            "assembly_hub": hub,
            "program": prog,
            "compliant": len(viol) == 0,
            "violations": viol,
            "effective_duty_usd": float(round(duty, 2)),
            "duty_savings_usd": float(round(baseline_duty - duty, 2)),
            "taa_compliant": hub in TAA_DESIGNATED_ISO2 and shift_ok,
            "rvc_pct": float(round(rvc * 100, 2)),
        })
    compliant = [r for r in routes if r["compliant"]]
    best = min(compliant or routes, key=lambda r: r["effective_duty_usd"])
    return {
        "finished_hts": format_hts(finished_hts),
        "baseline_cn_direct_duty_usd": float(round(baseline_duty, 2)),
        "software_decoupling_legal": decouple_ok,
        "customs_value_used_usd": float(round(customs_val, 2)),
        "best_lawful_route": best,
        "all_routes": sorted(routes, key=lambda r: (not r["compliant"], r["effective_duty_usd"])),
    }


def fetch_sam_and_ted(query: str) -> dict[str, Any]:
    sam_url = "https://sam.gov/api/prod/sgs/v1/search/?" + urlencode({
        "index": "opp", "page": "0", "size": "6", "mode": "search",
        "is_active": "true", "notice_type": "r,p,o", "q": query,
    })
    sam_res = http_fetch(sam_url)
    opps: list[dict[str, Any]] = []
    if sam_res.get("ok"):
        try:
            sj = json.loads(sam_res["text"])
            for r in (sj.get("_embedded") or {}).get("results") or []:
                oid = str(r.get("_id") or "")
                ntype = str((r.get("type") or {}).get("value") or r.get("type") or "")
                opps.append({
                    "notice_id": oid,
                    "source": "SAM_GOV",
                    "notice_type": ntype,
                    "title": str(r.get("title") or "").strip(),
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
        body=json.dumps({"query": "publication-date >= 20261101", "fields": ["ND", "TI", "CY", "PD"], "limit": 4}).encode(),
        headers={"Content-Type": "application/json"},
    )
    if ted_res.get("ok"):
        try:
            tj = json.loads(ted_res["text"])
            for n in tj.get("notices") or []:
                ti = n.get("TI") or {}
                title = str(ti.get("eng") or next(iter(ti.values()), "")) if isinstance(ti, dict) else str(ti)
                nd = str(n.get("ND") or "")
                opps.append({
                    "notice_id": nd,
                    "source": "EU_TED",
                    "notice_type": "EU Contract Notice",
                    "title": title[:200],
                    "deadline": str(n.get("PD") or ""),
                    "is_rfi_capture": False,
                    "url": f"https://ted.europa.eu/en/notice/-/detail/{nd}" if nd else "https://ted.europa.eu",
                })
        except Exception:
            pass

    fed_url = "https://www.federalregister.gov/api/v1/documents.json?" + urlencode({"per_page": "4", "conditions[term]": "Section 301 tariff"})
    fed_res = http_fetch(fed_url)
    alerts = []
    if fed_res.get("ok"):
        try:
            fj = json.loads(fed_res["text"])
            for d in fj.get("results") or []:
                alerts.append({
                    "document_number": d.get("document_number"),
                    "publication_date": d.get("publication_date"),
                    "title": d.get("title"),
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
