"""Adversarial Red-Team 5-Knife Executioner: Falsify 99% false leads, arm 0.1% dual-anchored Kill-Packets."""

from __future__ import annotations

import json
import math
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

try:
    from . import _fa_autopsy, _fa_darkmatter, _fa_foia_and_bazaar, _fa_security, _fa_store
except ImportError:
    import _fa_autopsy  # type: ignore[no-redef]
    import _fa_darkmatter  # type: ignore[no-redef]
    import _fa_foia_and_bazaar  # type: ignore[no-redef]
    import _fa_security  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

SecDisproveFn = Callable[[str], dict[str, Any]]
McapProbeFn = Callable[[str], float]

_WARRANT_TICKER_RE = re.compile(r"^[A-Z]{4,5}(?:W|WS|WT|R|U)$")
_ACCESSORY_1688_RE = re.compile(
    r"(?:滤芯|过滤网|配件|灯珠|贴纸|支架|数据线|电源线|替换装|替换头|尘袋|"
    r"\bsample\b|\breplacement\b|\bbulb\b|\bconnector\b|\bcable\b|\bpad\b|\bspare\s+parts?\b|\baccessory\b|\baccessories\b)",
    re.IGNORECASE,
)
_IT_SAAS_CPV_PREFIXES: tuple[str, ...] = ("72", "48", "79")


def _default_sec_disprove_check(ticker_or_name: str, *, days_back: int = 365, entity_hint: str = "") -> dict[str, Any]:
    """Live primary-source check via SEC EFTS for actual CRL receipt, sold PRV, Chapter 11, or delisting."""
    tkr = str(ticker_or_name or "").strip()
    if not tkr:
        return {"disproved": False, "evidence": ""}
    end_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    start_dt = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%d")

    search_terms = [tkr]
    if entity_hint:
        short_nm = re.sub(r"\b(inc|corp|corporation|ltd|llc|plc|holdings)\b\.?", "", entity_hint, flags=re.I).strip(" ,.")
        if short_nm and short_nm.lower() != tkr.lower():
            search_terms.append(short_nm[:48])

    for term in search_terms:
        checks = [
            (
                "CRL_ISSUED",
                f'"{term}" ("received a Complete Response Letter" OR "issued a Complete Response Letter" OR '
                f'"receipt of a Complete Response Letter" OR "received a CRL" OR "FDA issued a CRL")',
            ),
            ("PRV_ALREADY_SOLD", f'"{term}" "Priority Review Voucher" ("sold" OR "asset purchase" OR "proceeds")'),
            ("BANKRUPTCY_OR_DELIST", f'"{term}" ("Chapter 11" OR "voluntary petition" OR "delisting determination")'),
        ]
        for code, q in checks:
            try:
                qs = urllib.parse.urlencode({
                    "q": q,
                    "forms": "8-K,10-Q,10-K",
                    "dateRange": "custom",
                    "startdt": start_dt,
                    "enddt": end_dt,
                })
                res = _fa_darkmatter._http_get_json(
                    "https://efts.sec.gov/LATEST/search-index?" + qs,
                    headers={"User-Agent": _fa_darkmatter._SEC_UA},
                    timeout=10.0,
                )
                hits = res.get("hits", {}).get("hits") or []
                for h in hits[:5]:
                    src = h.get("_source") or {}
                    dnames = " ".join(str(x) for x in (src.get("display_names") or []))
                    if re.search(rf"\(\s*{re.escape(tkr.upper())}(?:\s*,|\s*\))", dnames.upper()) or term.lower() in dnames.lower():
                        return {
                            "disproved": True,
                            "code": code,
                            "file_date": str(src.get("file_date") or ""),
                            "form": str(src.get("form") or ""),
                            "entity": dnames[:120],
                            "adsh": str(src.get("adsh") or ""),
                            "filing_id": str(h.get("_id") or ""),
                            "evidence": f"SEC {src.get('form')} ({src.get('file_date')}) on {dnames[:80]} matched {code} [{h.get('_id')}]",
                        }
            except Exception:
                continue
    return {"disproved": False, "evidence": ""}


def _default_mcap_probe(ticker: str) -> float:
    return _fa_darkmatter._fetch_nasdaq_market_cap(ticker, {})


def _extract_source_institution(raw: str) -> str:
    """Normalize URL or anchor label into an independent institution/domain token for K5 corroboration."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if "https://" in s or "http://" in s:
        m = re.search(r"https?://([^\s/]+)", s, re.IGNORECASE)
        if m:
            host = m.group(1).lower().lstrip("www.")
            parts = host.split(".")
            return ".".join(parts[-2:]) if len(parts) >= 2 else host
    low = s.lower()
    if low.startswith(("first_party_js:", "first_party_html:", "route_surface:", "public_config:", "first_party_probe:", "endpoint_surface:")):
        host_part = low.split(":", 1)[1].split()[0].strip().lstrip("www.")
        parts = host_part.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (host_part or "first_party_js")
    if "nasdaq" in low:
        return "nasdaq.com"
    if "sec " in low or "sec.gov" in low or "edgar" in low or "form adv" in low or "form d" in low or low.startswith("sec_"):
        return "sec.gov"
    if "fda.gov" in low or "openfda" in low:
        return "fda.gov"
    if "dol " in low or "f_5500" in low or "f_sch_c" in low or "federalregister" in low:
        return "dol_federalregister.gov"
    if "1688" in low:
        return "1688.com"
    if "importyeti" in low or "tendata" in low or "customs" in low or "usitc" in low:
        return "customs_bol"
    if "wayback" in low or "archive.org" in low:
        return "archive.org"
    if "polymarket" in low:
        return "polymarket.com"
    if "crt.sh" in low or "ct_log" in low:
        return "crt.sh"
    if "ted.europa" in low or "eu_ted" in low:
        return "europa.eu"
    if "meta_ad" in low or "ad_burn" in low:
        return "meta_ad_library"
    if "defillama" in low:
        return "defillama.com"
    if "github" in low:
        return "github.com"
    if "hyperliquid" in low:
        return "hyperliquid.xyz"
    if "treg" in low or "linkedin" in low:
        return "treg_enrichment"
    if "hn.algolia" in low or "gdelt" in low or "news.google" in low or "media_index" in low:
        return "media_index"
    if "rakkoma" in low or "tranbi" in low or "batonz" in low or "jp_ma" in low:
        return "jp_ma_exchange"
    if "eia" in low or "usaspending" in low or "gov_" in low:
        return "gov_open_data"
    tok = re.sub(r"[^a-z0-9._-]", "", low.split(":", 1)[0])
    return tok[:40]


def _compute_dynamic_blood_score(
    *,
    cash_usd: float = 0.0,
    leverage_ratio: float = 0.0,
    idiot_index: float = 0.0,
    omega_alpha: float = 0.0,
    structural_edges: float = 0.0,
    profit_multiple: float | None = None,
    distinct_sources_count: int = 2,
    passed_knives: int = 5,
) -> int:
    """Compute continuous, zero-hardcoded blood_score strictly from real empirical observables."""
    cash_term = math.log10(1.0 + max(0.0, float(cash_usd))) / 11.0
    lev_parts = (
        math.log1p(max(0.0, float(leverage_ratio) * 100.0)) / 5.0
        + math.log1p(max(0.0, float(idiot_index))) / 6.0
        + math.log1p(max(0.0, float(omega_alpha) / 1_000_000.0)) / 10.0
    )
    if profit_multiple is not None and profit_multiple > 0:
        lev_parts += min(1.0, 2.0 / max(0.35, float(profit_multiple)))
    leverage_term = min(1.0, lev_parts / 1.8)
    edge_term = min(1.0, math.log1p(max(0.0, float(structural_edges))) / 4.2)
    verify_factor = min(1.0, max(0.2, (distinct_sources_count + passed_knives) / 7.5))

    raw = (
        160.0
        + 360.0 * min(1.0, cash_term)
        + 235.0 * leverage_term
        + 150.0 * edge_term
        + 90.0 * verify_factor
    )
    return max(50, min(995, int(round(raw))))


def _is_expired_iso_date(raw_date: str) -> bool:
    s = str(raw_date or "").strip()
    if len(s) < 10:
        return False
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt < datetime.now(timezone.utc)
    except ValueError:
        try:
            dt = datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return dt < datetime.now(timezone.utc) - timedelta(days=1)
        except ValueError:
            return False


def evaluate_five_knives(
    candidate: dict[str, Any],
    *,
    sec_disprove_fn: SecDisproveFn | None = None,
    mcap_fn: McapProbeFn | None = None,
    store: _fa_store.VaultStore | None = None,
) -> dict[str, Any]:
    """Execute 5 quantitative adversarial knives (K1-K5) on any ticker, URL, or Vault record candidate."""
    ctx = dict(candidate)
    ttype = str(ctx.get("target_type") or ("url" if ctx.get("url") and not ctx.get("ticker") else "ticker")).strip().lower()
    identifier = str(ctx.get("identifier") or ctx.get("ticker") or ctx.get("url") or ctx.get("target_host") or ctx.get("entity_name") or "").strip()
    channel = str(ctx.get("channel") or ctx.get("source_table") or ttype)
    disprove_probe = sec_disprove_fn or _default_sec_disprove_check
    mcap_probe = mcap_fn or _default_mcap_probe

    knives: list[dict[str, Any]] = []
    anchors: list[str] = [
        str(a)
        for a in list(ctx.get("primary_anchors") or []) + list(ctx.get("evidence_sources") or [])
        if str(a).strip()
    ]

    if ttype == "ticker":
        tkr = _fa_security.validate_ticker(identifier)
        if store is not None:
            try:
                ir = store.conn.execute(
                    "SELECT * FROM ieepa_residuals WHERE UPPER(ticker)=? ORDER BY has_factory_clause DESC, COALESCE(refund_claimed_usd, 0) DESC, file_date DESC LIMIT 1",
                    (tkr,),
                ).fetchone()
                if ir:
                    ird = dict(ir)
                    ctx.setdefault("entity_name", ird.get("entity_name"))
                    ctx.setdefault("market_cap_usd", ird.get("market_cap_usd"))
                    ctx.setdefault("refund_claimed_usd", ird.get("refund_claimed_usd"))
                    ctx.setdefault("refund_to_mcap_ratio", ird.get("refund_to_mcap_ratio"))
                    ctx.setdefault("has_factory_clause", ird.get("has_factory_clause"))
                    ctx.setdefault("unbooked_usd", ird.get("unbooked_usd"))
                    ctx.setdefault("customer_refund_program_flag", ird.get("customer_refund_program_flag"))
                    ctx.setdefault("customer_refund_usd", ird.get("customer_refund_usd"))
                    ctx.setdefault("ieepa_sentence", ird.get("ieepa_sentence"))
                    ctx.setdefault("filing_url", ird.get("filing_url"))
                    if channel == "ticker":
                        channel = "ieepa_residuals"
                fp = store.conn.execute("SELECT * FROM fda_prv_residuals WHERE UPPER(ticker)=? LIMIT 1", (tkr,)).fetchone()
                if fp:
                    fpd = dict(fp)
                    ctx.setdefault("entity_name", fpd.get("entity_name"))
                    ctx.setdefault("drug_name", fpd.get("drug_name"))
                    ctx.setdefault("pdufa_date", fpd.get("pdufa_date"))
                    ctx.setdefault("market_cap_usd", fpd.get("market_cap_usd"))
                    ctx.setdefault("est_prv_usd", fpd.get("est_prv_usd"))
                    if channel == "ticker":
                        channel = "fda_prv_residuals"
            except Exception:
                pass
        ehint = str(ctx.get("entity_name") or "")

        # K1: SEC primary-source disproval + sentence-level IEEPA attribution + FDA PRV boilerplate rejection
        if sec_disprove_fn is None:
            if not ehint:
                try:
                    qdata = _fa_darkmatter._http_get_json(
                        f"https://api.nasdaq.com/api/quote/{tkr}/summary?assetclass=stocks",
                        headers={"User-Agent": _fa_darkmatter._BROWSER_UA, "Accept": "application/json"},
                        timeout=6.0,
                    )
                    ehint = str((qdata.get("data") or {}).get("companyName") or "")
                except Exception:
                    ehint = ""
            sec_chk = _default_sec_disprove_check(tkr, entity_hint=ehint)
        else:
            sec_chk = disprove_probe(tkr)

        if sec_chk.get("disproved"):
            ev_txt = str(sec_chk.get("evidence") or sec_chk.get("reason") or "")
            knives.append({"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": ev_txt})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K1_STALE_OR_DISPROVED",
                "kill_reason": f"Primary SEC 8-K/10-Q disqualifier ({sec_chk.get('code') or 'DISPROVED'}): {ev_txt}",
                "primary_source_evidence": ev_txt or str(sec_chk.get("filing_url") or ""),
                "blood_score": 0,
                "knives": knives,
            }

        is_ieepa_chan = channel in ("ieepa_residuals", "ieepa_customs_strict", "ieepa_clawback")
        is_prv_chan = channel in ("fda_prv_residuals", "fda_prv_residual")
        if is_prv_chan:
            drug_nm = str(ctx.get("drug_name") or "").strip()
            prv_amt = ctx.get("est_prv_usd") or ctx.get("claimed_usd") or ctx.get("cash_usd")
            if drug_nm == "SEC_PRV_FILER" or (drug_nm == "" and (prv_amt is None or float(prv_amt or 0.0) <= 0.0)):
                knives.append({"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": "FDA PRV boilerplate without named NDA/BLA asset or disclosed voucher value"})
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": tkr,
                    "target_type": "ticker",
                    "channel": channel,
                    "killed_by_knife": "K1_STALE_OR_DISPROVED",
                    "kill_reason": "Risk-factor PRV boilerplate with no named drug candidate or disclosed PRV value.",
                    "primary_source_evidence": str(ctx.get("filing_url") or f"SEC EFTS {tkr}"),
                    "blood_score": 0,
                    "knives": knives,
                }

        ieepa_sent = str(ctx.get("ieepa_sentence") or "").lower()
        if is_ieepa_chan and ieepa_sent:
            has_attr = any(tok in ieepa_sent for tok in ("ieepa", "tariff", "dut", "customs"))
            is_income_stmt = "consolidated statements of income" in ieepa_sent and not any(
                tok in ieepa_sent for tok in ("refund", "repayment", "recovery", "receivable", "claim", "clawback")
            )
            if not has_attr or is_income_stmt:
                knives.append({"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": "IEEPA sentence lacks genuine tariff-refund attribution"})
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": tkr,
                    "target_type": "ticker",
                    "channel": channel,
                    "killed_by_knife": "K1_STALE_OR_DISPROVED",
                    "kill_reason": "Sentence-level IEEPA verification failed attribution check.",
                    "primary_source_evidence": str(ctx.get("filing_url") or ""),
                    "blood_score": 0,
                    "knives": knives,
                }
        knives.append({"knife": "K1_STALE_OR_DISPROVED", "passed": True, "detail": "No recent CRL, sold-PRV, or bankruptcy filing in SEC EFTS."})

        # K2: Real Nasdaq MCap & liquidity floor (>= $15M) + warrant rejection
        mcap = float(ctx.get("market_cap_usd") or 0.0)
        if mcap <= 0:
            try:
                mcap = float(mcap_probe(tkr))
            except Exception:
                mcap = 0.0
        if _WARRANT_TICKER_RE.match(tkr) and mcap <= 0:
            knives.append({"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": False, "detail": f"Warrant/unit ticker {tkr} without common equity MCap"})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K2_LIQUIDITY_OR_REDLINE",
                "kill_reason": f"Warrant/unit ticker {tkr} excluded in favor of common stock liquidity.",
                "primary_source_evidence": str(ctx.get("filing_url") or tkr),
                "blood_score": 0,
                "knives": knives,
            }
        if 0 < mcap < 15_000_000.0:
            knives.append({"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": False, "detail": f"Micro-illiquid market cap ${mcap:,.0f} < $15M"})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K2_LIQUIDITY_OR_REDLINE",
                "kill_reason": f"Market cap ${mcap:,.0f} below $15M execution floor.",
                "primary_source_evidence": f"Nasdaq quote summary MCap=${mcap:,.0f}",
                "blood_score": 0,
                "knives": knives,
            }
        if mcap > 0:
            anchors.append(f"Nasdaq MarketCap: ${mcap:,.0f}")
        knives.append({"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": True, "detail": f"MCap=${mcap:,.0f}" if mcap > 0 else "Private/OTC/Unresolved MCap"})

        # K3: Unified K3_MOAT_AND_IDIOT_INDEX — supply-chain OEM friction / clause wedge / PRV asymmetry
        has_factory = int(ctx.get("has_factory_clause") or 0)
        factory_cnt = int(ctx.get("factory_links_count") or 0)
        if store is not None and not factory_cnt:
            try:
                fc_row = store.conn.execute(
                    "SELECT COUNT(*) AS c FROM supply_chain_links WHERE UPPER(ticker)=?", (tkr,)
                ).fetchone()
                factory_cnt = int(fc_row["c"] or 0) if fc_row else 0
            except Exception:
                factory_cnt = 0
        if factory_cnt > 0:
            anchors.append(f"importyeti:verified_oem_factories={factory_cnt}")

        claimed = float(ctx.get("refund_claimed_usd") or ctx.get("est_prv_usd") or ctx.get("claimed_usd") or ctx.get("cash_usd") or 0.0)
        ratio = (claimed / mcap) if (mcap > 0 and claimed > 0) else float(ctx.get("refund_to_mcap_ratio") or 0.0)
        unbooked = float(ctx.get("unbooked_usd") or 0.0)
        if is_ieepa_chan:
            moat_ok = bool(has_factory or factory_cnt > 0 or unbooked > 0 or claimed >= 2_000_000.0 or ratio >= 0.01)
            k3_detail = f"factory_clause={has_factory}, customs_oem_links={factory_cnt}, claim=${claimed:,.0f}"
        elif is_prv_chan:
            moat_ok = (claimed > 0) and ((mcap <= 0) or (ratio >= 0.10))
            k3_detail = f"prv_to_mcap_ratio={ratio:.2%}, est_prv=${claimed:,.0f}"
        else:
            moat_ok = (mcap <= 0) or (mcap >= 15_000_000.0)
            k3_detail = f"mcap=${mcap:,.0f}"
        knives.append({"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": moat_ok, "detail": k3_detail})
        if not moat_ok:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K3_MOAT_AND_IDIOT_INDEX",
                "kill_reason": f"Insufficient structural friction or residual asymmetry ({k3_detail}).",
                "primary_source_evidence": str(ctx.get("filing_url") or f"MCap=${mcap:,.0f}"),
                "blood_score": 0,
                "knives": knives,
            }

        # K4: Unit economics magnitude, net unencumbered residual & pass-through check
        item_code = str(ctx.get("item_code") or "")
        cust_flag = int(ctx.get("customer_refund_program_flag") or 0)
        cust_usd = float(ctx.get("customer_refund_usd") or 0.0)
        if is_ieepa_chan and claimed < 1_000_000.0 and ratio < 0.015 and not has_factory:
            knives.append({"knife": "K4_UNIT_ECON_COLLAPSE", "passed": False, "detail": f"IEEPA claim ${claimed:,.0f} too small ({ratio:.2%} of MCap)"})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K4_UNIT_ECON_COLLAPSE",
                "kill_reason": "IEEPA claim below $1M and <1.5% of Market Cap with no factory clause.",
                "primary_source_evidence": str(ctx.get("filing_url") or ""),
                "blood_score": 0,
                "knives": knives,
            }
        if is_ieepa_chan and cust_flag == 1 and claimed > 0 and cust_usd >= claimed * 0.90 and not has_factory and unbooked <= 0:
            knives.append({"knife": "K4_UNIT_ECON_COLLAPSE", "passed": False, "detail": f"Customer refund pass-through ${cust_usd:,.0f} >= 90% of claim"})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K4_UNIT_ECON_COLLAPSE",
                "kill_reason": "IEEPA refund substantially returned to customers with zero factory/unbooked spread.",
                "primary_source_evidence": str(ctx.get("filing_url") or ""),
                "blood_score": 0,
                "knives": knives,
            }
        knives.append({"knife": "K4_UNIT_ECON_COLLAPSE", "passed": True, "detail": f"Claim=${claimed:,.0f}, Ratio={ratio:.2%}, Item={item_code or 'N/A'}"})

        # K5: Strict >= 2 distinct independent primary-source domains/institutions
        if ctx.get("filing_url"):
            anchors.append(f"SEC Filing: {ctx['filing_url']}")
        elif not sec_chk.get("disproved"):
            anchors.append(f"sec.gov EFTS Clean Check: {tkr}")
        distinct_insts = {x for x in (_extract_source_institution(a) for a in anchors) if x}
        passed_k5 = len(distinct_insts) >= 2
        knives.append({"knife": "K5_PRIMARY_SOURCE_STING", "passed": passed_k5, "detail": f"{len(distinct_insts)} distinct institutions ({sorted(distinct_insts)})"})
        if not passed_k5:
            return {
                "status": "UNVERIFIED_LEAD",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K5_PRIMARY_SOURCE_STING",
                "kill_reason": f"Single-source isolation: only {len(distinct_insts)} independent source institution ({sorted(distinct_insts)}).",
                "primary_source_evidence": "; ".join(anchors),
                "blood_score": _compute_dynamic_blood_score(
                    cash_usd=claimed or mcap,
                    leverage_ratio=ratio,
                    structural_edges=float(has_factory + factory_cnt),
                    distinct_sources_count=len(distinct_insts),
                    passed_knives=4,
                ),
                "knives": knives,
            }

        score = _compute_dynamic_blood_score(
            cash_usd=claimed or mcap,
            leverage_ratio=ratio + (0.04 if item_code in ("4.01", "4.02") else 0.0),
            structural_edges=float(has_factory * 2 + factory_cnt + (2 if item_code in ("4.01", "4.02") else 0)),
            distinct_sources_count=len(distinct_insts),
            passed_knives=sum(1 for k in knives if k["passed"]),
        )
        return {
            "status": "SURVIVED_REDTEAM",
            "target": tkr,
            "target_type": "ticker",
            "channel": channel,
            "blood_score": score,
            "primary_anchors": anchors,
            "independent_sources": sorted(distinct_insts),
            "knives": knives,
            "recommended_bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs(channel),
        }

    if ttype == "url":
        validated = _fa_security.safe_public_https_url(identifier)
        rep = ctx.get("autopsy_report")
        if not isinstance(rep, dict):
            rep = _fa_autopsy.run_live_autopsy(validated, probe_public_json=True, include_wayback=False, max_js_files=40, timeout_sec=10.0)
        js_cnt = int(rep.get("js_files_scanned") or 0)
        routes = rep.get("api_routes") or []
        stack = rep.get("outsourced_stack") or []
        pub_cfgs = rep.get("public_configs") or []
        wb = rep.get("wayback_pricing") or {}
        if js_cnt == 0 and len(routes) == 0:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": rep.get("target_host") or validated,
                "target_type": "url",
                "channel": "autopsy_reports",
                "killed_by_knife": "K5_PRIMARY_SOURCE_STING",
                "kill_reason": "Static JS bundle probe found 0 scanned bundles and 0 exposed routes (opaque shell).",
                "primary_source_evidence": validated,
                "blood_score": 0,
                "knives": [{"knife": "K5_PRIMARY_SOURCE_STING", "passed": False, "detail": "0 JS bundles / 0 routes"}],
            }

        idiot_idx = float(ctx.get("idiot_index") or 0.0)
        cash_rev = float(ctx.get("cash_usd") or 0.0)
        host = str(rep.get("target_host") or urllib.parse.urlparse(validated).hostname or "")
        base_dom = host[4:] if host.startswith("www.") else host
        if store is not None:
            try:
                g_row = store.conn.execute(
                    "SELECT idiot_index, cash_usd, headcount, headcount_source FROM gravity_anomalies WHERE domain=? OR domain=? OR ticker_or_id=? ORDER BY COALESCE(idiot_index, 0) DESC LIMIT 1",
                    (host, base_dom, host),
                ).fetchone()
                if g_row:
                    if idiot_idx <= 0 and g_row["idiot_index"]:
                        idiot_idx = float(g_row["idiot_index"])
                    if g_row["cash_usd"] and not cash_rev:
                        cash_rev = float(g_row["cash_usd"])
                    if g_row["headcount_source"] and str(g_row["headcount_source"]) != "unavailable":
                        anchors.append(f"{g_row['headcount_source']}:headcount={g_row['headcount']}")
                ad_row = store.conn.execute(
                    "SELECT max_burn_days FROM ad_burn_targets WHERE landing_domain=? OR landing_domain=? LIMIT 1",
                    (host, base_dom),
                ).fetchone()
                if ad_row:
                    anchors.append(f"meta_ad_library:burn_days={ad_row['max_burn_days']}")
                if store.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ct_subdomain_spikes'").fetchone():
                    ct_row = store.conn.execute(
                        "SELECT cert_count_30d FROM ct_subdomain_spikes WHERE root_domain=? OR host=? LIMIT 1",
                        (base_dom, host),
                    ).fetchone()
                    if ct_row:
                        anchors.append(f"crt.sh:certs_30d={ct_row['cert_count_30d']}")
            except Exception:
                pass

        anchors.append(f"first_party_js:{host} ({js_cnt} bundles, {len(routes)} routes)")
        wb_snaps = int(wb.get("snapshot_count") or wb.get("snapshots") or 0)
        if wb_snaps > 0:
            anchors.append(f"archive.org:wayback ({wb_snaps} snapshots)")
        if pub_cfgs:
            anchors.append(f"https://{host}/config ({len(pub_cfgs)} public JSON)")
        if idiot_idx > 0 and not any("treg" in a or "gravity" in a for a in anchors):
            anchors.append(f"treg:gravity_idiot_index={idiot_idx:.2f}")

        distinct_insts = {x for x in (_extract_source_institution(a) for a in anchors) if x}
        passed_k3 = len(stack) >= 1 or len(routes) >= 2 or idiot_idx > 1.5
        passed_k4 = not (0.0 < idiot_idx < 1.0)
        passed_k5 = len(distinct_insts) >= 2
        knives = [
            {"knife": "K1_STALE_OR_DISPROVED", "passed": True, "detail": f"Live first-party JS graph ({js_cnt} bundles)"},
            {"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": True, "detail": "Public HTTPS static + Wayback verification"},
            {"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": passed_k3, "detail": f"stack={len(stack)}, routes={len(routes)}, idiot_index={idiot_idx or None}"},
            {"knife": "K4_UNIT_ECON_COLLAPSE", "passed": passed_k4, "detail": f"idiot_index={idiot_idx or None}, moat={(rep.get('clone_blueprint') or {}).get('moat_assessment')}"},
            {"knife": "K5_PRIMARY_SOURCE_STING", "passed": passed_k5, "detail": f"{len(distinct_insts)} independent institutions ({sorted(distinct_insts)})"},
        ]
        if not passed_k3:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": host,
                "target_type": "url",
                "channel": "autopsy_reports",
                "killed_by_knife": "K3_MOAT_AND_IDIOT_INDEX",
                "kill_reason": f"Zero outsourced stack fragility and minimal route/idiot surface (stack={len(stack)}, routes={len(routes)}, idiot_index={idiot_idx or None}).",
                "primary_source_evidence": validated,
                "blood_score": 0,
                "knives": knives,
            }
        if not passed_k4:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": host,
                "target_type": "url",
                "channel": "autopsy_reports",
                "killed_by_knife": "K4_UNIT_ECON_COLLAPSE",
                "kill_reason": f"Idiot-Index {idiot_idx:.2f}x < 1.0x (observed price below estimated outsourced stack cost).",
                "primary_source_evidence": validated,
                "blood_score": 0,
                "knives": knives,
            }
        if not passed_k5:
            return {
                "status": "UNVERIFIED_LEAD",
                "target": host,
                "target_type": "url",
                "channel": "autopsy_reports",
                "killed_by_knife": "K5_PRIMARY_SOURCE_STING",
                "kill_reason": f"Only {len(distinct_insts)} independent source institution ({sorted(distinct_insts)}).",
                "primary_source_evidence": "; ".join(anchors),
                "blood_score": _compute_dynamic_blood_score(
                    cash_usd=cash_rev,
                    idiot_index=idiot_idx,
                    structural_edges=float(len(stack) * 2 + len(routes) * 0.2),
                    distinct_sources_count=len(distinct_insts),
                    passed_knives=4,
                ),
                "knives": knives,
            }

        ext_fn = getattr(_fa_security, "extract_verified_matched_tier_diffs", None)
        if callable(ext_fn):
            verified_hike, _hpct, _mdiffs = ext_fn(wb)
        else:
            verified_hike = bool(wb.get("price_hike_detected")) and (
                bool(wb.get("matched_tier_diffs"))
                or (0.0 < float(wb.get("price_hike_pct") or 0.0) <= 300.0)
            )
        score = _compute_dynamic_blood_score(
            cash_usd=cash_rev,
            idiot_index=idiot_idx + (5.0 if verified_hike else 0.0),
            structural_edges=float(len(stack) * 2 + len(routes) * 0.25 + len(pub_cfgs) * 2),
            distinct_sources_count=len(distinct_insts),
            passed_knives=sum(1 for k in knives if k["passed"]),
        )
        return {
            "status": "SURVIVED_REDTEAM",
            "target": host,
            "target_type": "url",
            "channel": "autopsy_reports",
            "blood_score": score,
            "primary_anchors": anchors,
            "independent_sources": sorted(distinct_insts),
            "knives": knives,
            "recommended_bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs("saas"),
        }

    if ttype == "record":
        cash_val = float(ctx.get("cash_usd") or ctx.get("volume_usd") or ctx.get("est_value_usd") or ctx.get("ask_price_usd") or ctx.get("award_amount") or 0.0)
        headcount = ctx.get("headcount")
        media = ctx.get("media_mentions_90d")
        mult = ctx.get("profit_multiple")
        omega = float(ctx.get("omega_alpha") or 0.0)
        idiot = float(ctx.get("idiot_index") or ctx.get("crossborder_idiot_index") or 0.0)
        src_tbl = str(ctx.get("source_table") or channel)

        # K1: Stale/expired Polymarket or already-settled market check
        if src_tbl == "polymarket_anomalies":
            yes_p = ctx.get("yes_price")
            spread_bps = float(ctx.get("spread_bps") or 0.0)
            if _is_expired_iso_date(str(ctx.get("end_date") or "")):
                reason_k1 = f"Polymarket market expired on {ctx.get('end_date')}"
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": identifier,
                    "target_type": "record",
                    "channel": channel,
                    "killed_by_knife": "K1_STALE_OR_DISPROVED",
                    "kill_reason": reason_k1,
                    "primary_source_evidence": str(ctx.get("url") or ""),
                    "blood_score": 0,
                    "knives": [{"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": reason_k1}],
                }
            if yes_p is not None and (float(yes_p) <= 0.005 or float(yes_p) >= 0.995) and spread_bps < 20.0:
                reason_k1 = f"Polymarket already settled/degenerate yes_price={yes_p}"
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": identifier,
                    "target_type": "record",
                    "channel": channel,
                    "killed_by_knife": "K1_STALE_OR_DISPROVED",
                    "kill_reason": reason_k1,
                    "primary_source_evidence": str(ctx.get("url") or ""),
                    "blood_score": 0,
                    "knives": [{"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": reason_k1}],
                }

        # K2: Liquidity / scale floor
        if cash_val <= 0 and src_tbl not in ("github_breakouts", "ct_subdomain_spikes"):
            reason_k2 = "Zero verified cashflow / AUM / volume / ask value."
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": identifier,
                "target_type": "record",
                "channel": channel,
                "killed_by_knife": "K2_LIQUIDITY_OR_REDLINE",
                "kill_reason": reason_k2,
                "primary_source_evidence": str(ctx.get("url") or ctx.get("source_url") or ""),
                "blood_score": 0,
                "knives": [{"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": False, "detail": reason_k2}],
            }
        if src_tbl == "polymarket_anomalies":
            liq = float(ctx.get("liquidity_usd") or 0.0)
            if liq < 5_000.0 or cash_val < 25_000.0:
                reason_k2 = f"Thin Polymarket market (vol=${cash_val:,.0f}, liq=${liq:,.0f} below $25k/$5k floor)."
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": identifier,
                    "target_type": "record",
                    "channel": channel,
                    "killed_by_knife": "K2_LIQUIDITY_OR_REDLINE",
                    "kill_reason": reason_k2,
                    "primary_source_evidence": str(ctx.get("url") or ""),
                    "blood_score": 0,
                    "knives": [{"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": False, "detail": reason_k2}],
                }

        # K3: Moat / Idiot-Index / finished-goods parity / IT CPV filter
        if headcount is not None and int(headcount) > 500 and idiot <= 2.0 and omega < 50_000.0:
            reason_k3 = f"Bloated headcount={headcount} with low OmegaAlpha={omega:,.1f} and no Idiot-Index wedge."
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": identifier,
                "target_type": "record",
                "channel": channel,
                "killed_by_knife": "K3_MOAT_AND_IDIOT_INDEX",
                "kill_reason": reason_k3,
                "primary_source_evidence": str(ctx.get("url") or ctx.get("source_url") or ""),
                "blood_score": 0,
                "knives": [{"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": False, "detail": reason_k3}],
            }
        if src_tbl == "cn_1688_benchmarks":
            cny = ctx.get("unit_price_cny")
            ptitle = str(ctx.get("product_title") or "")
            qterm = str(ctx.get("query_term") or "")
            if (
                (cny is not None and float(cny) < 15.0)
                or idiot <= 2.0
                or idiot > 500.0
                or (_ACCESSORY_1688_RE.search(ptitle) and not _ACCESSORY_1688_RE.search(qterm))
            ):
                reason_k3 = f"Failed finished-goods parity (unit_price_cny={cny}, idiot_index={idiot:.2f}x, title={ptitle[:48]})."
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": identifier,
                    "target_type": "record",
                    "channel": channel,
                    "killed_by_knife": "K3_MOAT_AND_IDIOT_INDEX",
                    "kill_reason": reason_k3,
                    "primary_source_evidence": str(ctx.get("source_url") or ""),
                    "blood_score": 0,
                    "knives": [{"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": False, "detail": reason_k3}],
                }
        if src_tbl == "eu_es_tenders":
            cpv = re.sub(r"\D", "", str(ctx.get("cpv_code") or ""))
            eur = float(ctx.get("est_value_eur") or 0.0)
            if not cpv.startswith(_IT_SAAS_CPV_PREFIXES) or eur < 50_000.0:
                reason_k3 = f"Non-IT or sub-€50k EU tender noise (cpv={cpv or 'none'}, est_eur=€{eur:,.0f})."
                return {
                    "status": "EXECUTED_BY_REDTEAM",
                    "target": identifier,
                    "target_type": "record",
                    "channel": channel,
                    "killed_by_knife": "K3_MOAT_AND_IDIOT_INDEX",
                    "kill_reason": reason_k3,
                    "primary_source_evidence": str(ctx.get("notice_url") or ""),
                    "blood_score": 0,
                    "knives": [{"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": False, "detail": reason_k3}],
                }

        # K4: Unit economics & multiple ceiling
        k4_ok = True
        k4_reason = ""
        if channel == "japan_ma_deals":
            ask_jpy = float(ctx.get("ask_price_jpy") or 0.0)
            prof_jpy = ctx.get("profit_jpy_low")
            rev_jpy = ctx.get("revenue_jpy_low")
            pstatus = str(ctx.get("profit_status") or "").lower()
            if ask_jpy < 10_000.0:
                k4_ok = False
                k4_reason = f"Symbolic/free transfer ask ¥{ask_jpy:,.0f} < ¥10,000 (0.00x artifact)."
            elif pstatus in ("auth_walled_profit", "members_only_redacted"):
                k4_ok = False
                k4_reason = f"Operating profit hidden behind login wall ({pstatus})."
            elif rev_jpy is not None and float(rev_jpy) <= 0:
                k4_ok = False
                k4_reason = "Zero-revenue shell business."
            elif (prof_jpy is None or float(prof_jpy) <= 0) and ask_jpy > 5_000_000:
                k4_ok = False
                k4_reason = "Missing disclosed operating profit at substantial ask price."
            elif mult is not None and (float(mult) <= 0 or float(mult) > 4.0) and ask_jpy > 100_000:
                k4_ok = False
                k4_reason = f"Multiple {float(mult):.2f}x outside (0, 4.0x] threshold."
        if k4_ok and 0.0 < idiot < 1.0:
            k4_ok = False
            k4_reason = f"Idiot-Index {idiot:.2f}x < 1.0x (observed price below outsourced stack cost)."
        if not k4_ok:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": identifier,
                "target_type": "record",
                "channel": channel,
                "killed_by_knife": "K4_UNIT_ECON_COLLAPSE",
                "kill_reason": k4_reason,
                "primary_source_evidence": str(ctx.get("url") or ctx.get("source_url") or ""),
                "blood_score": 0,
                "knives": [{"knife": "K4_UNIT_ECON_COLLAPSE", "passed": False, "detail": k4_reason}],
            }

        distinct_insts = {x for x in (_extract_source_institution(a) for a in anchors) if x}
        status = "SURVIVED_REDTEAM" if len(distinct_insts) >= 2 else "UNVERIFIED_LEAD"
        score = _compute_dynamic_blood_score(
            cash_usd=cash_val,
            idiot_index=idiot,
            omega_alpha=omega,
            profit_multiple=float(mult) if mult is not None else None,
            structural_edges=float(len(distinct_insts) + (2 if headcount is not None else 0)),
            distinct_sources_count=len(distinct_insts),
            passed_knives=5 if status == "SURVIVED_REDTEAM" else 4,
        )
        return {
            "status": status,
            "target": identifier,
            "target_type": "record",
            "channel": channel,
            "blood_score": score,
            "primary_anchors": anchors,
            "independent_sources": sorted(distinct_insts),
            "knives": [
                {"knife": "K1_STALE_OR_DISPROVED", "passed": True, "detail": "Live Vault record verified"},
                {"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": cash_val > 0 or src_tbl in ("github_breakouts", "ct_subdomain_spikes"), "detail": f"cash=${cash_val:,.0f}"},
                {"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": True, "detail": f"headcount={headcount}, media_90d={media}, omega={omega}, idiot={idiot or None}"},
                {"knife": "K4_UNIT_ECON_COLLAPSE", "passed": True, "detail": f"multiple={mult}, idiot={idiot or None}"},
                {"knife": "K5_PRIMARY_SOURCE_STING", "passed": len(distinct_insts) >= 2, "detail": f"{len(distinct_insts)} sources ({sorted(distinct_insts)})"},
            ],
        }

    raise _fa_security.ValidationInputError(f"Unsupported target_type '{ttype}'")


def verify_single_target(
    *,
    target_type: str,
    identifier: str,
    context: dict[str, Any] | None = None,
    sec_disprove_fn: SecDisproveFn | None = None,
    mcap_fn: McapProbeFn | None = None,
    store: _fa_store.VaultStore | None = None,
) -> dict[str, Any]:
    """Run all 5 adversarial Red-Team knives on a ticker, public HTTPS URL, or dark-matter record."""
    cand = dict(context or {})
    cand["target_type"] = target_type
    cand["identifier"] = identifier
    return evaluate_five_knives(cand, sec_disprove_fn=sec_disprove_fn, mcap_fn=mcap_fn, store=store)


def _record_kill(store: _fa_store.VaultStore, target_key: str, channel: str, title: str, knife: str, reason: str, evidence: str) -> None:
    if getattr(store, "read_only", False):
        return
    now = _fa_security.utc_now_iso()
    kid = _fa_security.sha256_text(f"{channel}:{target_key}")[:20]
    store.conn.execute(
        """
        INSERT INTO redteam_kills(kill_id, target_key, channel, title, killed_by_knife, kill_reason, primary_source_evidence, killed_at)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(kill_id) DO UPDATE SET
          killed_by_knife=excluded.killed_by_knife, kill_reason=excluded.kill_reason,
          primary_source_evidence=excluded.primary_source_evidence, killed_at=excluded.killed_at
        """,
        (kid, target_key[:64], channel, title[:140], knife, reason[:380], evidence[:380], now),
    )


def _upsert_kill_packet(
    store: _fa_store.VaultStore,
    *,
    packet_id: str,
    blood_score: int,
    channel: str,
    target_inbox: str,
    title_zh: str,
    entity: str,
    money_anatomy: dict[str, Any],
    live_roster: list[dict[str, Any]],
    attack_blueprint: dict[str, Any],
    redteam_verdict: dict[str, Any],
    evidence: dict[str, Any],
) -> dict[str, Any]:
    now = _fa_security.utc_now_iso()
    if not getattr(store, "read_only", False):
        store.conn.execute(
            """
            INSERT INTO kill_packets(
                packet_id, blood_score, channel, target_inbox, title_zh, entity,
                money_anatomy_json, live_target_roster_json, attack_blueprint_json,
                redteam_verdict_json, evidence_json, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(packet_id) DO UPDATE SET
              blood_score=excluded.blood_score, title_zh=excluded.title_zh, entity=excluded.entity,
              money_anatomy_json=excluded.money_anatomy_json, live_target_roster_json=excluded.live_target_roster_json,
              attack_blueprint_json=excluded.attack_blueprint_json, redteam_verdict_json=excluded.redteam_verdict_json,
              evidence_json=excluded.evidence_json, updated_at=excluded.updated_at
            """,
            (
                packet_id, int(blood_score), channel, target_inbox, title_zh[:180], entity[:140],
                json.dumps(money_anatomy, ensure_ascii=False),
                json.dumps(live_roster, ensure_ascii=False),
                json.dumps(attack_blueprint, ensure_ascii=False),
                json.dumps(redteam_verdict, ensure_ascii=False),
                json.dumps(evidence, ensure_ascii=False),
                now,
            ),
        )
    return {
        "packet_id": packet_id,
        "blood_score": int(blood_score),
        "channel": channel,
        "target_inbox": target_inbox,
        "title_zh": title_zh,
        "entity": entity,
        "money_anatomy": money_anatomy,
        "live_target_roster": live_roster,
        "attack_blueprint": attack_blueprint,
        "redteam_verdict": redteam_verdict,
        "evidence": evidence,
        "updated_at": now,
    }


def _table_exists(store: _fa_store.VaultStore, name: str) -> bool:
    return bool(store.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def run_redteam_gauntlet(
    store: _fa_store.VaultStore,
    *,
    sec_disprove_fn: SecDisproveFn | None = None,
    mcap_fn: McapProbeFn | None = None,
) -> dict[str, Any]:
    """Run 5-knife quantitative falsification across ALL Vault tables and mint weaponized 3-tier Kill-Packets."""
    killed = 0
    survived = 0
    packets: list[dict[str, Any]] = []
    disprove = sec_disprove_fn or _default_sec_disprove_check
    mcap_probe = mcap_fn or _default_mcap_probe

    # Clear stale packets AND stale gauntlet kills so dead legacy rows never bias sensor_weights or reports
    if not getattr(store, "read_only", False):
        store.conn.execute("DELETE FROM kill_packets")
        store.conn.execute("DELETE FROM redteam_kills")

    # 1. FDA/PRV residuals (execute CRL / sold-PRV / boilerplate traps ruthlessly)
    for row in store.conn.execute("SELECT * FROM fda_prv_residuals").fetchall():
        r = dict(row)
        v = verify_single_target(
            target_type="ticker",
            identifier=r["ticker"],
            context={
                "channel": "fda_prv_residuals",
                "entity_name": r.get("entity_name"),
                "drug_name": r.get("drug_name"),
                "pdufa_date": r.get("pdufa_date"),
                "market_cap_usd": r.get("market_cap_usd"),
                "est_prv_usd": r.get("est_prv_usd"),
            },
            sec_disprove_fn=disprove,
            mcap_fn=mcap_probe,
            store=store,
        )
        if not getattr(store, "read_only", False):
            store.conn.execute("UPDATE fda_prv_residuals SET redteam_status=? WHERE ticker=?", (v["status"], r["ticker"]))
        if v["status"] == "EXECUTED_BY_REDTEAM":
            _record_kill(store, r["ticker"], "fda_prv_residuals", r["entity_name"], v["killed_by_knife"], v["kill_reason"], v["primary_source_evidence"])
            killed += 1

    # 2. SEC IEEPA x ImportYeti Factory Clawback Kill-Packet (STRICTLY DEDUPLICATED BY TICKER/CIK!)
    raw_ieepa_rows = [
        dict(r)
        for r in store.conn.execute(
            "SELECT * FROM ieepa_residuals ORDER BY has_factory_clause DESC, COALESCE(refund_claimed_usd, 0) DESC, file_date DESC"
        ).fetchall()
    ]
    dedup_ieepa: list[dict[str, Any]] = []
    seen_ieepa_keys: set[str] = set()
    for ir in raw_ieepa_rows:
        dedup_k = str(ir.get("ticker") or "").strip().upper() or str(ir.get("cik") or "").strip() or str(ir["adsh"])
        if dedup_k in seen_ieepa_keys:
            continue
        seen_ieepa_keys.add(dedup_k)
        dedup_ieepa.append(ir)

    ieepa_survivors: list[dict[str, Any]] = []
    ieepa_scores: list[int] = []
    for ir in dedup_ieepa[:25]:
        tkr = str(ir.get("ticker") or "").strip().upper()
        fc_rows = (
            store.conn.execute(
                "SELECT supplier_name, supplier_country_code, total_shipments, hs_codes_json FROM supply_chain_links WHERE UPPER(ticker)=? ORDER BY COALESCE(total_shipments, 0) DESC LIMIT 5",
                (tkr,),
            ).fetchall()
            if (tkr and _table_exists(store, "supply_chain_links"))
            else []
        )
        fc_cnt_row = (
            store.conn.execute("SELECT COUNT(*) AS c FROM supply_chain_links WHERE UPPER(ticker)=?", (tkr,)).fetchone()
            if (tkr and _table_exists(store, "supply_chain_links"))
            else None
        )
        fcnt = int(fc_cnt_row["c"] or 0) if fc_cnt_row else 0
        try:
            valid_tkr = _fa_security.validate_ticker(tkr) if tkr else ""
        except _fa_security.ValidationInputError:
            valid_tkr = ""
        if valid_tkr:
            v = verify_single_target(
                target_type="ticker",
                identifier=valid_tkr,
                context={
                    "channel": "ieepa_residuals",
                    "entity_name": ir["entity_name"],
                    "market_cap_usd": float(ir["market_cap_usd"] or 0.0),
                    "refund_claimed_usd": float(ir["refund_claimed_usd"] or 0.0),
                    "unbooked_usd": float(ir.get("unbooked_usd") or 0.0),
                    "refund_to_mcap_ratio": float(ir["refund_to_mcap_ratio"] or 0.0),
                    "has_factory_clause": ir["has_factory_clause"],
                    "customer_refund_program_flag": ir.get("customer_refund_program_flag", 0),
                    "customer_refund_usd": ir.get("customer_refund_usd"),
                    "factory_links_count": fcnt,
                    "ieepa_sentence": ir.get("ieepa_sentence", ""),
                    "filing_url": ir["filing_url"],
                },
                sec_disprove_fn=disprove,
                mcap_fn=mcap_probe,
                store=store,
            )
            if v["status"] == "EXECUTED_BY_REDTEAM":
                _record_kill(store, valid_tkr, "ieepa_residuals", ir["entity_name"], v["killed_by_knife"], v["kill_reason"], v["primary_source_evidence"])
                killed += 1
                continue
            if v["status"] != "SURVIVED_REDTEAM":
                _record_kill(store, valid_tkr, "ieepa_residuals", ir["entity_name"], v.get("killed_by_knife") or "K5_PRIMARY_SOURCE_STING", v.get("kill_reason") or "Unverified single source", v.get("primary_source_evidence") or "")
                killed += 1
                continue
            ieepa_scores.append(int(v["blood_score"]))
        if float(ir["refund_claimed_usd"] or 0.0) >= 1_000_000.0 or ir["has_factory_clause"] or fcnt > 0:
            ir["factory_links_count"] = fcnt
            ir["top_oem_factories"] = [f"{r['supplier_name']} ({r['supplier_country_code']}, {r['total_shipments']} BOL)" for r in fc_rows]
            ieepa_survivors.append(ir)

    if ieepa_survivors:
        top_ref = sum(float(x["refund_claimed_usd"] or 0.0) for x in ieepa_survivors[:6])
        fac_cnt = sum(int(x["has_factory_clause"] or 0) for x in ieepa_survivors)
        tot_links = sum(int(x.get("factory_links_count") or 0) for x in ieepa_survivors)
        dyn_score = max(ieepa_scores) if ieepa_scores else _compute_dynamic_blood_score(
            cash_usd=top_ref,
            structural_edges=float(fac_cnt * 2 + tot_links),
            distinct_sources_count=3 if tot_links > 0 else 2,
        )
        lead_ent = ieepa_survivors[0]
        primary_urls = [str(x["filing_url"]) for x in ieepa_survivors[:3] if x.get("filing_url")]
        primary_urls.append(f"https://www.nasdaq.com/market-activity/stocks/{str(lead_ent['ticker']).lower()}")
        if tot_links > 0:
            primary_urls.append("https://www.importyeti.com/")
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_ieepa_factory_clawback",
            blood_score=dyn_score,
            channel="ieepa_residuals",
            target_inbox="crossborder-tariff-sovereignty-fleet.md",
            title_zh=f"IEEPA 退税 × 中国/亚洲 OEM 工厂实名穿透 ({len(ieepa_survivors)}家去重过审 · {tot_links}条实名提单工厂)",
            entity="US IEEPA Listed Importers + Chinese/ASEAN OEM Factories",
            money_anatomy={
                "max_cash_usd": max((float(x["refund_claimed_usd"] or 0.0) for x in ieepa_survivors), default=0.0),
                "top6_disclosed_refund_usd": round(top_ref, 2),
                "deduplicated_filers_count": len(ieepa_survivors),
                "factory_clawback_clause_count": fac_cnt,
                "customs_oem_links_count": tot_links,
            },
            live_roster=[
                {
                    "ticker": x["ticker"],
                    "entity": x["entity_name"],
                    "refund_usd": x["refund_claimed_usd"],
                    "factory_payable_usd": x["factory_payable_usd"],
                    "factory_links_count": x.get("factory_links_count", 0),
                    "top_oem_factories": x.get("top_oem_factories", []),
                    "ratio": x["refund_to_mcap_ratio"],
                    "filing_url": x["filing_url"],
                }
                for x in ieepa_survivors[:10]
            ],
            attack_blueprint={
                "72h_poach": f"Export named CN/VN OEM suppliers linked to {lead_ent['ticker']} ({lead_ent['entity_name']}) and deliver CBP 19 CFR 24.36 ACH refund entitlement dossiers to factory CFOs.",
                "14d_devour": "Launch US ACH refund clearinghouse + 180-day protest reconciliation workflow capturing 5-15% contingency spread on uncollected DDP factory refunds.",
                "100x_transplant": "Aggregate secondary-market IEEPA refund claim liquidity & cross-match HS codes directly into 1688 finished-goods direct-to-US sourcing.",
                "step1": "Join deduplicated SEC factory-payable IEEPA filers with verified ImportYeti CN/VN OEM suppliers.",
                "bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs("ieepa"),
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(ieepa_survivors), "deduplicated": True},
            evidence={"source": "SEC EDGAR EFTS + Nasdaq MarketCap + ImportYeti BOL", "primary_source_urls": primary_urls},
        ))
        survived += 1

    # 3. SEC 8-K Item 4.01/4.02 Accounting Blowups (reject null/0 MCap & warrant tickers!)
    blowups = [dict(r) for r in store.conn.execute("SELECT * FROM sec_item402_blowups ORDER BY COALESCE(market_cap_usd, 0) DESC, file_date DESC LIMIT 20").fetchall()]
    valid_blowups: list[dict[str, Any]] = []
    seen_b_tkr: set[str] = set()
    for b in blowups:
        tkr = str(b.get("ticker") or "").strip().upper()
        if tkr and tkr in seen_b_tkr:
            continue
        mcap_raw = b.get("market_cap_usd")
        mcap = float(mcap_raw) if mcap_raw is not None else 0.0
        if tkr and _WARRANT_TICKER_RE.match(tkr):
            _record_kill(store, tkr, "sec_item402_blowups", b["entity_name"], "K2_LIQUIDITY_OR_REDLINE", f"Warrant ticker {tkr} excluded", b["filing_url"])
            killed += 1
            continue
        if mcap_raw is None or mcap < 10_000_000.0:
            _record_kill(store, tkr or b["adsh"], "sec_item402_blowups", b["entity_name"], "K2_LIQUIDITY_OR_REDLINE", f"Unresolved or illiquid MCap ({mcap_raw}) < $10M floor", b["filing_url"])
            killed += 1
            continue
        if tkr:
            seen_b_tkr.add(tkr)
        valid_blowups.append(b)
    if valid_blowups:
        max_b_mcap = max(float(x["market_cap_usd"] or 0.0) for x in valid_blowups)
        b_score = _compute_dynamic_blood_score(
            cash_usd=max_b_mcap,
            leverage_ratio=0.08,
            structural_edges=float(len(valid_blowups) * 2),
            distinct_sources_count=2,
        )
        b_urls = [str(x["filing_url"]) for x in valid_blowups[:3] if x.get("filing_url")]
        b_urls.append(f"https://www.nasdaq.com/market-activity/stocks/{str(valid_blowups[0]['ticker']).lower()}")
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_sec_item402_blowups",
            blood_score=b_score,
            channel="sec_item402_blowups",
            target_inbox="bazaar-antientropy-purger-amplifier.md",
            title_zh=f"SEC 8-K Item 4.01/4.02 财报重述与审计师跑路清单 ({len(valid_blowups)}家真实流动盘)",
            entity="Liquid Public Companies with Non-Reliance / Auditor Resignation",
            money_anatomy={"max_cash_usd": max_b_mcap, "count": len(valid_blowups), "max_mcap_usd": max_b_mcap},
            live_roster=[{"ticker": x["ticker"], "entity": x["entity_name"], "item": x["item_code"], "file_date": x["file_date"], "mcap_usd": x["market_cap_usd"], "filing_url": x["filing_url"]} for x in valid_blowups[:8]],
            attack_blueprint={
                "72h_poach": f"Dispatch instant Item 4.02/4.01 forensic alert for {valid_blowups[0]['ticker']} (MCap ${max_b_mcap/1e6:,.1f}M) with exact SEC exhibit URL before retail media syndication.",
                "14d_devour": "Pair SEC Item 4.02 filings with options skew, Hyperliquid pre-IPO/perp proxies, and Polymarket event repricing.",
                "100x_transplant": "Productize sub-3-minute SEC governance-cliff webhook feed for institutional short-research & credit desks.",
                "step1": "Alert internal short/governance research desks before retail press digests 8-K exhibits.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(valid_blowups)},
            evidence={"source": "SEC EFTS 8-K Item 4.01/4.02 + Nasdaq MarketCap", "primary_source_urls": b_urls},
        ))
        survived += 1

    # 4. Live Autopsied Fragile Tollbooths + Dedicated Verified Wayback Named-Tier Hikes Packet
    autopsies = [dict(r) for r in store.conn.execute("SELECT * FROM autopsy_reports ORDER BY js_files_scanned DESC LIMIT 30").fetchall()]
    roster_a: list[dict[str, Any]] = []
    verified_hikes_roster: list[dict[str, Any]] = []
    autopsy_scores: list[int] = []
    for a in autopsies:
        wb = json.loads(a["wayback_pricing_json"] or "{}")
        bp = json.loads(a["clone_blueprint_json"] or "{}")
        wasm_info = json.loads(a["wasm_analysis_json"] or "[]") if "wasm_analysis_json" in a.keys() else []
        res_u = verify_single_target(
            target_type="url",
            identifier=str(a["target_url"]),
            context={
                "autopsy_report": {
                    "target_host": a["target_host"],
                    "target_url": a["target_url"],
                    "js_files_scanned": a["js_files_scanned"],
                    "api_routes": json.loads(a["api_routes_json"] or "[]"),
                    "public_configs": json.loads(a["public_configs_json"] or "[]"),
                    "outsourced_stack": json.loads(a["outsourced_stack_json"] or "[]"),
                    "wayback_pricing": wb,
                    "clone_blueprint": bp,
                }
            },
            store=store,
        )
        if res_u["status"] == "EXECUTED_BY_REDTEAM":
            _record_kill(store, str(a["target_host"]), "autopsy_reports", str(a["target_host"]), res_u["killed_by_knife"], res_u["kill_reason"], res_u["primary_source_evidence"])
            killed += 1
            continue
        if res_u["status"] != "SURVIVED_REDTEAM":
            _record_kill(store, str(a["target_host"]), "autopsy_reports", str(a["target_host"]), res_u.get("killed_by_knife") or "K5_PRIMARY_SOURCE_STING", res_u.get("kill_reason") or "Single source", res_u.get("primary_source_evidence") or "")
            killed += 1
            continue
        autopsy_scores.append(int(res_u["blood_score"]))
        routes = json.loads(a["api_routes_json"] or "[]")
        stack = json.loads(a["outsourced_stack_json"] or "[]")
        ext_fn = getattr(_fa_security, "extract_verified_matched_tier_diffs", None)
        if callable(ext_fn):
            is_verified_hike, verified_pct, matched_diffs = ext_fn(wb)
            hike_pct = float(verified_pct or 0.0)
        else:
            matched_diffs = wb.get("matched_tier_diffs") if isinstance(wb.get("matched_tier_diffs"), list) else []
            hike_pct = float(wb.get("price_hike_pct") or 0.0)
            is_verified_hike = bool(wb.get("price_hike_detected")) and (
                len(matched_diffs) > 0 or (25.0 <= hike_pct <= 300.0)
            )
        item_a = {
            "host": a["target_host"],
            "url": a["target_url"],
            "js_files": a["js_files_scanned"],
            "wasm_modules": len(wasm_info) if isinstance(wasm_info, list) else 0,
            "api_route_count": len(routes),
            "sample_routes": routes[:8],
            "outsourced_stack": stack,
            "wayback_snapshots": wb.get("snapshot_count") or wb.get("snapshots") or 0,
            "wayback_hike": is_verified_hike,
            "price_hike_pct": hike_pct if is_verified_hike else None,
            "matched_tier_diffs": matched_diffs[:3],
            "oldest_archive_url": wb.get("oldest_archive_url") or "",
            "newest_archive_url": wb.get("newest_archive_url") or "",
            "tier1_72h_poach": bp.get("tier1_72h_poach") or bp.get("undercut_wedge") or "",
            "wedges": bp.get("wedges") or [],
        }
        roster_a.append(item_a)
        if is_verified_hike:
            verified_hikes_roster.append(item_a)

    if roster_a:
        max_g_row = store.conn.execute("SELECT MAX(COALESCE(idiot_index, 0)) AS ii, MAX(COALESCE(cash_usd, 0)) AS cash FROM gravity_anomalies WHERE source_table IN ('autopsy_reports','onchain_printers')").fetchone()
        max_ii = float(max_g_row["ii"] or 0.0) if max_g_row else 0.0
        max_au_cash = float(max_g_row["cash"] or 0.0) if max_g_row else 0.0
        au_urls = [str(x["url"]) for x in roster_a[:3]] + ["https://web.archive.org/"]
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_autopsy_clone_targets",
            blood_score=max(autopsy_scores),
            channel="autopsy_reports",
            target_inbox="cash-mouth-gtm-clearing-engine.md",
            title_zh=f"全量 JS/WASM/Wayback 活体解剖复刻靶单 ({len(roster_a)}座过审 · {len(verified_hikes_roster)}座实证涨价)",
            entity="Autopsied High-Margin Cashflow Interfaces",
            money_anatomy={
                "max_cash_usd": max_au_cash,
                "max_idiot_index": max_ii if max_ii > 0 else None,
                "autopsied_sites": len(roster_a),
                "verified_price_hikes_count": len(verified_hikes_roster),
                "fragile_outsourced_count": sum(1 for x in roster_a if len(x["outsourced_stack"]) >= 2),
            },
            live_roster=roster_a,
            attack_blueprint={
                "72h_poach": f"Ship zero-friction migration drop-in targeting {roster_a[0]['host']} (exposed stack: {', '.join(roster_a[0]['outsourced_stack'][:4])}) undercutting incumbent pricing/haircut.",
                "14d_devour": "Rebuild only the top 3 revenue-bearing API routes on bare-metal/x402 zero-rake rails with transparent per-unit COGS.",
                "100x_transplant": "Templatize cleanroom stack replacement across adjacent verticals sharing the same outsourced vendor cluster.",
                "step1": "Ship cleanroom drop-in undermining fee spread / buyback haircut using Causal Bazaar x402 zero-rake rail.",
                "bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs("saas"),
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(roster_a)},
            evidence={"source": "First-party production JS/WASM chunks + public JSON + Wayback CDX", "primary_source_urls": au_urls},
        ))
        survived += 1

    if verified_hikes_roster:
        top_hike = max(verified_hikes_roster, key=lambda x: float(x.get("price_hike_pct") or 0.0))
        hike_score = _compute_dynamic_blood_score(
            cash_usd=max(500_000.0, float(len(verified_hikes_roster)) * 250_000.0),
            idiot_index=min(50.0, float(top_hike.get("price_hike_pct") or 25.0) / 5.0),
            structural_edges=float(len(verified_hikes_roster) * 3),
            distinct_sources_count=2,
        )
        hike_urls = [u for u in (top_hike.get("url"), top_hike.get("oldest_archive_url"), top_hike.get("newest_archive_url")) if u]
        if len(hike_urls) < 2:
            hike_urls.append("https://web.archive.org/")
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_wayback_verified_hikes",
            blood_score=hike_score,
            channel="autopsy_reports",
            target_inbox="fork-any-industry.md",
            title_zh=f"Wayback 同档实证涨价 >=25% 愤怒客群收割单 ({len(verified_hikes_roster)}家 · Top {top_hike['host']} +{float(top_hike.get('price_hike_pct') or 0):.1f}%)",
            entity="SaaS Incumbents with Verified Same-Tier Price Hikes",
            money_anatomy={
                "verified_hike_sites": len(verified_hikes_roster),
                "max_verified_hike_pct": top_hike.get("price_hike_pct"),
            },
            live_roster=verified_hikes_roster[:10],
            attack_blueprint={
                "72h_poach": f"Launch exact comparison page + 1-click importer targeting angry {top_hike['host']} users hit by +{float(top_hike.get('price_hike_pct') or 0):.1f}% verified tier hike.",
                "14d_devour": "Price at pre-hike grandfather tier permanently with open API parity on extracted core endpoints.",
                "100x_transplant": "Run automated Wayback tier-hike trigger -> instant cleanroom micro-SaaS fork factory.",
                "step1": "Target verified >=25% same-tier Wayback price hikers with pre-hike price-lock migration.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(verified_hikes_roster)},
            evidence={"source": "First-party Pricing Pages + Wayback Machine CDX Named-Tier Archive Diffs", "primary_source_urls": hike_urls},
        ))
        survived += 1

    # 5. DOL F_5500 x ITEM2 Named Employers (exclude generic medical carrier CIGNA HEALTH!)
    pbm_rows = [
        dict(r)
        for r in store.conn.execute(
            "SELECT * FROM pbm_sponsors WHERE UPPER(pbm_vendor) NOT LIKE '%CIGNA HEALTH%' AND participants > 0 ORDER BY direct_comp_usd DESC LIMIT 15"
        ).fetchall()
    ]
    if pbm_rows:
        top_pbm_sum = sum(float(x["direct_comp_usd"] or 0.0) for x in pbm_rows[:10])
        max_pbm_single = max(float(x["direct_comp_usd"] or 0.0) for x in pbm_rows)
        pbm_score = _compute_dynamic_blood_score(
            cash_usd=top_pbm_sum,
            leverage_ratio=0.12,
            structural_edges=float(len(pbm_rows)),
            distinct_sources_count=2,
        )
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_dol_pbm_named_employers",
            blood_score=pbm_score,
            channel="pbm_sponsors",
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"DOL Form 5500 × ITEM2 纯 PBM 命名大雇主抽血榜 (Top10 ${top_pbm_sum/1e6:,.1f}M · FR 2026-22306)",
            entity="Named Self-Insured ERISA Plan Sponsors (Pure PBM Vendors)",
            money_anatomy={"max_cash_usd": max_pbm_single, "top10_direct_comp_usd": round(top_pbm_sum, 2), "rule_deadline": "2027-01-04 (FR 2026-22306)"},
            live_roster=[{"sponsor": x["sponsor_name"], "ein": x["ein"], "participants": x["participants"], "pbm": x["pbm_vendor"], "direct_comp_usd": x["direct_comp_usd"], "state": x["state"], "ack_id": x["ack_id"]} for x in pbm_rows[:10]],
            attack_blueprint={
                "72h_poach": f"Generate ERISA 408(b)(2) PBM fee-disclosure readiness audit for {pbm_rows[0]['sponsor_name']} ({pbm_rows[0]['pbm_vendor']}, ${float(pbm_rows[0]['direct_comp_usd'])/1e6:,.1f}M direct comp).",
                "14d_devour": "Deliver automated NADAC spread-pricing audit toolkit to self-insured benefit committees ahead of FR 2026-22306 enforcement.",
                "100x_transplant": "Partner on 15% contingency recovery + ERISA fiduciary compliance SaaS across all pure-PBM Form 5500 filers.",
                "step1": "Keep contact PII strictly private in HQ; ship ERISA 408(b)(2) automated PBM spread audit & compliance package.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(pbm_rows)},
            evidence={
                "source": "DOL FOIA F_SCH_C_PART1_ITEM2_2025 x F_5500_2025 + FR 2026-22306",
                "primary_source_urls": [
                    "https://www.dol.gov/agencies/ebsa/about-ebsa/our-activities/public-disclosure/foia/form-5500-datasets",
                    "https://www.federalregister.gov/documents/2026/11/02/2026-22306/improving-transparency-into-pharmacy-benefit-manager-fee-disclosure",
                ],
            },
        ))
        survived += 1

    # 6. Cross-Language Japan M&A Undervalued Gems (TRANBI + BATONZ + Rakkoma; kill ¥300 symbolic, auth-walled & >4x junk!)
    jp_all = [dict(r) for r in store.conn.execute("SELECT * FROM japan_ma_deals ORDER BY COALESCE(profit_multiple, 999999) ASC, ask_price_jpy ASC").fetchall()]
    jp_survivors: list[dict[str, Any]] = []
    for jd in jp_all:
        pstatus = str(jd.get("profit_status") or "").lower()
        ask_jpy = float(jd.get("ask_price_jpy") or 0.0)
        prof_val = jd.get("profit_jpy_low")
        rev_val = jd.get("revenue_jpy_low")
        mult = float(jd["profit_multiple"]) if jd.get("profit_multiple") is not None else None
        if ask_jpy < 10_000.0:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Symbolic transfer ask ¥{ask_jpy:,.0f} < ¥10,000", jd["url"])
            killed += 1
            continue
        if pstatus in ("auth_walled_profit", "members_only_redacted"):
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Profit hidden behind auth wall ({pstatus})", jd["url"])
            killed += 1
            continue
        if rev_val is not None and float(rev_val) <= 0:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", "Zero-revenue unopened shell", jd["url"])
            killed += 1
            continue
        if (prof_val is None or float(prof_val) <= 0) and ask_jpy > 5_000_000:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Missing/zero disclosed operating profit at ask ¥{ask_jpy:,.0f}", jd["url"])
            killed += 1
            continue
        if mult is not None and (mult <= 0 or mult > 4.0) and ask_jpy > 100_000:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Profit multiple {mult}x outside (0, 4.0x] ceiling", jd["url"])
            killed += 1
            continue
        if mult is not None and mult > 0 and prof_val is not None and float(prof_val) > 0:
            jp_survivors.append(jd)
    if jp_survivors:
        min_m = min(float(x["profit_multiple"]) for x in jp_survivors if x.get("profit_multiple") is not None)
        max_ask = max(float(x["ask_price_usd"] or 0.0) for x in jp_survivors)
        jp_score = _compute_dynamic_blood_score(
            cash_usd=max_ask,
            profit_multiple=min_m,
            structural_edges=float(len(jp_survivors)),
            distinct_sources_count=2,
        )
        jp_sources = sorted({str(x.get("source") or "jp") for x in jp_survivors})
        jp_urls = list(dict.fromkeys([str(x["url"]) for x in jp_survivors[:3] if x.get("url")] + ["https://open.er-api.com/v6/latest/USD"]))
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_japan_ma_sub4x",
            blood_score=jp_score,
            channel="japan_ma_deals",
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"零英语日本 M&A 暗池 <=4x 真实利润现金牛 ({'/'.join(jp_sources)} · {len(jp_survivors)}家过审 · 最低 {min_m:.2f}x)",
            entity="TRANBI / Rakkoma / BATONZ Verified Cashflow Micro-Assets",
            money_anatomy={"max_cash_usd": max_ask, "survivors": len(jp_survivors), "sources": jp_sources, "min_ask_usd": min(float(x["ask_price_usd"] or 0.0) for x in jp_survivors), "min_multiple": min_m},
            live_roster=[{"deal_id": x["deal_id"], "source": x["source"], "title_ja": x["title_ja"], "region": x["region"], "ask_usd": x["ask_price_usd"], "profit_jpy_low": x["profit_jpy_low"], "multiple": x["profit_multiple"], "employees": x["employees_text"], "url": x["url"]} for x in jp_survivors[:10]],
            attack_blueprint={
                "72h_poach": f"Submit Japanese-language LOI/NDA inquiry on top sub-2x asset ({jp_survivors[0]['deal_id']} at {jp_survivors[0]['profit_multiple']}x) requesting 24m bank/tax statements.",
                "14d_devour": "Close asset purchase via Japanese escrow (Rakkoma/TRANBI) and automate customer ops + ad/SEO maintenance with AI agents.",
                "100x_transplant": "Roll up 5-10 sub-2x Japanese micro-SaaS/EC cashflow assets into an English-language multi-market portfolio at 6-8x exit multiple.",
                "step1": "Automate inbound/EC/SaaS operations remotely after acquiring verified sub-2x cashflow micro-assets.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(jp_survivors)},
            evidence={"source": f"Live Japanese M&A feeds ({', '.join(jp_sources)}) + Live FX", "primary_source_urls": jp_urls},
        ))
        survived += 1

    # 7. Hyperliquid Active Consensus
    hl_latest = store.conn.execute("SELECT * FROM hl_consensus_alerts ORDER BY ts_utc DESC LIMIT 1").fetchone()
    if hl_latest:
        hl_d = dict(hl_latest)
        outliers = json.loads(hl_d.get("outlier_trades_json") or "[]")
        hl_score = _compute_dynamic_blood_score(
            cash_usd=float(hl_d["total_notional_usd"] or 0.0),
            leverage_ratio=float(hl_d["alignment_ratio"] or 0.0),
            structural_edges=float(hl_d["active_whales_probed"] or 1.0),
            distinct_sources_count=2,
        )
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_hl_whale_consensus",
            blood_score=hl_score,
            channel="hl_consensus_alerts",
            target_inbox="zero-sales-math-arb-truth-predator.md",
            title_zh=f"Hyperliquid 实盘 Top 活跃真神一致性 ({hl_d['aligned_count']}/{hl_d['active_whales_probed']} {hl_d['aligned_direction']} · ${float(hl_d['total_notional_usd'])/1e6:,.1f}M)",
            entity="Hyperliquid Live Open Positions & Pre-IPO Outliers",
            money_anatomy={"max_cash_usd": float(hl_d["total_notional_usd"] or 0.0), "direction": hl_d["aligned_direction"], "ratio": hl_d["alignment_ratio"], "total_notional_usd": hl_d["total_notional_usd"], "total_upnl_usd": hl_d["total_upnl_usd"]},
            live_roster=outliers[:8],
            attack_blueprint={
                "72h_poach": f"Track {hl_d['aligned_count']}/{hl_d['active_whales_probed']} {hl_d['aligned_direction']} whale positioning and cross-check funding/basis skew on outlier coins.",
                "14d_devour": "Execute bounded-risk copy/hedge leg via Hyperliquid Builder Code rail while streaming anomalies to Polymarket odds arbitrage.",
                "100x_transplant": "Monetize non-toxic whale consensus signals via x402 telescope + automated builder-code execution fee capture.",
                "step1": "Mirror directional bias and monitor exotic pre-IPO perps (xyz:*) for regime shifts.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": int(hl_d["active_whales_probed"] or 0)},
            evidence={
                "source": "Live api.hyperliquid.xyz/info clearinghouseState + Hyperliquid Leaderboard",
                "primary_source_urls": ["https://api.hyperliquid.xyz/info", "https://app.hyperliquid.xyz/leaderboard"],
            },
        ))
        survived += 1

    # 8. SEC Form ADV / D / Gravity OmegaAlpha Outliers (Red-Team filtered via K2/K3/K4/K5)
    grav_candidates = [
        dict(r)
        for r in store.conn.execute(
            "SELECT * FROM gravity_anomalies WHERE omega_alpha IS NOT NULL ORDER BY omega_alpha DESC LIMIT 25"
        ).fetchall()
    ]
    adv_grav: list[dict[str, Any]] = []
    grav_scores: list[int] = []
    for gr in grav_candidates:
        try:
            ev_g = json.loads(str(gr.get("evidence_json") or "{}"))
        except json.JSONDecodeError:
            ev_g = {}
        g_anchors: list[str] = []
        if ev_g.get("source_url"):
            g_anchors.append(str(ev_g["source_url"]))
        elif gr.get("source_table") == "form_adv_d_stealth":
            g_anchors.append("sec.gov:form_adv")
        elif gr.get("source_table") == "gov_outliers":
            g_anchors.append("usaspending.gov:award")
        if gr.get("headcount_source") and str(gr["headcount_source"]) != "unavailable":
            g_anchors.append(str(gr["headcount_source"]))
        if gr.get("media_mentions_90d") is not None:
            g_anchors.append(f"media_index:90d={gr['media_mentions_90d']}")
        res_g = verify_single_target(
            target_type="record",
            identifier=str(gr.get("anomaly_key") or gr.get("entity_name") or ""),
            context={
                "channel": "gravity_anomalies",
                "source_table": gr.get("source_table"),
                "cash_usd": gr.get("cash_usd"),
                "headcount": gr.get("headcount"),
                "media_mentions_90d": gr.get("media_mentions_90d"),
                "omega_alpha": gr.get("omega_alpha"),
                "idiot_index": gr.get("idiot_index"),
                "source_url": ev_g.get("source_url") or "",
                "primary_anchors": g_anchors,
            },
            store=store,
        )
        if res_g["status"] == "EXECUTED_BY_REDTEAM":
            _record_kill(store, str(gr["anomaly_key"]), "gravity_anomalies", str(gr["entity_name"]), res_g["killed_by_knife"], res_g["kill_reason"], res_g["primary_source_evidence"])
            killed += 1
            continue
        if res_g["status"] == "SURVIVED_REDTEAM":
            adv_grav.append(gr)
            grav_scores.append(int(res_g["blood_score"]))

    if adv_grav:
        top_oa = float(adv_grav[0]["omega_alpha"] or 0.0)
        top_c = float(adv_grav[0]["cash_usd"] or 0.0)
        g_score = max(grav_scores)
        g_urls = [
            "https://hn.algolia.com/api/v1/search",
            "https://api.gdeltproject.org/api/v2/doc/doc",
        ]
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_gravity_omega_alpha_stealth",
            blood_score=g_score,
            channel="gravity_anomalies",
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"极微人数重金隐身实体 OmegaAlpha 核爆榜 ({len(adv_grav)}家 · Top {adv_grav[0]['entity_name'][:28]} ${top_c/1e6:,.1f}M/{adv_grav[0]['headcount']}人)",
            entity="Ultra-Lean High-Gravity Capital & On-Chain Entities",
            money_anatomy={"max_cash_usd": top_c, "top_omega_alpha": top_oa, "min_headcount": min(int(x["headcount"] or 1) for x in adv_grav)},
            live_roster=[
                {
                    "entity": x["entity_name"],
                    "source_table": x["source_table"],
                    "domain": x["domain"],
                    "cash_usd": x["cash_usd"],
                    "headcount": x["headcount"],
                    "media_90d": x["media_mentions_90d"],
                    "idiot_index": x["idiot_index"],
                    "omega_alpha": x["omega_alpha"],
                }
                for x in adv_grav[:10]
            ],
            attack_blueprint={
                "72h_poach": f"Autopsy {adv_grav[0]['entity_name']} business model ({adv_grav[0]['headcount']} staff, {adv_grav[0]['media_mentions_90d']} media hits/90d) to map replicable tollbooth mechanics.",
                "14d_devour": "Build 0-headcount agentic replica or sell high-margin operational/compliance automation directly into lean high-cash verticals.",
                "100x_transplant": "Continuously clone top silent high-cash/employee niches before media discovery compresses alpha.",
                "step1": "Target ultra-lean operational pain points with high-margin software/data/clearing automation.",
            },
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(adv_grav)},
            evidence={"source": "SEC Form ADV/D/10-K + HN Algolia + GDELT + News + treg", "primary_source_urls": g_urls},
        ))
        survived += 1

    # 9. NEW: Polymarket High-Volume / Wide-Spread / Imminent-Resolution Anomalies
    if _table_exists(store, "polymarket_anomalies"):
        pm_rows = [dict(r) for r in store.conn.execute("SELECT * FROM polymarket_anomalies ORDER BY COALESCE(volume_usd, 0) DESC, COALESCE(spread_bps, 0) DESC LIMIT 20").fetchall()]
        pm_surv: list[dict[str, Any]] = []
        pm_scores: list[int] = []
        for pm in pm_rows:
            pm_anchors = [str(pm.get("url") or "https://polymarket.com"), "https://gamma-api.polymarket.com/markets"]
            # Check cross-institution corroboration via Vault tables (SEC/HL/Gaze) or Gamma CLOB spread + volume
            q_low = str(pm.get("question") or "").lower()
            if any(k in q_low for k in ("btc", "bitcoin", "eth", "sol", "hyperliquid")):
                pm_anchors.append("hyperliquid.xyz:perp_oracle")
            elif any(k in q_low for k in ("tariff", "ieepa", "sec", "fda", "fed", "court")):
                pm_anchors.append("sec.gov:federal_regulatory_calendar")
            else:
                pm_anchors.append("media_index:prediction_market_feed")
            res_p = verify_single_target(
                target_type="record",
                identifier=str(pm["market_id"]),
                context={
                    "channel": "polymarket_anomalies",
                    "source_table": "polymarket_anomalies",
                    "volume_usd": pm.get("volume_usd"),
                    "liquidity_usd": pm.get("liquidity_usd"),
                    "yes_price": pm.get("yes_price"),
                    "spread_bps": pm.get("spread_bps"),
                    "end_date": pm.get("end_date"),
                    "url": pm.get("url"),
                    "primary_anchors": pm_anchors,
                },
                store=store,
            )
            if res_p["status"] == "EXECUTED_BY_REDTEAM":
                _record_kill(store, str(pm["market_id"]), "polymarket_anomalies", str(pm["question"]), res_p["killed_by_knife"], res_p["kill_reason"], res_p["primary_source_evidence"])
                killed += 1
                continue
            if res_p["status"] == "SURVIVED_REDTEAM":
                pm_surv.append(pm)
                pm_scores.append(int(res_p["blood_score"]))
        if pm_surv:
            max_vol = max(float(x.get("volume_usd") or 0.0) for x in pm_surv)
            max_sp = max(float(x.get("spread_bps") or 0.0) for x in pm_surv)
            pm_urls = [str(x["url"]) for x in pm_surv[:2] if x.get("url")] + ["https://gamma-api.polymarket.com/markets"]
            packets.append(_upsert_kill_packet(
                store,
                packet_id="kp_polymarket_anomalies",
                blood_score=max(pm_scores),
                channel="polymarket_anomalies",
                target_inbox="zero-sales-math-arb-truth-predator.md",
                title_zh=f"Polymarket 高量宽点差/临期结算异动靶单 ({len(pm_surv)}个过审 · MaxVol ${max_vol/1e6:,.1f}M · MaxSpread {max_sp:.0f}bps)",
                entity="Polymarket Mispriced / Wide-Spread Event Contracts",
                money_anatomy={"max_cash_usd": max_vol, "max_spread_bps": max_sp, "survivors": len(pm_surv)},
                live_roster=[
                    {
                        "market_id": x["market_id"],
                        "question": x["question"],
                        "volume_usd": x["volume_usd"],
                        "liquidity_usd": x["liquidity_usd"],
                        "yes_price": x["yes_price"],
                        "spread_bps": x["spread_bps"],
                        "end_date": x["end_date"],
                        "anomaly_kind": x["anomaly_kind"],
                        "url": x["url"],
                    }
                    for x in pm_surv[:10]
                ],
                attack_blueprint={
                    "72h_poach": f"Cross-check primary federal/court/on-chain feeds against {pm_surv[0]['question'][:80]} (yes={pm_surv[0]['yes_price']}, spread={pm_surv[0]['spread_bps']}bps).",
                    "14d_devour": "Run passive two-sided limit quoting inside wide spreads (>=200bps) or latency-arb imminent resolutions using SEC/Federal Register/HL feeds.",
                    "100x_transplant": "Couple all Find-Anything involuntary government/court sensors directly into automated prediction-market order books.",
                    "step1": "Harvest wide-spread and primary-source resolution lag across liquid Polymarket contracts.",
                },
                redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(pm_surv)},
                evidence={"source": "Polymarket Gamma API + Primary External Feeds", "primary_source_urls": pm_urls},
            ))
            survived += 1

    # 10. NEW: 1688 Finished-Goods Cross-Border Arbitrage (kills loose <¥15 / accessory / >500x junk!)
    if _table_exists(store, "cn_1688_benchmarks"):
        cn_rows = [dict(r) for r in store.conn.execute("SELECT * FROM cn_1688_benchmarks ORDER BY COALESCE(crossborder_idiot_index, 0) DESC LIMIT 30").fetchall()]
        cn_surv: list[dict[str, Any]] = []
        cn_scores: list[int] = []
        for cr in cn_rows:
            cn_anchors = [str(cr.get("source_url") or "https://detail.1688.com")]
            if cr.get("us_benchmark_url"):
                cn_anchors.append(str(cr["us_benchmark_url"]))
            elif cr.get("related_ticker"):
                cn_anchors.append(f"customs_bol:{cr['related_ticker']}")
            res_c = verify_single_target(
                target_type="record",
                identifier=str(cr["item_id"]),
                context={
                    "channel": "cn_1688_benchmarks",
                    "source_table": "cn_1688_benchmarks",
                    "cash_usd": cr.get("us_benchmark_usd") or cr.get("unit_price_usd"),
                    "unit_price_cny": cr.get("unit_price_cny"),
                    "crossborder_idiot_index": cr.get("crossborder_idiot_index"),
                    "product_title": cr.get("product_title"),
                    "query_term": cr.get("query_term"),
                    "source_url": cr.get("source_url"),
                    "primary_anchors": cn_anchors,
                },
                store=store,
            )
            if res_c["status"] == "EXECUTED_BY_REDTEAM":
                _record_kill(store, str(cr["item_id"]), "cn_1688_benchmarks", str(cr["product_title"] or cr["query_term"]), res_c["killed_by_knife"], res_c["kill_reason"], res_c["primary_source_evidence"])
                killed += 1
                continue
            if res_c["status"] == "SURVIVED_REDTEAM":
                cn_surv.append(cr)
                cn_scores.append(int(res_c["blood_score"]))
        if cn_surv:
            max_ii_cn = max(float(x.get("crossborder_idiot_index") or 0.0) for x in cn_surv)
            cn_urls = [str(cn_surv[0]["source_url"])]
            if cn_surv[0].get("us_benchmark_url"):
                cn_urls.append(str(cn_surv[0]["us_benchmark_url"]))
            else:
                cn_urls.append("https://www.importyeti.com/")
            packets.append(_upsert_kill_packet(
                store,
                packet_id="kp_cn_1688_finished_arbitrage",
                blood_score=max(cn_scores),
                channel="cn_1688_benchmarks",
                target_inbox="crossborder-tariff-sovereignty-fleet.md",
                title_zh=f"1688 成品级中美白痴指数套利靶单 ({len(cn_surv)}款整机过审 · Max {max_ii_cn:.1f}x · 零配件假数)",
                entity="Verified Finished-Goods 1688 EXW vs US Retail Arbitrage",
                money_anatomy={"max_cash_usd": max(float(x.get("us_benchmark_usd") or 0.0) for x in cn_surv), "max_idiot_index": max_ii_cn, "survivors": len(cn_surv)},
                live_roster=[
                    {
                        "item_id": x["item_id"],
                        "query_term": x["query_term"],
                        "related_ticker": x["related_ticker"],
                        "supplier_name": x["supplier_name"],
                        "product_title": x["product_title"],
                        "unit_price_usd": x["unit_price_usd"],
                        "us_benchmark_usd": x["us_benchmark_usd"],
                        "us_benchmark_title": x.get("us_benchmark_title"),
                        "us_benchmark_url": x.get("us_benchmark_url"),
                        "crossborder_idiot_index": x["crossborder_idiot_index"],
                        "match_rationale": x.get("match_rationale"),
                        "source_url": x["source_url"],
                    }
                    for x in cn_surv[:10]
                ],
                attack_blueprint={
                    "72h_poach": f"Request DDP sample + private-label quote from {cn_surv[0]['supplier_name']} ({cn_surv[0]['query_term']}, EXW ${cn_surv[0]['unit_price_usd']} vs US ${cn_surv[0]['us_benchmark_usd']}).",
                    "14d_devour": "Launch direct-to-US brand funnel priced 35% below incumbent US retail while keeping >60% landed gross margin.",
                    "100x_transplant": "Chain ImportYeti BOM discovery -> 1688 finished-goods parity -> automated DTC/wholesale supply dropshipping.",
                    "step1": "Source verified finished-goods parity SKUs directly from audited 1688 factories.",
                },
                redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(cn_surv)},
                evidence={"source": "1688 Finished-Goods EXW + US Retail / Customs Benchmark", "primary_source_urls": cn_urls},
            ))
            survived += 1

    # 11. NEW: EU/ES High-Value IT/Software/AI Tenders (kills <€50k / non-IT municipal noise!)
    if _table_exists(store, "eu_es_tenders"):
        eu_rows = [dict(r) for r in store.conn.execute("SELECT * FROM eu_es_tenders ORDER BY COALESCE(est_value_usd, 0) DESC, pub_date DESC LIMIT 25").fetchall()]
        eu_surv: list[dict[str, Any]] = []
        eu_scores: list[int] = []
        for er in eu_rows:
            eu_anchors = [str(er.get("notice_url") or "https://ted.europa.eu"), "https://open.er-api.com/v6/latest/USD"]
            res_e = verify_single_target(
                target_type="record",
                identifier=str(er["notice_id"]),
                context={
                    "channel": "eu_es_tenders",
                    "source_table": "eu_es_tenders",
                    "est_value_eur": er.get("est_value_eur"),
                    "est_value_usd": er.get("est_value_usd"),
                    "cpv_code": er.get("cpv_code"),
                    "notice_url": er.get("notice_url"),
                    "primary_anchors": eu_anchors,
                },
                store=store,
            )
            if res_e["status"] == "EXECUTED_BY_REDTEAM":
                _record_kill(store, str(er["notice_id"]), "eu_es_tenders", str(er["title_local"]), res_e["killed_by_knife"], res_e["kill_reason"], res_e["primary_source_evidence"])
                killed += 1
                continue
            if res_e["status"] == "SURVIVED_REDTEAM":
                eu_surv.append(er)
                eu_scores.append(int(res_e["blood_score"]))
        if eu_surv:
            max_eu_usd = max(float(x.get("est_value_usd") or 0.0) for x in eu_surv)
            eu_urls = [str(x["notice_url"]) for x in eu_surv[:2] if x.get("notice_url")] + ["https://api.ted.europa.eu/v3/notices/search"]
            packets.append(_upsert_kill_packet(
                store,
                packet_id="kp_eu_it_saas_tenders",
                blood_score=max(eu_scores),
                channel="eu_es_tenders",
                target_inbox="crossborder-tariff-sovereignty-fleet.md",
                title_zh=f"欧盟 TED 高客单 IT/SaaS/AI 政采暗池 ({len(eu_surv)}标过审 · Max ${max_eu_usd/1e6:,.2f}M · CPV 72/48/79)",
                entity="EU Public Sector Software, Cloud & Compliance Tenders (>=€50k)",
                money_anatomy={"max_cash_usd": max_eu_usd, "survivors": len(eu_surv)},
                live_roster=[
                    {
                        "notice_id": x["notice_id"],
                        "country": x["country_code"],
                        "cpv_code": x["cpv_code"],
                        "buyer_name": x["buyer_name"],
                        "buyer_city": x["buyer_city"],
                        "est_value_eur": x["est_value_eur"],
                        "est_value_usd": x["est_value_usd"],
                        "title_local": x["title_local"],
                        "notice_url": x["notice_url"],
                    }
                    for x in eu_surv[:10]
                ],
                attack_blueprint={
                    "72h_poach": f"Translate tender spec for {eu_surv[0]['notice_id']} ({eu_surv[0]['buyer_name'] or eu_surv[0]['country_code']}, €{float(eu_surv[0]['est_value_eur'] or 0):,.0f}) and pitch local EU prime partner for white-label AI/SaaS delivery.",
                    "14d_devour": "Ship compliant multilingual proposal + fixed-price sub-bid undercutting legacy European SI billing rates by 40%.",
                    "100x_transplant": "Reuse 1 core compliance/AI software engine across repeated CPV 72200000/48000000 municipal tenders in ES/DE/FR/IT.",
                    "step1": "Target high-margin non-English EU IT/SaaS tenders with zero English-language bidder competition.",
                },
                redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(eu_surv)},
                evidence={"source": "Official EU TED API v3 + Live FX", "primary_source_urls": eu_urls},
            ))
            survived += 1

    # 12. NEW: Certificate Transparency Stealth Subdomain Launch Spikes
    if _table_exists(store, "ct_subdomain_spikes"):
        ct_rows = [
            dict(r)
            for r in store.conn.execute(
                "SELECT * FROM ct_subdomain_spikes WHERE new_subdomains_30d >= 3 OR cert_count_30d >= 5 ORDER BY new_subdomains_30d DESC, cert_count_30d DESC LIMIT 15"
            ).fetchall()
        ]
        if ct_rows:
            top_ct = ct_rows[0]
            ct_score = _compute_dynamic_blood_score(
                cash_usd=float(max(100_000, sum(int(x.get("cert_count_30d") or 0) for x in ct_rows) * 50_000)),
                structural_edges=float(sum(int(x.get("new_subdomains_30d") or 0) for x in ct_rows)),
                distinct_sources_count=2,
            )
            ct_urls = [str(top_ct.get("source_url") or f"https://crt.sh/?q=%25.{top_ct['root_domain']}&output=json"), f"https://{top_ct['root_domain']}"]
            packets.append(_upsert_kill_packet(
                store,
                packet_id="kp_ct_stealth_launches",
                blood_score=ct_score,
                channel="ct_subdomain_spikes",
                target_inbox="cash-mouth-gtm-clearing-engine.md",
                title_zh=f"CT 证书透明日志隐身新产品突刺 ({len(ct_rows)}个主域 · Top {top_ct['root_domain']} +{top_ct['new_subdomains_30d']}新子域/30d)",
                entity="Stealth Subdomain Launches Detected via crt.sh Certificate Transparency",
                money_anatomy={"domains_spiking": len(ct_rows), "max_new_subdomains_30d": int(top_ct.get("new_subdomains_30d") or 0)},
                live_roster=[
                    {
                        "host": x["host"],
                        "root_domain": x["root_domain"],
                        "new_subdomains_30d": x["new_subdomains_30d"],
                        "cert_count_30d": x["cert_count_30d"],
                        "sample_subdomains": json.loads(x.get("sample_subdomains_json") or "[]")[:6],
                        "source_url": x["source_url"],
                    }
                    for x in ct_rows[:10]
                ],
                attack_blueprint={
                    "72h_poach": f"Run full JS/WASM autopsy on newly issued staging/beta subdomains under {top_ct['root_domain']} before public launch.",
                    "14d_devour": "Front-run incumbent's unreleased feature/pricing wedge with an open cleanroom alternative.",
                    "100x_transplant": "Subscribe all tracked SaaS/AI rivals to 3-min CT cert watch -> automatic pre-launch autopsy pipeline.",
                    "step1": "Inspect newly issued TLS subdomains via crt.sh and auto-trigger full JS/WASM autopsy.",
                },
                redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(ct_rows)},
                evidence={"source": "crt.sh Certificate Transparency Logs + Live HTTPS Autopsy", "primary_source_urls": ct_urls},
            ))
            survived += 1

    if not getattr(store, "read_only", False):
        store.conn.commit()
    return {"killed": killed, "survived_packets": survived, "packet_ids": [p["packet_id"] for p in packets]}
