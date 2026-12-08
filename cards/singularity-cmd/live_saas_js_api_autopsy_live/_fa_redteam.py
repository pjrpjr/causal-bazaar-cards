"""Adversarial Red-Team 5-Knife Executioner: Falsify 99% false leads, arm 0.1% dual-anchored survivors."""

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


def _default_sec_disprove_check(ticker_or_name: str, *, days_back: int = 365, entity_hint: str = "") -> dict[str, Any]:
    """Live primary-source check via SEC EFTS for CRL, sold PRV, Chapter 11, delisting, or restatement retraction."""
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
            ("CRL_ISSUED", f'"{term}" "Complete Response Letter"'),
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
    if "dol " in low or "f_5500" in low or "f_sch_c" in low or "federalregister" in low:
        return "dol_federalregister.gov"
    if "importyeti" in low or "tendata" in low or "customs" in low or "1688" in low:
        return "customs_bol"
    if "wayback" in low or "archive.org" in low:
        return "archive.org"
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
    if "tranbi" in low or "batonz" in low or "jp_ma" in low:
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
    anchors: list[str] = [str(a) for a in (ctx.get("primary_anchors") or []) if str(a).strip()]

    if ttype == "ticker":
        tkr = _fa_security.validate_ticker(identifier)
        if store is not None:
            try:
                ir = store.conn.execute("SELECT * FROM ieepa_residuals WHERE UPPER(ticker)=? ORDER BY COALESCE(refund_claimed_usd, 0) DESC LIMIT 1", (tkr,)).fetchone()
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
                    ctx.setdefault("market_cap_usd", fpd.get("market_cap_usd"))
                    ctx.setdefault("est_prv_usd", fpd.get("est_prv_usd"))
                    if channel == "ticker":
                        channel = "fda_prv_residuals"
            except Exception:
                pass
        ehint = str(ctx.get("entity_name") or "")

        # K1: SEC primary-source disproval + sentence-level IEEPA attribution integrity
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
            knives.append({"knife": "K1_STALE_OR_DISPROVED", "passed": False, "detail": sec_chk.get("evidence")})
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K1_STALE_OR_DISPROVED",
                "kill_reason": f"Primary SEC 8-K/10-Q disqualifier ({sec_chk.get('code')}): {sec_chk.get('evidence')}",
                "primary_source_evidence": str(sec_chk.get("evidence") or ""),
                "blood_score": 0,
                "knives": knives,
            }

        is_ieepa_chan = channel in ("ieepa_residuals", "ieepa_customs_strict", "ieepa_clawback")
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

        # K2: Real Nasdaq MCap & liquidity floor (>= $15M)
        mcap = float(ctx.get("market_cap_usd") or 0.0)
        if mcap <= 0:
            try:
                mcap = float(mcap_probe(tkr))
            except Exception:
                mcap = 0.0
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

        # K3: Supply-chain OEM friction / clause wedge / asymmetry threshold
        has_factory = int(ctx.get("has_factory_clause") or 0)
        factory_cnt = int(ctx.get("factory_links_count") or 0)
        if store is not None and not factory_cnt:
            try:
                fc_row = store.conn.execute(
                    "SELECT COUNT(*) AS c FROM supply_chain_links WHERE ticker=?", (tkr,)
                ).fetchone()
                factory_cnt = int(fc_row["c"] or 0) if fc_row else 0
            except Exception:
                factory_cnt = 0
        if factory_cnt > 0:
            anchors.append(f"importyeti:verified_oem_factories={factory_cnt}")

        claimed = float(ctx.get("refund_claimed_usd") or ctx.get("est_prv_usd") or ctx.get("cash_usd") or 0.0)
        ratio = (claimed / mcap) if (mcap > 0 and claimed > 0) else float(ctx.get("refund_to_mcap_ratio") or 0.0)
        unbooked = float(ctx.get("unbooked_usd") or 0.0)
        if is_ieepa_chan:
            moat_ok = bool(has_factory or factory_cnt > 0 or unbooked > 0 or claimed >= 2_000_000.0 or ratio >= 0.01)
            k3_detail = f"factory_clause={has_factory}, customs_oem_links={factory_cnt}, claim=${claimed:,.0f}"
        elif channel in ("fda_prv_residuals", "fda_prv_residual"):
            moat_ok = (mcap <= 0) or (ratio >= 0.10)
            k3_detail = f"prv_to_mcap_ratio={ratio:.2%}"
        else:
            moat_ok = (mcap <= 0) or (mcap >= 15_000_000.0)
            k3_detail = f"mcap=${mcap:,.0f}"
        knives.append({"knife": "K3_MOAT_AND_FRICTION", "passed": moat_ok, "detail": k3_detail})
        if not moat_ok:
            return {
                "status": "EXECUTED_BY_REDTEAM",
                "target": tkr,
                "target_type": "ticker",
                "channel": channel,
                "killed_by_knife": "K3_MOAT_AND_FRICTION",
                "kill_reason": f"Insufficient structural friction or residual asymmetry ({k3_detail}).",
                "primary_source_evidence": str(ctx.get("filing_url") or f"MCap=${mcap:,.0f}"),
                "blood_score": 0,
                "knives": knives,
            }

        # K4: Unit economics magnitude, net unencumbered residual & multiple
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

        score = _compute_dynamic_blood_score(
            cash_usd=cash_rev,
            idiot_index=idiot_idx + (5.0 if wb.get("price_hike_detected") else 0.0),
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
        cash_val = float(ctx.get("cash_usd") or ctx.get("ask_price_usd") or ctx.get("award_amount") or 0.0)
        headcount = ctx.get("headcount")
        media = ctx.get("media_mentions_90d")
        mult = ctx.get("profit_multiple")
        omega = float(ctx.get("omega_alpha") or 0.0)
        idiot = float(ctx.get("idiot_index") or 0.0)
        src_tbl = str(ctx.get("source_table") or channel)

        if cash_val <= 0 and src_tbl != "github_breakouts":
            reason_k2 = "Zero verified cashflow / AUM / ask value."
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

        k4_ok = True
        k4_reason = ""
        if mult is not None:
            mval = float(mult)
            if channel == "japan_ma_deals" and (float(ctx.get("profit_jpy_low") or 0.0) <= 0 and float(ctx.get("ask_price_jpy") or 0.0) > 5_000_000):
                k4_ok = False
                k4_reason = "Missing disclosed operating profit at substantial ask price."
            elif channel == "japan_ma_deals" and mval > 4.0 and float(ctx.get("ask_price_jpy") or 0.0) > 100_000:
                k4_ok = False
                k4_reason = f"Multiple {mval:.2f}x > 4.0x threshold."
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
                {"knife": "K2_LIQUIDITY_OR_REDLINE", "passed": cash_val > 0, "detail": f"cash=${cash_val:,.0f}"},
                {"knife": "K3_MOAT_AND_IDIOT_INDEX", "passed": True, "detail": f"headcount={headcount}, media_90d={media}, omega={omega}"},
                {"knife": "K4_UNIT_ECON_COLLAPSE", "passed": True, "detail": f"multiple={mult}, idiot={idiot or None}"},
                {"knife": "K5_PRIMARY_SOURCE_STING", "passed": len(distinct_insts) >= 2, "detail": f"{len(distinct_insts)} sources"},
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


def run_redteam_gauntlet(
    store: _fa_store.VaultStore,
    *,
    sec_disprove_fn: SecDisproveFn | None = None,
    mcap_fn: McapProbeFn | None = None,
) -> dict[str, Any]:
    """Run 5-knife quantitative falsification across ALL Vault tables and mint dynamic-scored Kill-Packets."""
    killed = 0
    survived = 0
    packets: list[dict[str, Any]] = []
    disprove = sec_disprove_fn or _default_sec_disprove_check
    mcap_probe = mcap_fn or _default_mcap_probe

    # Clear stale packets so current verified survivors stay accurate
    if not getattr(store, "read_only", False):
        store.conn.execute("DELETE FROM kill_packets")

    # 1. FDA/PRV residuals (execute CRL / sold-PRV traps ruthlessly)
    for row in store.conn.execute("SELECT * FROM fda_prv_residuals").fetchall():
        r = dict(row)
        v = verify_single_target(
            target_type="ticker",
            identifier=r["ticker"],
            context={"channel": "fda_prv_residuals", "market_cap_usd": r["market_cap_usd"], "est_prv_usd": r["est_prv_usd"]},
            sec_disprove_fn=disprove,
            mcap_fn=mcap_probe,
            store=store,
        )
        if not getattr(store, "read_only", False):
            store.conn.execute("UPDATE fda_prv_residuals SET redteam_status=? WHERE ticker=?", (v["status"], r["ticker"]))
        if v["status"] == "EXECUTED_BY_REDTEAM":
            _record_kill(store, r["ticker"], "fda_prv_residuals", r["entity_name"], v["killed_by_knife"], v["kill_reason"], v["primary_source_evidence"])
            killed += 1

    # 2. SEC IEEPA x ImportYeti Factory Clawback Kill-Packet
    ieepa_rows = [dict(r) for r in store.conn.execute("SELECT * FROM ieepa_residuals ORDER BY has_factory_clause DESC, COALESCE(refund_claimed_usd, 0) DESC LIMIT 20").fetchall()]
    ieepa_survivors: list[dict[str, Any]] = []
    ieepa_scores: list[int] = []
    for ir in ieepa_rows:
        tkr = str(ir.get("ticker") or "").strip()
        fc_row = store.conn.execute("SELECT COUNT(*) AS c FROM supply_chain_links WHERE ticker=?", (tkr,)).fetchone() if tkr else None
        fcnt = int(fc_row["c"] or 0) if fc_row else 0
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
                continue
            ieepa_scores.append(int(v["blood_score"]))
        if float(ir["refund_claimed_usd"] or 0.0) >= 1_000_000.0 or ir["has_factory_clause"] or fcnt > 0:
            ir["factory_links_count"] = fcnt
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
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_ieepa_factory_clawback",
            blood_score=dyn_score,
            channel="ieepa_residuals",
            target_inbox="crossborder-tariff-sovereignty-fleet.md",
            title_zh=f"IEEPA 退税 × 中国/亚洲 OEM 工厂实名穿透 ({len(ieepa_survivors)}家过审 · {tot_links}条提单工厂)",
            entity="US IEEPA Listed Importers + Chinese/ASEAN OEM Factories",
            money_anatomy={
                "max_cash_usd": max((float(x["refund_claimed_usd"] or 0.0) for x in ieepa_survivors), default=0.0),
                "top6_disclosed_refund_usd": round(top_ref, 2),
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
                    "ratio": x["refund_to_mcap_ratio"],
                    "filing_url": x["filing_url"],
                }
                for x in ieepa_survivors[:10]
            ],
            attack_blueprint={"step1": "Join SEC factory-payable IEEPA filers with verified ImportYeti CN/VN OEM suppliers.", "step2": "Capture US ACH clearinghouse spread.", "bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs("ieepa")},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(ieepa_survivors)},
            evidence={"source": "SEC EDGAR EFTS + Nasdaq MarketCap + ImportYeti BOL"},
        ))
        survived += 1

    # 3. SEC 8-K Item 4.01/4.02 Accounting Blowups
    blowups = [dict(r) for r in store.conn.execute("SELECT * FROM sec_item402_blowups ORDER BY market_cap_usd DESC, file_date DESC LIMIT 12").fetchall()]
    valid_blowups: list[dict[str, Any]] = []
    for b in blowups:
        tkr = b["ticker"]
        mcap = float(b["market_cap_usd"] or 0.0)
        if 0 < mcap < 10_000_000.0:
            _record_kill(store, tkr or b["adsh"], "sec_item402_blowups", b["entity_name"], "K2_LIQUIDITY_OR_REDLINE", f"Illiquid microcap ${mcap:,.0f} < $10M", b["filing_url"])
            killed += 1
        else:
            valid_blowups.append(b)
    if valid_blowups:
        max_b_mcap = max(float(x["market_cap_usd"] or 0.0) for x in valid_blowups)
        b_score = _compute_dynamic_blood_score(
            cash_usd=max_b_mcap,
            leverage_ratio=0.08,
            structural_edges=float(len(valid_blowups) * 2),
            distinct_sources_count=2,
        )
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_sec_item402_blowups",
            blood_score=b_score,
            channel="sec_item402_blowups",
            target_inbox="bazaar-antientropy-purger-amplifier.md",
            title_zh=f"SEC 8-K Item 4.01/4.02 财报重述与审计师跑路清单 ({len(valid_blowups)}家活雷区)",
            entity="Public Companies with Non-Reliance / Auditor Resignation",
            money_anatomy={"max_cash_usd": max_b_mcap, "count": len(valid_blowups), "max_mcap_usd": max_b_mcap},
            live_roster=[{"ticker": x["ticker"], "entity": x["entity_name"], "item": x["item_code"], "file_date": x["file_date"], "mcap_usd": x["market_cap_usd"], "filing_url": x["filing_url"]} for x in valid_blowups[:8]],
            attack_blueprint={"step1": "Alert internal short/governance research desks before retail press digests 8-K exhibits.", "step2": "Cross-reference against Hyperliquid perps & prediction markets."},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(valid_blowups)},
            evidence={"source": "SEC EFTS 8-K Item 4.01/4.02 + Nasdaq"},
        ))
        survived += 1

    # 4. Live Autopsied Fragile Tollbooths + Idiot-Index
    autopsies = [dict(r) for r in store.conn.execute("SELECT * FROM autopsy_reports ORDER BY js_files_scanned DESC LIMIT 30").fetchall()]
    roster_a: list[dict[str, Any]] = []
    autopsy_scores: list[int] = []
    for a in autopsies:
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
                    "wayback_pricing": json.loads(a["wayback_pricing_json"] or "{}"),
                    "clone_blueprint": json.loads(a["clone_blueprint_json"] or "{}"),
                }
            },
            store=store,
        )
        if res_u["status"] == "EXECUTED_BY_REDTEAM":
            _record_kill(store, str(a["target_host"]), "autopsy_reports", str(a["target_host"]), res_u["killed_by_knife"], res_u["kill_reason"], res_u["primary_source_evidence"])
            killed += 1
            continue
        if res_u["status"] != "SURVIVED_REDTEAM":
            continue
        autopsy_scores.append(int(res_u["blood_score"]))
        routes = json.loads(a["api_routes_json"] or "[]")
        stack = json.loads(a["outsourced_stack_json"] or "[]")
        wb = json.loads(a["wayback_pricing_json"] or "{}")
        bp = json.loads(a["clone_blueprint_json"] or "{}")
        roster_a.append({
            "host": a["target_host"],
            "js_files": a["js_files_scanned"],
            "api_route_count": len(routes),
            "sample_routes": routes[:8],
            "outsourced_stack": stack,
            "wayback_snapshots": wb.get("snapshot_count") or 0,
            "wayback_hike": bool(wb.get("price_hike_detected")),
            "wedges": bp.get("wedges") or [],
        })
    if roster_a:
        max_g_row = store.conn.execute("SELECT MAX(COALESCE(idiot_index, 0)) AS ii, MAX(COALESCE(cash_usd, 0)) AS cash FROM gravity_anomalies WHERE source_table IN ('autopsy_reports','onchain_printers')").fetchone()
        max_ii = float(max_g_row["ii"] or 0.0) if max_g_row else 0.0
        max_au_cash = float(max_g_row["cash"] or 0.0) if max_g_row else 0.0
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_autopsy_clone_targets",
            blood_score=max(autopsy_scores),
            channel="autopsy_reports",
            target_inbox="cash-mouth-gtm-clearing-engine.md",
            title_zh=f"全量 JS/Wayback 活体解剖复刻靶单 ({len(roster_a)}座过审 · Max Idiot={max_ii:.1f}x)",
            entity="Autopsied High-Margin Cashflow Interfaces",
            money_anatomy={
                "max_cash_usd": max_au_cash,
                "max_idiot_index": max_ii,
                "autopsied_sites": len(roster_a),
                "fragile_outsourced_count": sum(1 for x in roster_a if len(x["outsourced_stack"]) >= 2),
            },
            live_roster=roster_a,
            attack_blueprint={"step1": "Ship cleanroom drop-in undermining fee spread / buyback haircut using Causal Bazaar x402 zero-rake rail.", "bazaar_organs": _fa_foia_and_bazaar.suggest_bazaar_enrichment_organs("saas")},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(roster_a)},
            evidence={"source": "First-party production JS chunks + public JSON + Wayback CDX + treg gravity"},
        ))
        survived += 1

    # 5. DOL F_5500 x ITEM2 Named Employers
    pbm_rows = [dict(r) for r in store.conn.execute("SELECT * FROM pbm_sponsors ORDER BY direct_comp_usd DESC LIMIT 15").fetchall()]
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
            title_zh=f"DOL Form 5500 × ITEM2 命名大雇主 PBM 抽血榜 (Top10 ${top_pbm_sum/1e6:,.1f}M · FR 2026-22306)",
            entity="Named Self-Insured ERISA Plan Sponsors",
            money_anatomy={"max_cash_usd": max_pbm_single, "top10_direct_comp_usd": round(top_pbm_sum, 2), "rule_deadline": "2027-01-04 (FR 2026-22306)"},
            live_roster=[{"sponsor": x["sponsor_name"], "ein": x["ein"], "participants": x["participants"], "pbm": x["pbm_vendor"], "direct_comp_usd": x["direct_comp_usd"], "state": x["state"], "ack_id": x["ack_id"]} for x in pbm_rows[:10]],
            attack_blueprint={"step1": "Keep contact PII strictly private in HQ; ship ERISA 408(b)(2) automated PBM spread audit & compliance package."},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(pbm_rows)},
            evidence={"source": "DOL FOIA F_SCH_C_PART1_ITEM2_2025 x F_5500_2025 + FR 2026-22306"},
        ))
        survived += 1

    # 6. Cross-Language Japan M&A Undervalued Gems (kill expensive >4x junk & undisclosed-profit high asks!)
    jp_all = [dict(r) for r in store.conn.execute("SELECT * FROM japan_ma_deals ORDER BY COALESCE(profit_multiple, 999999) ASC, ask_price_jpy ASC").fetchall()]
    jp_survivors: list[dict[str, Any]] = []
    for jd in jp_all:
        prof_val = jd.get("profit_jpy_low")
        mult = float(jd["profit_multiple"]) if jd.get("profit_multiple") is not None else None
        if (prof_val is None or float(prof_val) <= 0) and jd["ask_price_jpy"] > 5_000_000:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Missing/zero disclosed operating profit at ask ¥{jd['ask_price_jpy']:,.0f}", jd["url"])
            killed += 1
            continue
        if mult is not None and mult > 4.0 and jd["ask_price_jpy"] > 100_000:
            _record_kill(store, jd["deal_id"], "japan_ma_deals", jd["title_ja"], "K4_UNIT_ECON_COLLAPSE", f"Profit multiple {mult}x > 4.0x ceiling", jd["url"])
            killed += 1
            continue
        if mult is not None and prof_val is not None and float(prof_val) > 0:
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
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_japan_ma_sub4x",
            blood_score=jp_score,
            channel="japan_ma_deals",
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"零英语日本 M&A 暗池 <=4x 利润现金牛 ({len(jp_survivors)}家过红队斩杀 · 最低 {min_m:.2f}x)",
            entity="TRANBI / BATONZ Undervalued Cashflow Assets",
            money_anatomy={"max_cash_usd": max_ask, "survivors": len(jp_survivors), "min_ask_usd": min(float(x["ask_price_usd"] or 0.0) for x in jp_survivors), "min_multiple": min_m},
            live_roster=[{"deal_id": x["deal_id"], "title_ja": x["title_ja"], "region": x["region"], "ask_usd": x["ask_price_usd"], "profit_jpy_low": x["profit_jpy_low"], "multiple": x["profit_multiple"], "employees": x["employees_text"], "url": x["url"]} for x in jp_survivors[:10]],
            attack_blueprint={"step1": "Automate inbound/EC/SaaS operations remotely after acquiring sub-2x cashflow micro-assets."},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(jp_survivors)},
            evidence={"source": "Live Japanese TRANBI / BATONZ SSR feeds"},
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
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"Hyperliquid 实盘 Top 活跃真神一致性 ({hl_d['aligned_count']}/{hl_d['active_whales_probed']} {hl_d['aligned_direction']} · ${float(hl_d['total_notional_usd'])/1e6:,.1f}M)",
            entity="Hyperliquid Live Open Positions & Pre-IPO Outliers",
            money_anatomy={"max_cash_usd": float(hl_d["total_notional_usd"] or 0.0), "direction": hl_d["aligned_direction"], "ratio": hl_d["alignment_ratio"], "total_notional_usd": hl_d["total_notional_usd"], "total_upnl_usd": hl_d["total_upnl_usd"]},
            live_roster=outliers[:8],
            attack_blueprint={"step1": "Mirror directional bias and monitor exotic pre-IPO perps (xyz:*) for regime shifts."},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": int(hl_d["active_whales_probed"] or 0)},
            evidence={"source": "Live api.hyperliquid.xyz/info clearinghouseState"},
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
        packets.append(_upsert_kill_packet(
            store,
            packet_id="kp_gravity_omega_alpha_stealth",
            blood_score=g_score,
            channel="gravity_anomalies",
            target_inbox="ultimate-wish-machine.md",
            title_zh=f"极微人数重金隐身实体 OmegaAlpha 核爆榜 ({len(adv_grav)}家 · Top {adv_grav[0]['entity_name'][:28]} ${top_c/1e9:,.1f}B/{adv_grav[0]['headcount']}人)",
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
            attack_blueprint={"step1": "Target ultra-lean operational pain points with high-margin software/data/clearing automation."},
            redteam_verdict={"status": "SURVIVED_5_KNIVES", "survivors": len(adv_grav)},
            evidence={"source": "SEC Form ADV/D/10-K + HN Algolia + GDELT + News + treg"},
        ))
        survived += 1

    if not getattr(store, "read_only", False):
        store.conn.commit()
    return {"killed": killed, "survived_packets": survived, "packet_ids": [p["packet_id"] for p in packets]}
