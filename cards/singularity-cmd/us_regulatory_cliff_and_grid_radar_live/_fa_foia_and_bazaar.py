"""Legal Active Probing Toolkit: Live FOIA.gov Agency Directory, 5 U.S.C. 552 Auto-FOIA & Causal Bazaar Compositor."""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

try:
    from . import _fa_security, _fa_store
except ImportError:
    import _fa_security  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]


FOIA_GOV_COMPONENTS_URL = "https://api.foia.gov/api/agency_components?page[limit]=50&fields[agency_component]=title,abbreviation,submission_email,submission_web,submission_address,telephone,portal_submission_format,request_data_simple_median_days,request_data_complex_median_days,website"
_FOIA_USER_AGENT = "FastMeshFindAnything/3.0 (research@fastmesh.dev)"
_FOIA_CACHE_TTL_SEC = 7 * 86400


def _default_foia_http_get(url: str, timeout: float = 12.0) -> str:
    safe_url = _fa_security.safe_public_https_url(url, resolve_dns=True)
    req = urllib.request.Request(
        safe_url,
        headers={
            "User-Agent": _FOIA_USER_AGENT,
            "Accept": "application/json",
            "X-Api-Key": "DEMO_KEY",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(2_000_000).decode("utf-8", errors="replace")


def parse_foia_agency_components(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse FOIA.gov JSON:API agency_components list into normalized actionable submission targets."""
    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        attrs = raw.get("attributes") if isinstance(raw.get("attributes"), dict) else {}
        title = str(attrs.get("title") or "").strip()
        abbr = str(attrs.get("abbreviation") or "").strip()
        if not (title or abbr):
            continue
        sub_web = attrs.get("submission_web")
        if isinstance(sub_web, dict):
            sub_web = sub_web.get("uri") or ""
        web_site = attrs.get("website")
        if isinstance(web_site, dict):
            web_site = web_site.get("uri") or ""
        sub_addr = attrs.get("submission_address")
        if isinstance(sub_addr, dict):
            addr_parts = [str(sub_addr.get(k) or "").strip() for k in ("address_line1", "address_line2", "locality", "administrative_area", "postal_code") if sub_addr.get(k)]
            addr_str = ", ".join(addr_parts)
        else:
            addr_str = str(sub_addr or "").strip()

        out.append({
            "id": str(raw.get("id") or ""),
            "abbreviation": abbr,
            "title": title,
            "submission_email": str(attrs.get("submission_email") or "").strip(),
            "submission_web": str(sub_web or "").strip(),
            "submission_address": addr_str,
            "telephone": str(attrs.get("telephone") or "").strip(),
            "website": str(web_site or "").strip(),
            "portal_format": str(attrs.get("portal_submission_format") or "").strip(),
            "simple_median_days": attrs.get("request_data_simple_median_days"),
            "complex_median_days": attrs.get("request_data_complex_median_days"),
        })
    return out


def fetch_foia_agency_directory(
    *,
    cache_dir: Path | None = None,
    store: _fa_store.VaultStore | None = None,
    agency_query: str = "",
    limit: int = 50,
    timeout: float = 12.0,
    http_get_fn: Callable[[str, float], str] | None = None,
) -> dict[str, Any]:
    """Fetch official US federal agency FOIA submission portals & liaisons from api.foia.gov (7d cached)."""
    q = str(agency_query or "").strip()
    cache_key = f"foia_gov_components:{q.lower() or 'all'}:{int(limit)}"
    now_ts = int(time.time())

    # 1. Vault cache lookup
    if store is not None:
        try:
            row = store.conn.execute(
                "SELECT payload_json, expires_at FROM enrichment_cache WHERE cache_key=?",
                (cache_key,),
            ).fetchone()
            if row and int(row["expires_at"] or 0) > now_ts:
                cached = json.loads(str(row["payload_json"]))
                return {**cached, "cache_hit": True}
        except Exception:
            pass

    # 2. File cache fallback
    if cache_dir is not None:
        cpath = Path(cache_dir) / "foia_agency_directory.json"
        if not q and cpath.is_file():
            try:
                cdoc = json.loads(cpath.read_text(encoding="utf-8"))
                if int(cdoc.get("_expires_at") or 0) > now_ts and isinstance(cdoc.get("components"), list):
                    return {"ok": True, "components": cdoc["components"], "count": len(cdoc["components"]), "cache_hit": True, "source_url": FOIA_GOV_COMPONENTS_URL}
            except Exception:
                pass

    url = f"https://api.foia.gov/api/agency_components?page[limit]={max(1, min(50, int(limit)))}"
    if q:
        url += "&" + urllib.parse.urlencode({"filter[title][operator]": "CONTAINS", "filter[title][value]": q})

    getter = http_get_fn or _default_foia_http_get
    raw_txt = getter(url, timeout)
    payload = json.loads(raw_txt)
    components = parse_foia_agency_components(payload)

    res = {
        "ok": len(components) > 0,
        "count": len(components),
        "components": components,
        "source_url": url,
        "cache_hit": False,
        "checked_at_utc": _fa_security.utc_now_iso(),
    }

    if components:
        if store is not None and not getattr(store, "read_only", False):
            try:
                store.conn.execute(
                    """
                    INSERT INTO enrichment_cache(cache_key, provider, payload_json, expires_at, updated_at)
                    VALUES(?, ?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                      payload_json=excluded.payload_json, expires_at=excluded.expires_at, updated_at=excluded.updated_at
                    """,
                    (cache_key, "api.foia.gov", json.dumps(res, ensure_ascii=False), now_ts + _FOIA_CACHE_TTL_SEC, _fa_security.utc_now_iso()),
                )
                store.conn.commit()
            except Exception:
                pass
        if cache_dir is not None and not q:
            try:
                Path(cache_dir).mkdir(parents=True, exist_ok=True)
                (Path(cache_dir) / "foia_agency_directory.json").write_text(
                    json.dumps({**res, "_expires_at": now_ts + _FOIA_CACHE_TTL_SEC}, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except Exception:
                pass
    return res


def match_agency_component(agency_name: str, components: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Match USASpending awarding agency string against official FOIA.gov component directory."""
    low = str(agency_name or "").strip().lower()
    if not low or not components:
        return None
    toks = [t for t in re.findall(r"[a-z0-9]+", low) if len(t) >= 2]
    best: dict[str, Any] | None = None
    best_hits = 0
    for c in components:
        abbr = str(c.get("abbreviation") or "").strip().lower()
        title = str(c.get("title") or "").strip().lower()
        if abbr and (abbr == low or re.search(rf"\b{re.escape(abbr)}\b", low)):
            return c
        hits = sum(1 for t in toks if t in title)
        if hits > best_hits:
            best_hits = hits
            best = c
    return best if best_hits >= 1 else None


def generate_foia_request(
    *,
    award_id: str,
    agency: str,
    recipient_name: str,
    amount_usd: float,
    description: str = "",
    requester_org: str = "Independent Procurement Oversight Project",
    resolve_live: bool = False,
    agency_components: list[dict[str, Any]] | None = None,
    cache_dir: Path | None = None,
    store: _fa_store.VaultStore | None = None,
) -> dict[str, Any]:
    """Generate a ready-to-file 5 U.S.C. 552 FOIA request with optional live FOIA.gov portal & liaison resolution."""
    aid = _fa_security.check_no_ssrf_injection(award_id, "award_id")
    ag = str(agency or "Awarding Agency").strip()
    rec = str(recipient_name or "Award Recipient").strip()
    date_iso = _fa_security.utc_now_iso()[:10]

    comps = list(agency_components or [])
    if not comps and resolve_live:
        try:
            dres = fetch_foia_agency_directory(cache_dir=cache_dir, store=store, agency_query=ag.split(",")[0].strip())
            comps = list(dres.get("components") or [])
            if not comps:
                dres_all = fetch_foia_agency_directory(cache_dir=cache_dir, store=store, limit=50)
                comps = list(dres_all.get("components") or [])
        except Exception:
            comps = []

    matched_comp = match_agency_component(ag, comps) if comps else None
    to_line = f"FOIA Public Liaison, {matched_comp['title']} ({ag})" if matched_comp else f"FOIA Public Liaison, {ag}"
    if matched_comp and matched_comp.get("submission_email"):
        to_line += f" <{matched_comp['submission_email']}>"

    subject = f"FOIA Request (5 U.S.C. 552) - Award {aid} ({rec})"
    body = "\n".join([
        f"Date: {date_iso}",
        f"To: {to_line}",
        f"Subject: {subject}",
        "",
        "Dear FOIA Officer,",
        "",
        "Pursuant to the Freedom of Information Act, 5 U.S.C. 552, please provide electronic copies of the following releasable public procurement records related to federal award/contract:",
        f"- Award ID: {aid}",
        f"- Prime Contractor / Recipient: {rec}",
        f"- Obligated / Awarded Amount: ${float(amount_usd):,.2f}",
        f"- Listed Description: {description[:180] or 'N/A'}",
        "",
        "Requested Documents (segregable portions, excluding legitimately exempt proprietary trade secrets under Exemption 4):",
        "1. Statement of Work (SOW) / Performance Work Statement (PWS) deliverables and milestones.",
        "2. Contract Line Item Number (CLIN) schedule and unit/seat pricing structure (unit rates, token/seat tiers).",
        "3. Justification and Approval (J&A) or sole-source determination memorandum, if non-competitive.",
        "",
        "Please deliver responsive records electronically in searchable PDF/CSV format. Fee waiver / public-interest non-commercial research dissemination applies where eligible; otherwise notify prior to incurring duplication fees exceeding $25.00.",
        "",
        "Sincerely,",
        requester_org,
    ])
    return {
        "award_id": aid,
        "agency": ag,
        "recipient_name": rec,
        "amount_usd": round(float(amount_usd), 2),
        "subject": subject,
        "body": body,
        "legal_basis": "5 U.S.C. 552 (FOIA public procurement oversight)",
        "foia_portal": matched_comp or {},
    }


def suggest_bazaar_enrichment_organs(channel: str) -> list[dict[str, str]]:
    """Map Find-Anything intelligence channels to live Causal Bazaar capabilities (TG-017)."""
    ch = str(channel or "").lower()
    mapping: dict[str, list[dict[str, str]]] = {
        "ieepa": [
            {"card_id": "us_regulatory_cliff_and_grid_radar_live", "reason": "Verify federal regulatory & customs filings"},
            {"card_id": "dark_matter_residual_and_redteam_radar_live", "reason": "Track SEC IEEPA refund & OEM factory clawback splits"},
            {"card_id": "bazaar_people_outcome_engine", "reason": "Resolve US/CN IOR decision makers & customs brokers"},
        ],
        "pbm": [
            {"card_id": "us_regulatory_cliff_and_grid_radar_live", "reason": "Confirm FR 2026-22306 cliff & PBM vendor exposure"},
            {"card_id": "bazaar_people_outcome_engine", "reason": "Identify ERISA plan fiduciaries & Benefits VPs"},
        ],
        "saas": [
            {"card_id": "live_saas_js_api_autopsy_live", "reason": "Decompile first-party JS routes, outsourced stack & Wayback hikes"},
            {"card_id": "ghost_tollbooth_revenue_xray_live", "reason": "Benchmark Apify & on-chain interface net revenue"},
        ],
        "item402": [
            {"card_id": "dark_matter_residual_and_redteam_radar_live", "reason": "Cross-check 8-K Item 4.01/4.02 & run 5-knife Red-Team verification"},
            {"card_id": "hyperliquid_apex_wallet_dna_live", "reason": "Cross-check smart-money directional positioning"},
        ],
        "japan_ma": [
            {"card_id": "dark_matter_residual_and_redteam_radar_live", "reason": "Monitor sub-2x Japanese SME M&A cashflow deals"},
        ],
        "hl": [
            {"card_id": "hyperliquid_apex_wallet_dna_live", "reason": "Probe live Hyperliquid clearinghouseState & top-trader DNA"},
        ],
    }
    for k, v in mapping.items():
        if k in ch:
            return v
    return [
        {"card_id": "dark_matter_residual_and_redteam_radar_live", "reason": "Run multi-source dark-matter & 5-knife verification"},
        {"card_id": "live_saas_js_api_autopsy_live", "reason": "Autopsy incumbent product URL & unit economics"},
    ]
