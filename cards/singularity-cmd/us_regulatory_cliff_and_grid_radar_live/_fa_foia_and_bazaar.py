"""Legal Active Probing Toolkit: 5 U.S.C. 552 Auto-FOIA Drafter & Causal Bazaar Compositor."""

from __future__ import annotations

from typing import Any

try:
    from . import _fa_security
except ImportError:
    import _fa_security  # type: ignore[no-redef]


def generate_foia_request(
    *,
    award_id: str,
    agency: str,
    recipient_name: str,
    amount_usd: float,
    description: str = "",
    requester_org: str = "Independent Procurement Oversight Project",
) -> dict[str, Any]:
    """Generate a ready-to-file 5 U.S.C. 552 FOIA request for pricing/SOW/J&A records."""
    aid = _fa_security.check_no_ssrf_injection(award_id, "award_id")
    ag = str(agency or "Awarding Agency").strip()
    rec = str(recipient_name or "Award Recipient").strip()
    date_iso = _fa_security.utc_now_iso()[:10]
    subject = f"FOIA Request (5 U.S.C. 552) - Award {aid} ({rec})"
    body = "\n".join([
        f"Date: {date_iso}",
        f"To: FOIA Public Liaison, {ag}",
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
