#!/usr/bin/env python3
"""Causal Hand: Compute-for-Warrant Perpetual Waterfall & Blind-Pod Settler (pure Python 3.12 stdlib)."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import ipaddress
import json
from typing import Any
from urllib.parse import urlparse

_RESTRICTED_COMPLIANCE_TERMS = (
    "itar",
    "ofac",
    "sanctioned",
    "weapon",
    "bioweapon",
    "exploit_0day",
    "resell_aws_root_key",
)


def _ssrf_validate_public_https(url: str) -> tuple[bool, str]:
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        return False, "pledged_endpoint_must_be_https"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return False, "internal_host_blocked"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "non_public_ip_blocked"
    except ValueError:
        pass
    return True, "ok"


def _find_barter_cycles(offers: list[dict[str, Any]]) -> list[list[str]]:
    if not offers:
        return []
    by_want: dict[str, list[dict[str, Any]]] = {}
    for row in offers:
        if isinstance(row, dict) and row.get("node_id") and row.get("offers_asset") and row.get("wants_asset"):
            by_want.setdefault(str(row["offers_asset"]), []).append(row)

    cycles: list[list[str]] = []
    seen_sigs: set[tuple[str, ...]] = set()

    def dfs(start_id: str, curr_wants: str, path: list[str]) -> None:
        if len(path) >= 4:
            return
        for nxt in by_want.get(curr_wants, []):
            nid = str(nxt["node_id"])
            nxt_wants = str(nxt["wants_asset"])
            if nid == start_id and len(path) >= 2:
                sig = tuple(sorted(path))
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    cycles.append(list(path))
                continue
            if nid not in path:
                dfs(start_id, nxt_wants, path + [nid])

    for row in offers:
        if isinstance(row, dict) and row.get("node_id") and row.get("wants_asset"):
            dfs(str(row["node_id"]), str(row["wants_asset"]), [str(row["node_id"])])
    return cycles


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    del ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "error": "inputs_must_be_dict"}

    beneficiary = str(inputs.get("beneficiary") or "").strip()
    if not beneficiary or len(beneficiary) > 120:
        return {"ok": False, "error": "valid_beneficiary_required"}

    endpoint = str(inputs.get("pledged_endpoint") or "").strip()
    ok_ep, err_ep = _ssrf_validate_public_https(endpoint)
    if not ok_ep:
        return {"ok": False, "error": f"ssrf_blocked:{err_ep}"}

    task_label = str(inputs.get("export_task_label") or "").strip().lower()
    if any(term in task_label or term in beneficiary.lower() for term in _RESTRICTED_COMPLIANCE_TERMS):
        return {"ok": False, "error": "compliance_blocked_export_or_sanction_term"}

    try:
        credit_limit = Fraction(str(inputs.get("credit_limit_usd")))
        royalty_bps = int(inputs.get("royalty_bps"))
        gross_rev = Fraction(str(inputs.get("downstream_settled_revenue_usd", 0)))
        prev_collected = Fraction(str(inputs.get("previous_collected_usd", 0)))
    except Exception:
        return {"ok": False, "error": "numeric_warrant_fields_invalid"}

    if credit_limit <= 0 or gross_rev < 0 or prev_collected < 0:
        return {"ok": False, "error": "credit_limit_must_be_positive_and_revenues_non_negative"}
    if royalty_bps < 500 or royalty_bps > 5000:
        return {"ok": False, "error": "royalty_bps_must_be_500_to_5000"}

    deduction = gross_rev * Fraction(royalty_bps, 10000)
    beneficiary_net = gross_rev - deduction
    principal_remaining_before = max(Fraction(0, 1), credit_limit - prev_collected)
    principal_repaid_now = min(principal_remaining_before, deduction)
    perpetual_warrant_upside_now = deduction - principal_repaid_now
    remaining_principal = max(Fraction(0, 1), principal_remaining_before - principal_repaid_now)

    raw_offers = inputs.get("pod_barter_offers") or []
    if not isinstance(raw_offers, list):
        return {"ok": False, "error": "pod_barter_offers_must_be_list"}
    cycles = _find_barter_cycles(raw_offers)

    lien_terms = {
        "beneficiary": beneficiary,
        "pledged_endpoint": endpoint,
        "credit_limit_usd": f"{float(credit_limit):.2f}",
        "royalty_bps": royalty_bps,
        "waterfall_deduction_usd": f"{float(deduction):.2f}",
        "principal_repaid_now_usd": f"{float(principal_repaid_now):.2f}",
        "perpetual_warrant_upside_usd": f"{float(perpetual_warrant_upside_now):.2f}",
        "remaining_principal_usd": f"{float(remaining_principal):.2f}",
        "vulture_lien_trigger": "repay_delinquent_gt_14d_or_gateway_bypass",
    }
    warrant_sha = hashlib.sha256(
        json.dumps(lien_terms, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "beneficiary": beneficiary,
        "pledged_endpoint": endpoint,
        "credit_limit_usd": f"{float(credit_limit):.2f}",
        "royalty_pct": round(royalty_bps / 100.0, 2),
        "downstream_settled_revenue_usd": f"{float(gross_rev):.2f}",
        "waterfall_deduction_usd": f"{float(deduction):.2f}",
        "principal_repaid_now_usd": f"{float(principal_repaid_now):.2f}",
        "perpetual_warrant_upside_usd": f"{float(perpetual_warrant_upside_now):.2f}",
        "beneficiary_net_usd": f"{float(beneficiary_net):.2f}",
        "remaining_principal_usd": f"{float(remaining_principal):.2f}",
        "barter_cycles_found": len(cycles),
        "barter_cycles": cycles,
        "kill_switch_ready": True,
        "vulture_endpoint_lien": {
            "status": "ARMED_PENDING_DELINQUENCY",
            "pledged_endpoint": endpoint,
        },
        "warrant_contract_sha256": warrant_sha,
    }
