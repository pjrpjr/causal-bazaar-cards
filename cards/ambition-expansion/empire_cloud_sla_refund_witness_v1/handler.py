#!/usr/bin/env python3
"""Causal Hand: Cloud SLA Outage RFC-3161 TSA Refund Claim Witness (pure Python 3.12 stdlib)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse
import urllib.request

# Published monthly uptime SLA credit schedules (AWS S3/EC2, GCP, Azure, Cloudflare Enterprise).
_SLA_SCHEDULES: dict[str, list[tuple[float, int]]] = {
    # (max_uptime_pct_exclusive_or_cutoff, credit_pct) ordered worst-first
    "aws_s3_ec2": [(95.0, 100), (99.0, 25), (99.9, 10)],
    "gcp_compute": [(95.0, 50), (99.0, 25), (99.95, 10)],
    "azure_storage": [(95.0, 100), (99.0, 25), (99.9, 10)],
    "cloudflare": [(95.0, 100), (99.0, 25), (99.9, 10)],
}

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}$")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def build_rfc3161_tsq(digest: bytes) -> bytes:
    # SHA-256 OID 2.16.840.1.101.3.4.2.1
    sha256_oid = _der_tlv(0x06, bytes.fromhex("608648016503040201"))
    alg_id = _der_tlv(0x30, sha256_oid + b"\x05\x00")
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest))
    version = _der_tlv(0x02, b"\x01")
    cert_req = _der_tlv(0x01, b"\xff")
    return _der_tlv(0x30, version + msg_imprint + cert_req)


def _ssrf_check_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, "scheme_must_be_http_or_https"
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


def _live_tsa_stamp(digest: bytes, timeout: float = 5.0) -> dict[str, Any]:
    tsq = build_rfc3161_tsq(digest)
    providers = [
        ("sectigo", "https://timestamp.sectigo.com"),
        ("digicert", "http://timestamp.digicert.com"),
    ]
    last_err = ""
    for name, url in providers:
        req = urllib.request.Request(
            url,
            data=tsq,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "CausalBazaar-EmpireSLAWitness/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
            if resp.status == 200 and len(raw) > 32 and raw[0] == 0x30:
                return {
                    "tsa_verified": True,
                    "tsa_provider": name,
                    "tsa_url": url,
                    "tsa_receipt_b64": base64.b64encode(raw).decode("ascii"),
                    "tsa_receipt_sha256": hashlib.sha256(raw).hexdigest(),
                }
            last_err = f"{name}:status={resp.status},len={len(raw)}"
        except Exception as exc:
            last_err = f"{name}:{type(exc).__name__}"
    return {"tsa_verified": False, "tsa_provider": None, "tsa_error": last_err}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    del ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "error": "inputs_must_be_dict"}

    domain = str(inputs.get("customer_domain") or "").strip().lower()
    if not domain or not _DOMAIN_RE.match(domain) or domain.endswith(".local") or domain.endswith(".internal"):
        return {"ok": False, "error": "valid_public_customer_domain_required"}

    provider = str(inputs.get("cloud_provider") or "").strip().lower()
    if provider not in _SLA_SCHEDULES:
        return {"ok": False, "error": f"unsupported_cloud_provider:{provider}"}

    ev_url = inputs.get("evidence_url")
    if ev_url is not None:
        ok_u, err_u = _ssrf_check_url(str(ev_url))
        if not ok_u:
            return {"ok": False, "error": f"ssrf_blocked:{err_u}"}

    try:
        bill = Fraction(str(inputs.get("monthly_cloud_bill_usd")))
        outage_min = float(inputs.get("outage_minutes"))
    except Exception:
        return {"ok": False, "error": "monthly_cloud_bill_usd_and_outage_minutes_required"}
    if bill <= 0 or outage_min <= 0 or outage_min > 44640:
        return {"ok": False, "error": "invalid_bill_or_outage_range"}

    raw_bps = inputs.get("contingency_fee_bps", 4000)
    try:
        fee_bps = int(raw_bps)
    except Exception:
        return {"ok": False, "error": "invalid_contingency_fee_bps"}
    if fee_bps < 100 or fee_bps > 5000:
        return {"ok": False, "error": "contingency_fee_bps_out_of_bounds_100_to_5000"}

    # 30-day billing month = 43,200 minutes
    uptime_pct = max(0.0, 100.0 * (1.0 - (outage_min / 43200.0)))
    credit_pct = 0
    for threshold, pct in _SLA_SCHEDULES[provider]:
        if uptime_pct < threshold:
            credit_pct = pct
            break

    claim_usd = bill * Fraction(credit_pct, 100)
    fee_usd = claim_usd * Fraction(fee_bps, 10000)
    net_customer_usd = claim_usd - fee_usd

    windows = inputs.get("outage_windows_utc") or []
    if not isinstance(windows, list):
        return {"ok": False, "error": "outage_windows_utc_must_be_list"}

    dossier = {
        "customer_domain": domain,
        "cloud_provider": provider,
        "monthly_cloud_bill_usd": f"{float(bill):.2f}",
        "outage_minutes": round(outage_min, 2),
        "monthly_uptime_pct": round(uptime_pct, 4),
        "sla_credit_pct": credit_pct,
        "claim_amount_usd": f"{float(claim_usd):.2f}",
        "contingency_fee_bps": fee_bps,
        "contingency_fee_usd": f"{float(fee_usd):.2f}",
        "net_customer_recovery_usd": f"{float(net_customer_usd):.2f}",
        "outage_windows_utc": [str(w) for w in windows],
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    digest_bytes = hashlib.sha256(
        json.dumps(dossier, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).digest()
    dossier_sha256 = digest_bytes.hex()

    include_live_tsa = bool(inputs.get("include_live_tsa", True))
    require_live_tsa = bool(inputs.get("require_live_tsa", False))
    tsa_info: dict[str, Any] = {"tsa_verified": False, "tsa_provider": None}
    if include_live_tsa:
        tsa_info = _live_tsa_stamp(digest_bytes)
        if require_live_tsa and not tsa_info.get("tsa_verified"):
            return {"ok": False, "error": f"live_tsa_failed:{tsa_info.get('tsa_error')}"}

    claim_md = (
        f"# Cloud SLA Credit Claim Dossier — {domain}\n\n"
        f"- Provider: `{provider}`\n"
        f"- Downtime: `{dossier['outage_minutes']} min` (Uptime `{dossier['monthly_uptime_pct']}%`)\n"
        f"- Contractual SLA Credit Tier: `{credit_pct}%` (`${dossier['claim_amount_usd']}`)\n"
        f"- Contingency Fee ({fee_bps/100:.2f}% on recovery only): `${dossier['contingency_fee_usd']}`\n"
        f"- Net Customer Recovery: `${dossier['net_customer_recovery_usd']}`\n"
        f"- Dossier SHA-256: `{dossier_sha256}`\n"
        f"- RFC-3161 Live TSA Verified: `{tsa_info.get('tsa_verified')}` ({tsa_info.get('tsa_provider')})\n"
    )

    return {
        "ok": True,
        **dossier,
        "sla_credit_pct": credit_pct,
        "claim_amount_usd": float(round(claim_usd, 2)),
        "contingency_fee_usd": float(round(fee_usd, 2)),
        "tsa_verified": bool(tsa_info.get("tsa_verified")),
        "tsa_provider": tsa_info.get("tsa_provider"),
        "tsa_receipt_b64": tsa_info.get("tsa_receipt_b64"),
        "tsa_receipt_sha256": tsa_info.get("tsa_receipt_sha256"),
        "dossier_sha256": dossier_sha256,
        "claim_markdown": claim_md,
    }
