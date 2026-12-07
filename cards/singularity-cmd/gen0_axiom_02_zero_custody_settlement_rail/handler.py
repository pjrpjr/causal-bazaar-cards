"""L2 Sovereign Organ Hand: Zero-Custody Milestone Escrow & Minor-Unit Conservation Verifier."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_FORBIDDEN_KEY_RE = re.compile(
    r"^(?:pan|card_number|primary_account_number|cvv|cvv2|cvc|ssn|"
    r"social_security_number|otp|sms_otp|sms_code|2fa_code|password|pin|raw_pii|tax_id_raw)$",
    re.IGNORECASE,
)
_FORBIDDEN_PAN_VALUE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_FORBIDDEN_CUSTODY_MODES = frozenset(
    {"platform_custody", "platform_holding_pool", "two_tier_clearing", "escrow_custody_pool", "platform_owned_escrow"}
)
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _luhn_valid(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def scan_law1_hygiene(payload: Any, path: str = "root") -> list[str]:
    violations: list[str] = []
    if isinstance(payload, dict):
        for key, val in payload.items():
            ks = str(key).strip()
            sub = f"{path}.{ks}"
            if _FORBIDDEN_KEY_RE.match(ks):
                violations.append(f"forbidden_sensitive_field:{sub}")
            if ks.lower() in ("custody_mode", "holding_account_owner", "settlement_owner", "target_owner") and isinstance(val, str):
                if val.strip().lower() in _FORBIDDEN_CUSTODY_MODES:
                    violations.append(f"forbidden_platform_custody:{sub}={val.strip()}")
            violations.extend(scan_law1_hygiene(val, sub))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            violations.extend(scan_law1_hygiene(item, f"{path}[{idx}]"))
    elif isinstance(payload, str):
        for m in _FORBIDDEN_PAN_VALUE_RE.finditer(payload):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_valid(digits):
                violations.append(f"forbidden_raw_pan:{path}")
                break
    return violations


def _require_nonneg_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"{name} must be a non-negative integer minor-unit amount, got {val!r}")
    return val


def verify_settlement_contract(req: dict[str, Any]) -> dict[str, Any]:
    hygiene_errors = scan_law1_hygiene(req)
    if hygiene_errors:
        out = {
            "ok": False,
            "error": "LAW1_REDLINE_VIOLATION",
            "zero_custody_verified": False,
            "conservation_verified": False,
            "violations": hygiene_errors,
        }
        out["ledger_sha256"] = _sha256_canonical(out)
        return out

    contract_id = str(req.get("contract_id") or "").strip()
    currency = str(req.get("currency") or "USD").strip().upper()
    if not contract_id or not _CURRENCY_RE.match(currency):
        out = {
            "ok": False,
            "error": "INVALID_CONTRACT_HEADER",
            "zero_custody_verified": False,
            "conservation_verified": False,
        }
        out["ledger_sha256"] = _sha256_canonical(out)
        return out

    try:
        total_auth = _require_nonneg_int(req.get("total_authorized_minor", 0), "total_authorized_minor")
        funded = _require_nonneg_int(req.get("funded_minor", 0), "funded_minor")
        fee_bps = _require_nonneg_int(req.get("platform_fee_bps", 0), "platform_fee_bps")
        released_gross = _require_nonneg_int(req.get("released_gross_minor", 0), "released_gross_minor")
        payee_net = _require_nonneg_int(req.get("payee_net_released_minor", 0), "payee_net_released_minor")
        fee_settled = _require_nonneg_int(req.get("platform_fee_settled_minor", 0), "platform_fee_settled_minor")
        refunded = _require_nonneg_int(req.get("refunded_minor", 0), "refunded_minor")
        retained = _require_nonneg_int(
            req.get("platform_retained_third_party_funds_minor", 0),
            "platform_retained_third_party_funds_minor",
        )
    except ValueError as exc:
        out = {"ok": False, "error": "INVALID_MINOR_UNIT", "detail": str(exc), "zero_custody_verified": False, "conservation_verified": False}
        out["ledger_sha256"] = _sha256_canonical(out)
        return out

    errors: list[str] = []
    if fee_bps > 10_000:
        errors.append("platform_fee_bps > 10000")
    if retained != 0:
        errors.append(f"zero_custody_violated: platform_retained_third_party_funds_minor={retained}")
    if funded > total_auth:
        errors.append(f"funded_minor ({funded}) > total_authorized_minor ({total_auth})")
    sponsor_locked = funded - released_gross - refunded
    if sponsor_locked < 0:
        errors.append(f"negative sponsor_locked_minor ({sponsor_locked})")
    if released_gross != payee_net + fee_settled:
        errors.append(f"release_split_mismatch: {released_gross} != {payee_net} + {fee_settled}")
    expected_fee = (released_gross * fee_bps) // 10_000
    if fee_settled > released_gross or (released_gross > 0 and fee_bps > 0 and abs(fee_settled - expected_fee) > 1):
        errors.append(f"fee_bps_drift: expected ~{expected_fee}, got {fee_settled}")

    milestones = req.get("milestones") if isinstance(req.get("milestones"), list) else []
    m_total = 0
    m_settled = 0
    m_refunded = 0
    for idx, m in enumerate(milestones):
        if not isinstance(m, dict):
            errors.append(f"milestone[{idx}] must be an object")
            continue
        amt = _require_nonneg_int(m.get("amount_minor", 0), f"milestones[{idx}].amount_minor")
        stl = _require_nonneg_int(m.get("settled_minor", 0), f"milestones[{idx}].settled_minor")
        rfd = _require_nonneg_int(m.get("refunded_minor", 0), f"milestones[{idx}].refunded_minor")
        if stl + rfd > amt:
            errors.append(f"milestone[{idx}] over-allocated: {stl}+{rfd} > {amt}")
        m_total += amt
        m_settled += stl
        m_refunded += rfd

    if milestones:
        if m_total != total_auth:
            errors.append(f"milestones sum ({m_total}) != total_authorized_minor ({total_auth})")
        if m_settled != released_gross:
            errors.append(f"milestones settled ({m_settled}) != released_gross_minor ({released_gross})")
        if m_refunded != refunded:
            errors.append(f"milestones refunded ({m_refunded}) != refunded_minor ({refunded})")

    ok = len(errors) == 0
    out = {
        "ok": ok,
        "contract_id": contract_id,
        "currency": currency,
        "zero_custody_verified": retained == 0 and not hygiene_errors,
        "conservation_verified": ok,
        "sponsor_locked_minor": sponsor_locked,
        "remaining_unfunded_minor": total_auth - funded,
        "errors": errors,
    }
    out["ledger_sha256"] = _sha256_canonical(out)
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    return verify_settlement_contract(dict(inputs or {}))
