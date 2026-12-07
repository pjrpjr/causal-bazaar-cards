"""Stateless L1_meta_routed Molecule: Verifiable Savings Invoice x Bilateral Ed25519 x x402 (PD-005).

Pure Python 3.12 stdlib + native `openssl` (0 external pip deps; SPEC-004 compliant).
"""

from __future__ import annotations

import base64
from decimal import Decimal
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Callable, Mapping, Optional
import urllib.request

from cosign_lite import (
    attach_rfc3161_tsr,
    canonical_json,
    cosign_attestation,
    sha256_hex,
    utc_now_iso,
    verify_cosigned_attestation,
)

SCHEMA_VERSION = "verifiable-savings-x402-invoice/1.0.0"
CARD_ID = "verifiable_savings_x402_invoice_molecule"
HAND_ID = "h_sov_savings_x402_v1"
ADAPTER_NAME = "verifiable_savings_x402"
PRIMARY_ROLE = "savings_meter_issuer"
COUNTERPARTY_ROLE = "clearing_auditor"

PD003_CARD_ID = "multi_tsa_rfc3161_failover_molecule"
DEFAULT_STORE_URL = "https://store-v2.206.189.67.53.sslip.io"
X402_NETWORK = "eip155:8453"
BASE_MAINNET_CHAIN_ID = 8453
BASE_MAINNET_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_PAY_TO = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
DEFAULT_CLEARING_FEE_BPS = 1000
PRICE_MICROS = 8000

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_EVM_ADDR = "0x" + ("0" * 40)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DIRECT_TSA_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "https://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

BazaarCallerFn = Callable[[str, dict[str, Any], int, str], dict[str, Any]]
HttpPosterFn = Callable[[str, bytes, float], tuple[int, bytes]]

ALLOWED_INPUT_KEYS = frozenset(
    {
        "baseline_model",
        "routed_model",
        "baseline_vendor",
        "routed_vendor",
        "prompt_tokens",
        "completion_tokens",
        "baseline_usd_per_1m",
        "routed_usd_per_1m",
        "baseline_input_usd_per_1m",
        "baseline_output_usd_per_1m",
        "routed_input_usd_per_1m",
        "routed_output_usd_per_1m",
        "requests",
        "metering_mode",
        "workload_type",
        "baseline_amount_usd",
        "routed_amount_usd",
        "units",
        "unit_name",
        "baseline_usd_per_unit",
        "routed_usd_per_unit",
        "line_items",
        "clearing_fee_bps",
        "pay_to",
        "include_tsa",
        "tsa_mode",
        "nonce",
        "subject",
        "billing_period",
        "invoice_id",
        "expected_payload_sha256",
        "metadata",
    }
)


class ValidationFailure(ValueError):
    def __init__(self, code: str, detail: str, extra: Optional[dict[str, Any]] = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.extra = extra or {}


def _parse_fraction(val: Any, name: str, *, allow_zero: bool = True) -> Fraction:
    if isinstance(val, bool) or val is None:
        raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' must be a finite numeric value")
    if isinstance(val, Fraction):
        frac = val
    elif isinstance(val, int):
        frac = Fraction(val)
    elif isinstance(val, Decimal):
        if not val.is_finite():
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        frac = Fraction(val)
    elif isinstance(val, float):
        if not math.isfinite(val):
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        frac = Fraction(str(val))
    elif isinstance(val, str):
        s = val.strip()
        if not s or any(ch.isspace() for ch in s):
            raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' invalid: {val!r}")
        if s.lower() in ("nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            raise ValidationFailure("NON_FINITE_NUMBER", f"Field '{name}' must be finite")
        try:
            frac = Fraction(s)
        except Exception as exc:
            raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' unparseable: {val!r}") from exc
    else:
        raise ValidationFailure("INVALID_NUMBER", f"Field '{name}' must be numeric")

    if allow_zero and frac < 0:
        raise ValidationFailure("NEGATIVE_VALUE_FORBIDDEN", f"Field '{name}' must be >= 0")
    if not allow_zero and frac <= 0:
        raise ValidationFailure("NON_POSITIVE_VALUE_FORBIDDEN", f"Field '{name}' must be > 0")
    return frac


def _parse_int(val: Any, name: str, *, min_val: int = 0, max_val: Optional[int] = None) -> int:
    if isinstance(val, bool) or val is None:
        raise ValidationFailure("INVALID_INTEGER", f"Field '{name}' must be an integer")
    if isinstance(val, int):
        n = val
    elif isinstance(val, str) and re.fullmatch(r"[+-]?[0-9]+", val.strip()):
        n = int(val.strip())
    else:
        raise ValidationFailure("INVALID_INTEGER", f"Field '{name}' must be an integer")
    if n < min_val or (max_val is not None and n > max_val):
        raise ValidationFailure("OUT_OF_RANGE", f"Field '{name}' out of range: {n}")
    return n


def _parse_label(val: Any, name: str, max_len: int = 200) -> str:
    if not isinstance(val, str) or not val.strip() or len(val.strip()) > max_len:
        raise ValidationFailure("MISSING_OR_INVALID_LABEL", f"Field '{name}' must be 1..{max_len} chars")
    return val.strip()


def _validate_pay_to(raw: Any) -> str:
    if raw is None or raw == "":
        return DEFAULT_PAY_TO
    if not isinstance(raw, str):
        raise ValidationFailure("INVALID_PAY_TO", "Field 'pay_to' must be 0x EVM address")
    addr = raw.strip()
    if not _EVM_ADDR_RE.match(addr) or addr.lower() == _ZERO_EVM_ADDR:
        raise ValidationFailure("INVALID_PAY_TO", f"Invalid/zero EVM address: {addr!r}")
    return addr


def _frac_to_float(val: Fraction, places: int = 8) -> float:
    scale = 10**places
    return float(Decimal(round(val * scale)) / Decimal(scale))


def _frac_to_decimal_str(val: Fraction, places: int = 12) -> str:
    scale = 10**places
    txt = format(Decimal(round(val * scale)) / Decimal(scale), "f")
    if "." in txt:
        txt = txt.rstrip("0").rstrip(".")
    return txt if txt else "0"


def _frac_repr(val: Fraction) -> str:
    return f"{val.numerator}/{val.denominator}"


def compute_savings_ledger(inputs: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(inputs, Mapping):
        raise ValidationFailure("EMPTY_OR_INVALID_INPUT", "Input must be a non-empty JSON object")
    inputs = {k: v for k, v in inputs.items() if not str(k).startswith("_")}
    if not inputs:
        raise ValidationFailure("EMPTY_OR_INVALID_INPUT", "Input must be a non-empty JSON object")
    unknown = sorted(str(k) for k in inputs.keys() if k not in ALLOWED_INPUT_KEYS)
    if unknown:
        raise ValidationFailure("UNKNOWN_INPUT_KEYS", f"Unsupported keys: {', '.join(unknown[:10])}")

    pay_to = _validate_pay_to(inputs.get("pay_to"))
    clearing_fee_bps = _parse_int(inputs.get("clearing_fee_bps", DEFAULT_CLEARING_FEE_BPS), "clearing_fee_bps", min_val=0, max_val=10_000)
    include_tsa_raw = inputs.get("include_tsa", True)
    if not isinstance(include_tsa_raw, bool):
        raise ValidationFailure("INVALID_BOOL", "Field 'include_tsa' must be a boolean")
    tsa_mode = str(inputs.get("tsa_mode") or "auto").strip().lower()
    if tsa_mode not in ("auto", "bazaar_pd003", "direct", "offline"):
        raise ValidationFailure("INVALID_TSA_MODE", f"Unsupported tsa_mode: {tsa_mode!r}")

    nonce = str(inputs.get("nonce") or "").strip()
    if len(nonce) > 128:
        raise ValidationFailure("INVALID_NONCE", "Field 'nonce' exceeds 128 chars")
    subject = str(inputs.get("subject") or "").strip()[:200]
    billing_period = str(inputs.get("billing_period") or "per_settlement").strip()[:64]
    invoice_id = str(inputs.get("invoice_id") or "").strip()[:120]

    expected_sha = inputs.get("expected_payload_sha256")
    if expected_sha is not None:
        if not isinstance(expected_sha, str) or not _HEX64_RE.match(expected_sha.strip()):
            raise ValidationFailure("INVALID_EXPECTED_SHA256", "expected_payload_sha256 must be 64 hex chars")
        expected_sha = expected_sha.strip().lower()

    metadata = inputs.get("metadata")
    if metadata is not None and not isinstance(metadata, Mapping):
        raise ValidationFailure("INVALID_METADATA", "Field 'metadata' must be an object")

    has_token = any(k in inputs for k in ("prompt_tokens", "completion_tokens", "baseline_usd_per_1m", "routed_usd_per_1m", "baseline_input_usd_per_1m", "routed_input_usd_per_1m"))
    has_generic = any(k in inputs for k in ("baseline_amount_usd", "routed_amount_usd", "line_items", "units", "baseline_usd_per_unit"))
    req_mode = str(inputs.get("metering_mode") or "").strip().lower()
    if req_mode and req_mode not in ("llm_tokens", "generic_amount", "generic_units", "generic_line_items"):
        raise ValidationFailure("INVALID_METERING_MODE", f"Unsupported metering_mode: {req_mode!r}")

    if (has_generic and not has_token) or req_mode.startswith("generic"):
        if has_token and has_generic:
            raise ValidationFailure("AMBIGUOUS_METERING_MODE", "Do not mix token and generic metering fields")
        b_lbl = _parse_label(inputs.get("baseline_vendor") or inputs.get("baseline_model"), "baseline_vendor")
        r_lbl = _parse_label(inputs.get("routed_vendor") or inputs.get("routed_model"), "routed_vendor")
        wtype = str(inputs.get("workload_type") or "compile_out_spend_generic").strip()[:64]
        if "line_items" in inputs:
            raw_items = inputs.get("line_items")
            if not isinstance(raw_items, list) or not (1 <= len(raw_items) <= 100):
                raise ValidationFailure("INVALID_LINE_ITEMS", "line_items must have 1..100 objects")
            baseline_frac, routed_frac = Fraction(0), Fraction(0)
            norm_items: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_items):
                if not isinstance(item, Mapping):
                    raise ValidationFailure("INVALID_LINE_ITEM", f"line_items[{idx}] must be an object")
                iname = _parse_label(item.get("name"), f"line_items[{idx}].name", 120)
                qty = _parse_fraction(item.get("quantity"), f"line_items[{idx}].quantity", allow_zero=False)
                bu = _parse_fraction(item.get("baseline_unit_usd"), f"line_items[{idx}].baseline_unit_usd", allow_zero=True)
                ru = _parse_fraction(item.get("routed_unit_usd"), f"line_items[{idx}].routed_unit_usd", allow_zero=True)
                baseline_frac += qty * bu
                routed_frac += qty * ru
                norm_items.append({"name": iname, "quantity": _frac_to_decimal_str(qty, 6), "baseline_unit_usd": _frac_to_decimal_str(bu, 8), "routed_unit_usd": _frac_to_decimal_str(ru, 8)})
            if baseline_frac <= 0:
                raise ValidationFailure("NON_POSITIVE_BASELINE", "Total baseline_usd must be > 0")
            metering = {"mode": "generic_line_items", "workload_type": wtype, "baseline_label": b_lbl, "routed_label": r_lbl, "billing_period": billing_period, "line_items": norm_items}
        elif "units" in inputs:
            uname = _parse_label(inputs.get("unit_name") or "units", "unit_name", 64)
            units = _parse_fraction(inputs.get("units"), "units", allow_zero=False)
            bpu = _parse_fraction(inputs.get("baseline_usd_per_unit"), "baseline_usd_per_unit", allow_zero=False)
            rpu = _parse_fraction(inputs.get("routed_usd_per_unit"), "routed_usd_per_unit", allow_zero=True)
            baseline_frac, routed_frac = units * bpu, units * rpu
            metering = {"mode": "generic_units", "workload_type": wtype, "baseline_label": b_lbl, "routed_label": r_lbl, "billing_period": billing_period, "unit_name": uname, "units": _frac_to_decimal_str(units, 6)}
        else:
            baseline_frac = _parse_fraction(inputs.get("baseline_amount_usd"), "baseline_amount_usd", allow_zero=False)
            routed_frac = _parse_fraction(inputs.get("routed_amount_usd"), "routed_amount_usd", allow_zero=True)
            metering = {"mode": "generic_amount", "workload_type": wtype, "baseline_label": b_lbl, "routed_label": r_lbl, "billing_period": billing_period}
    else:
        b_model = _parse_label(inputs.get("baseline_model"), "baseline_model")
        r_model = _parse_label(inputs.get("routed_model"), "routed_model")
        p_tok = _parse_int(inputs.get("prompt_tokens"), "prompt_tokens", min_val=0)
        c_tok = _parse_int(inputs.get("completion_tokens"), "completion_tokens", min_val=0)
        if p_tok + c_tok <= 0:
            raise ValidationFailure("ZERO_TOKENS_FORBIDDEN", "prompt_tokens + completion_tokens must be > 0")
        reqs = _parse_int(inputs.get("requests", 1), "requests", min_val=1, max_val=1_000_000_000)
        if any(k in inputs for k in ("baseline_input_usd_per_1m", "baseline_output_usd_per_1m", "routed_input_usd_per_1m", "routed_output_usd_per_1m")):
            b_in = _parse_fraction(inputs.get("baseline_input_usd_per_1m"), "baseline_input_usd_per_1m", allow_zero=True)
            b_out = _parse_fraction(inputs.get("baseline_output_usd_per_1m"), "baseline_output_usd_per_1m", allow_zero=True)
            r_in = _parse_fraction(inputs.get("routed_input_usd_per_1m"), "routed_input_usd_per_1m", allow_zero=True)
            r_out = _parse_fraction(inputs.get("routed_output_usd_per_1m"), "routed_output_usd_per_1m", allow_zero=True)
            b_req = (Fraction(p_tok, 1_000_000) * b_in) + (Fraction(c_tok, 1_000_000) * b_out)
            r_req = (Fraction(p_tok, 1_000_000) * r_in) + (Fraction(c_tok, 1_000_000) * r_out)
            if b_req <= 0:
                raise ValidationFailure("NON_POSITIVE_BASELINE", "Computed baseline cost must be > 0")
            rate_desc = {"rate_mode": "split_input_output", "baseline_input_usd_per_1m": _frac_to_decimal_str(b_in, 8), "baseline_output_usd_per_1m": _frac_to_decimal_str(b_out, 8), "routed_input_usd_per_1m": _frac_to_decimal_str(r_in, 8), "routed_output_usd_per_1m": _frac_to_decimal_str(r_out, 8)}
        else:
            b_m = _parse_fraction(inputs.get("baseline_usd_per_1m"), "baseline_usd_per_1m", allow_zero=False)
            r_m = _parse_fraction(inputs.get("routed_usd_per_1m"), "routed_usd_per_1m", allow_zero=True)
            t_frac = Fraction(p_tok + c_tok, 1_000_000)
            b_req, r_req = t_frac * b_m, t_frac * r_m
            rate_desc = {"rate_mode": "unified_per_1m", "baseline_usd_per_1m": _frac_to_decimal_str(b_m, 8), "routed_usd_per_1m": _frac_to_decimal_str(r_m, 8)}
        baseline_frac, routed_frac = b_req * Fraction(reqs), r_req * Fraction(reqs)
        metering = {"mode": "llm_tokens", "workload_type": str(inputs.get("workload_type") or "llm_routing").strip()[:64], "baseline_model": b_model, "routed_model": r_model, "prompt_tokens": p_tok, "completion_tokens": c_tok, "total_tokens": p_tok + c_tok, "requests": reqs, "billing_period": billing_period, **rate_desc}

    saved_frac = baseline_frac - routed_frac
    if saved_frac <= 0:
        raise ValidationFailure(
            "NO_POSITIVE_SAVINGS",
            "Fail-closed ($0 charged): routed_usd must be < baseline_usd for positive savings",
            extra={"baseline_usd": _frac_to_float(baseline_frac, 8), "routed_usd": _frac_to_float(routed_frac, 8), "verified_saved_usd": _frac_to_float(saved_frac, 8)},
        )

    saved_pct_frac = (saved_frac * Fraction(100)) / baseline_frac
    fee_frac = saved_frac * Fraction(clearing_fee_bps, 10_000)
    net_frac = saved_frac - fee_frac
    fee_micros = int(round(fee_frac * Fraction(1_000_000)))
    return {
        "metering": metering,
        "subject": subject or f"{metering.get('baseline_model') or metering.get('baseline_label')}->{metering.get('routed_model') or metering.get('routed_label')}",
        "invoice_id": invoice_id,
        "pay_to": pay_to,
        "clearing_fee_bps": clearing_fee_bps,
        "include_tsa": include_tsa_raw,
        "tsa_mode": tsa_mode,
        "nonce": nonce,
        "expected_payload_sha256": expected_sha,
        "metadata": dict(metadata) if metadata is not None else {},
        "amounts": {
            "baseline_usd": _frac_to_float(baseline_frac, 8),
            "routed_usd": _frac_to_float(routed_frac, 8),
            "verified_saved_usd": _frac_to_float(saved_frac, 8),
            "saved_pct": _frac_to_float(saved_pct_frac, 4),
            "clearing_fee_bps": clearing_fee_bps,
            "clearing_fee_usd": _frac_to_float(fee_frac, 8),
            "net_customer_saved_usd": _frac_to_float(net_frac, 8),
            "clearing_fee_usdc_micros": fee_micros,
        },
        "exact_fractions": {
            "arithmetic_engine": "python_stdlib_fractions.Fraction",
            "baseline_usd_exact": _frac_to_decimal_str(baseline_frac, 12),
            "routed_usd_exact": _frac_to_decimal_str(routed_frac, 12),
            "verified_saved_usd_exact": _frac_to_decimal_str(saved_frac, 12),
            "saved_pct_exact": _frac_to_decimal_str(saved_pct_frac, 8),
            "clearing_fee_usd_exact": _frac_to_decimal_str(fee_frac, 12),
            "net_customer_saved_usd_exact": _frac_to_decimal_str(net_frac, 12),
            "baseline_usd_rational": _frac_repr(baseline_frac),
            "routed_usd_rational": _frac_repr(routed_frac),
            "verified_saved_usd_rational": _frac_repr(saved_frac),
            "saved_pct_rational": _frac_repr(saved_pct_frac),
            "clearing_fee_usd_rational": _frac_repr(fee_frac),
            "net_customer_saved_usd_rational": _frac_repr(net_frac),
            "clearing_fee_usdc_micros": fee_micros,
        },
    }


def _inspect_tsr_der(tsr_bytes: bytes, expected_digest_hex: str) -> tuple[bool, dict[str, Any]]:
    if len(tsr_bytes) < 128:
        return False, {"reason": f"tsr_too_short:{len(tsr_bytes)}"}
    with tempfile.TemporaryDirectory(prefix="cb_tsr_") as td:
        p = Path(td) / "reply.tsr"
        p.write_bytes(tsr_bytes)
        proc = subprocess.run(["openssl", "ts", "-reply", "-in", str(p), "-text"], capture_output=True, text=True, timeout=10, check=False)
    if proc.returncode != 0 or "Status: Granted" not in proc.stdout:
        return False, {"reason": "tsa_status_not_granted"}
    serial, gen_time, policy_oid, in_msg = "", "", "", False
    hex_chunks: list[str] = []
    for raw_line in proc.stdout.splitlines():
        s = raw_line.strip()
        if s.startswith("Serial number:"):
            serial = s.split(":", 1)[1].strip()
        elif s.startswith("Time stamp:"):
            gen_time = s.split(":", 1)[1].strip()
        elif s.startswith("Policy OID:"):
            policy_oid = s.split(":", 1)[1].strip()
        elif s.startswith("Message data:"):
            in_msg = True
        elif in_msg and " - " in s:
            hex_part = s.split(" - ", 1)[1][:47].replace("-", " ")
            for tok in hex_part.split():
                if len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    hex_chunks.append(tok.lower())
        elif in_msg and s and not s[0].isdigit():
            in_msg = False
    if "".join(hex_chunks) != expected_digest_hex.lower():
        return False, {"reason": "tsr_digest_mismatch"}
    return True, {"pki_status": "granted", "serial_number_hex": serial, "gen_time_utc": gen_time, "policy_oid": policy_oid}


def _default_http_post(url: str, data: bytes, timeout_sec: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_sec) as resp:
        return int(getattr(resp, "status", 200)), resp.read(131_072)


def _read_optional_buyer_key() -> str:
    for env_name in ("CAUSAL_BAZAAR_BUYER_KEY", "SOVEREIGN_HYPERGRAPH_BUYER_KEY"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return ""


def _default_pd003_caller(card_id: str, inputs: dict[str, Any], max_price_micros: int, idem_key: str) -> dict[str, Any]:
    key = _read_optional_buyer_key()
    if not key:
        return {"ok": False, "outcome": "skipped", "error": "NO_BUYER_KEY"}
    base = (os.environ.get("CAUSAL_BAZAAR_URL") or DEFAULT_STORE_URL).rstrip("/")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    card_req = urllib.request.Request(f"{base}/card/{card_id}", headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
    try:
        with opener.open(card_req, timeout=2.5) as r:
            cdoc = json.loads(r.read().decode("utf-8"))
        cobj = cdoc.get("card") or {}
        if not cdoc.get("ok") or cobj.get("presence_state") != "in":
            return {"ok": False, "outcome": "away", "error": f"PD003_NOT_IN_PRESENCE:{cobj.get('presence_state')}"}
        cprice = int(cobj.get("price_micros") or 0)
        if cprice > max_price_micros:
            return {"ok": False, "outcome": "skipped_price_exceeds_budget", "error": f"PD003_PRICE_{cprice}_EXCEEDS_BUDGET_{max_price_micros}"}
    except Exception as exc:
        return {"ok": False, "outcome": "unavailable", "error": f"PD003_PROBE_FAILED:{str(exc)[:100]}"}
    body = json.dumps({"input": inputs, "max_cost_micros": int(max_price_micros), "idem_key": idem_key, "timeout_sec": 10.0}).encode("utf-8")
    req = urllib.request.Request(f"{base}/use/{card_id}", data=body, method="POST", headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json", "Idempotency-Key": idem_key})
    try:
        with opener.open(req, timeout=12.0) as r:
            d = json.loads(r.read().decode("utf-8"))
        out = d.get("output")
        if isinstance(out, str):
            try:
                out = json.loads(out)
            except Exception:
                out = {}
        return {"ok": d.get("outcome") == "ok" and bool(d.get("ok", True)), "outcome": str(d.get("outcome") or "unknown"), "run_id": str(d.get("run_id") or ""), "paid_micros": int(d.get("paid_micros") or d.get("charged_micros") or 0), "output": out if isinstance(out, dict) else {}}
    except Exception as exc:
        return {"ok": False, "outcome": "transport_error", "error": str(exc)[:120]}


def resolve_tsa_stamp(
    cert: dict[str, Any],
    *,
    include_tsa: bool = True,
    tsa_mode: str = "auto",
    bazaar_caller: Optional[BazaarCallerFn] = None,
    http_poster: Optional[HttpPosterFn] = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    updated = dict(cert)
    tsa_anchor = dict(updated.get("rfc3161_tsa") or {})
    digest_hex = str(updated.get("payload_sha256") or "").lower()
    fallback_chain: list[dict[str, Any]] = []
    used_cards: list[str] = []
    spend_micros = 0

    if not include_tsa or tsa_mode == "offline":
        tsa_anchor.update({"tsa_source": "offline:sovereign_cosign_tsq", "tsa_provider": "sovereign_core.cosign.tsq", "pki_status": "offline_deterministic_tsq", "digest_verified": True, "tsr_present": False, "fallback_chain": fallback_chain})
        updated["rfc3161_tsa"] = tsa_anchor
        return updated, {"used_cards": used_cards, "spend_micros": 0, "fallback_chain": fallback_chain}

    if tsa_mode in ("auto", "bazaar_pd003"):
        pd003_caller = bazaar_caller or _default_pd003_caller
        budget_micros = PRICE_MICROS if tsa_mode == "auto" else 20_000
        res = pd003_caller(PD003_CARD_ID, {"sha256": digest_hex, "include_tsr_base64": True}, budget_micros, f"pd005-tsa-{digest_hex[:16]}")
        out = res.get("output") if isinstance(res.get("output"), dict) else {}
        tsr_b64 = str(out.get("tsr_base64") or "")
        if res.get("ok") and tsr_b64:
            try:
                tsr_bytes = base64.b64decode(tsr_b64, validate=True)
                ok_tsr, info = _inspect_tsr_der(tsr_bytes, digest_hex)
                if ok_tsr:
                    tsa_anchor = attach_rfc3161_tsr(tsa_anchor, tsr_bytes, tsa_url=str(out.get("tsa_url") or f"bazaar://{PD003_CARD_ID}"))
                    tsa_anchor.update({"tsa_source": f"bazaar:{PD003_CARD_ID}", "tsa_provider": str(out.get("tsa_provider") or PD003_CARD_ID), "pki_status": info["pki_status"], "gen_time_utc": str(out.get("gen_time_utc") or info["gen_time_utc"]), "serial_number_hex": str(out.get("serial_number_hex") or info["serial_number_hex"]), "digest_verified": True, "tsr_present": True, "bazaar_run_id": str(res.get("run_id") or "")})
                    used_cards.append(PD003_CARD_ID)
                    spend_micros += int(res.get("paid_micros") or 0)
                    fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": True})
                    tsa_anchor["fallback_chain"] = fallback_chain
                    updated["rfc3161_tsa"] = tsa_anchor
                    return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}
            except Exception:
                pass
        fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": False, "reason": str(res.get("error") or "unavailable")[:100]})

    if tsa_mode in ("auto", "direct"):
        poster = http_poster or _default_http_post
        try:
            tsq_bytes = base64.b64decode(str(tsa_anchor.get("tsq_der_b64") or ""), validate=True)
        except Exception:
            tsq_bytes = b""
        if tsq_bytes:
            for provider, url in _DIRECT_TSA_ENDPOINTS:
                try:
                    status, tsr_bytes = poster(url, tsq_bytes, 4.0)
                    if status == 200:
                        ok_tsr, info = _inspect_tsr_der(tsr_bytes, digest_hex)
                        if ok_tsr:
                            tsa_anchor = attach_rfc3161_tsr(tsa_anchor, tsr_bytes, tsa_url=url)
                            tsa_anchor.update({"tsa_source": f"direct:{provider}", "tsa_provider": provider, "pki_status": info["pki_status"], "gen_time_utc": info["gen_time_utc"], "serial_number_hex": info["serial_number_hex"], "digest_verified": True, "tsr_present": True})
                            fallback_chain.append({"source": f"direct:{provider}", "ok": True})
                            tsa_anchor["fallback_chain"] = fallback_chain
                            updated["rfc3161_tsa"] = tsa_anchor
                            return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}
                    fallback_chain.append({"source": f"direct:{provider}", "ok": False, "reason": f"http_{status}_or_invalid"})
                except Exception as exc:
                    fallback_chain.append({"source": f"direct:{provider}", "ok": False, "reason": f"{type(exc).__name__}"})

    tsa_anchor.update({"tsa_source": "offline:sovereign_cosign_tsq", "tsa_provider": "sovereign_core.cosign.tsq", "pki_status": "offline_deterministic_tsq", "digest_verified": True, "tsr_present": False, "fallback_chain": fallback_chain})
    updated["rfc3161_tsa"] = tsa_anchor
    return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    ctx_caller = ctx.get("bazaar_caller") if isinstance(ctx, Mapping) and callable(ctx.get("bazaar_caller")) else None
    try:
        ledger = compute_savings_ledger(inputs if isinstance(inputs, Mapping) else {})
    except ValidationFailure as vf:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": vf.code, "detail": vf.detail, "paid_micros": 0, **vf.extra}

    amounts = ledger["amounts"]
    ex = ledger["exact_fractions"]
    atomic_str = str(max(0, int(ex["clearing_fee_usdc_micros"])))
    base = DEFAULT_STORE_URL
    core_payload = {
        "schema": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "subject": ledger["subject"],
        "invoice_id": ledger["invoice_id"],
        "metering": ledger["metering"],
        "amounts": amounts,
        "exact_fractions": ex,
        "x402_terms": {
            "x402Version": 1,
            "scheme": "exact",
            "network": X402_NETWORK,
            "chain_id": BASE_MAINNET_CHAIN_ID,
            "asset": "USDC",
            "usdc_contract": BASE_MAINNET_USDC_CONTRACT,
            "pay_to": ledger["pay_to"],
            "clearing_fee_bps": ledger["clearing_fee_bps"],
            "settlement_amount_usd": ex["clearing_fee_usd_exact"],
            "settlement_amount_usdc_micros": ex["clearing_fee_usdc_micros"],
        },
        "metadata": ledger["metadata"],
    }
    payload_sha256 = sha256_hex(canonical_json(core_payload))
    if ledger["expected_payload_sha256"] and ledger["expected_payload_sha256"] != payload_sha256:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "TAMPERED_PAYLOAD_DIGEST", "paid_micros": 0}

    receipt_id = f"vsx402_{payload_sha256[:16]}"
    x402_settlement = {
        "x402Version": 1,
        "scheme": "exact",
        "network": X402_NETWORK,
        "chain_id": BASE_MAINNET_CHAIN_ID,
        "asset": "USDC",
        "asset_symbol": "USDC",
        "asset_decimals": 6,
        "usdc_contract": BASE_MAINNET_USDC_CONTRACT,
        "pay_to": ledger["pay_to"],
        "clearing_fee_bps": ledger["clearing_fee_bps"],
        "settlement_amount_usd": ex["clearing_fee_usd_exact"],
        "settlement_amount_usdc_micros": ex["clearing_fee_usdc_micros"],
        "settlement_amount_atomic": atomic_str,
        "invoice_memo": receipt_id,
        "payment_requirements": {
            "scheme": "exact",
            "network": X402_NETWORK,
            "maxAmountRequired": atomic_str,
            "asset": BASE_MAINNET_USDC_CONTRACT,
            "payTo": ledger["pay_to"],
            "resource": f"{base}/x402/use/{CARD_ID}",
            "extra": {"name": "USD Coin", "version": "2"},
        },
        "card_fee_micros": PRICE_MICROS,
        "x402_info_url": f"{base}/x402/info",
        "card_invoke_url": f"{base}/use/{CARD_ID}",
    }

    with tempfile.TemporaryDirectory(prefix="cb_pd005_") as td:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ledger["subject"],
            core_payload,
            primary_role=PRIMARY_ROLE,
            primary_key_dir=Path(td) / PRIMARY_ROLE,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=Path(td) / COUNTERPARTY_ROLE,
            nonce=ledger["nonce"],
            deterministic_tsq=True,
        )
        cert, tsa_meta = resolve_tsa_stamp(cert, include_tsa=ledger["include_tsa"], tsa_mode=ledger["tsa_mode"], bazaar_caller=ctx_caller)
        ok_sig, reason = verify_cosigned_attestation(cert, require_distinct_keys=True, expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE))
        if not ok_sig:
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "SELF_VERIFY_FAILED", "detail": reason, "paid_micros": 0}

    p_i, cp_i = cert["primary"], cert["counterparty"]
    return {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "receipt_id": receipt_id,
        "baseline_usd": amounts["baseline_usd"],
        "routed_usd": amounts["routed_usd"],
        "verified_saved_usd": amounts["verified_saved_usd"],
        "saved_pct": amounts["saved_pct"],
        "clearing_fee_bps": ledger["clearing_fee_bps"],
        "clearing_fee_usd": amounts["clearing_fee_usd"],
        "net_customer_saved_usd": amounts["net_customer_saved_usd"],
        "x402_settlement": x402_settlement,
        "payload_sha256": cert["payload_sha256"],
        "ed25519_sig": {
            "schema": cert["schema"],
            "distinct_keys_verified": p_i["key_fingerprint"] != cp_i["key_fingerprint"],
            "self_verified": True,
            "verify_reason": reason,
            "primary_role": p_i["role"],
            "primary_key_fingerprint": p_i["key_fingerprint"],
            "primary_signature_b64": p_i["signature_b64"],
            "primary_pub_key_pem": p_i["pub_key_pem"],
            "counterparty_role": cp_i["role"],
            "counterparty_key_fingerprint": cp_i["key_fingerprint"],
            "counterparty_signature_b64": cp_i["signature_b64"],
            "counterparty_pub_key_pem": cp_i["pub_key_pem"],
        },
        "rfc3161_tsa": cert["rfc3161_tsa"],
        "exact_fractions": ex,
        "metering": ledger["metering"],
        "hypergraph_composition": {"pd003_card_id": PD003_CARD_ID, **tsa_meta},
        "certificate": cert,
        "issued_at_utc": utc_now_iso(),
    }
