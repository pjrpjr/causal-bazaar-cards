"""L1 Meta-Routed Molecule: Steel Core 4 Anti-Fake-200 Gate, Canonical Cache & Consensus Verifier."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

_JUNK_STRINGS = frozenset(
    {"", "n/a", "na", "none", "null", "nil", "undefined", "unknown", "tbd", "-", "--", "null/null"}
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LINKEDIN_HANDLE_RE = re.compile(r"linkedin\.com/in/([A-Za-z0-9_%-]+)", re.IGNORECASE)
_CASE_INSENSITIVE_KEYS = frozenset(
    {"email", "work_email", "personal_email", "domain", "company_domain", "host", "hostname", "handle", "linkedin_handle", "username"}
)
_VOLATILE_SEGMENTS = frozenset({"live", "realtime", "quote", "quotes", "price", "odds", "arb", "spot"})
_VOLATILE_PREFIXES = ("hot", "trend")
_FAKE_200_MARKERS = (
    "<!doctype html",
    "<html",
    "cf-browser-verification",
    "checking your browser",
    "just a moment...",
    "access denied",
    "enable javascript",
    "captcha",
    "rate limit exceeded",
    "service unavailable",
    "bad gateway",
)


def canonical_payload_json(payload: Any) -> tuple[str, str]:
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_volatile_capability(capability: str) -> bool:
    cap = (capability or "").strip().lower()
    if not cap:
        return False
    for seg in cap.replace("-", ".").replace("_", ".").split("."):
        if seg in _VOLATILE_SEGMENTS or any(seg.startswith(p) for p in _VOLATILE_PREFIXES):
            return True
    return False


def is_empty_payload(payload: Any, required_fields: list[str] | tuple[str, ...] = ()) -> bool:
    if payload is None or payload == "" or payload == [] or payload == {}:
        return True
    if isinstance(payload, dict):
        if required_fields:
            return all(payload.get(f) in (None, "", [], {}) for f in required_fields)
        return all(v in (None, "", [], {}) for v in payload.values())
    return False


def _normalize_value(value: Any, *, key_name: str = "") -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k in sorted(value.keys(), key=lambda x: str(x)):
            v = value[k]
            if v is None:
                continue
            k_str = str(k).strip()
            nv = _normalize_value(v, key_name=k_str.lower())
            if nv in ("", {}, []):
                continue
            out[k_str] = nv
        return out
    if isinstance(value, (list, tuple)):
        return [_normalize_value(x) for x in value if x is not None]
    if isinstance(value, str):
        cleaned = " ".join(value.strip().split())
        return cleaned.lower() if key_name in _CASE_INSENSITIVE_KEYS else cleaned
    return value


def canonical_key_hash(capability: str, params: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    cap_norm = (capability or "").strip().lower()
    norm_params = _normalize_value(params or {})
    _, digest = canonical_payload_json({"capability": cap_norm, "params": norm_params})
    return digest, norm_params


def _is_blocked_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain", "0.0.0.0") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
            return True
    except ValueError:
        return "." not in host
    return False


def derive_identity_fields(normalized: dict[str, Any]) -> dict[str, Any]:
    out = dict(normalized)
    full_name = out.get("full_name")
    first_name = out.get("first_name")
    last_name = out.get("last_name")
    if isinstance(full_name, str) and full_name and not (first_name and last_name):
        parts = full_name.split()
        if len(parts) >= 2:
            out.setdefault("first_name", parts[0])
            out.setdefault("last_name", " ".join(parts[1:]))
    elif isinstance(first_name, str) and first_name and isinstance(last_name, str) and last_name and not full_name:
        out["full_name"] = f"{first_name} {last_name}".strip()

    email = out.get("email")
    if isinstance(email, str) and "@" in email and not out.get("domain"):
        out["domain"] = email.rsplit("@", 1)[1].lower()

    li_url = out.get("linkedin_url")
    li_handle = out.get("linkedin_handle")
    if isinstance(li_url, str) and li_url and not li_handle:
        m = _LINKEDIN_HANDLE_RE.search(li_url)
        if m:
            out["linkedin_handle"] = m.group(1).strip("/").lower()
    elif isinstance(li_handle, str) and li_handle and not li_url:
        h = li_handle.strip().strip("/").lower()
        out["linkedin_handle"] = h
        out["linkedin_url"] = f"https://www.linkedin.com/in/{h}"
    return out


def normalize_and_validate_inputs(raw_inputs: Any, schema: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw_inputs, dict):
        return None, "params must be a JSON object"
    spec_map = {str(s["name"]): s for s in schema if isinstance(s, dict) and s.get("name")}
    normalized: dict[str, Any] = {}
    for key, val in raw_inputs.items():
        if spec_map and key not in spec_map:
            return None, f"unknown input field: {key}"
        if val is None:
            continue
        spec = spec_map.get(key, {})
        ftype = str(spec.get("field_type") or "string").lower()
        if ftype in ("string", "url", "email", "domain"):
            if not isinstance(val, str):
                return None, f"{key} must be a string"
            cleaned = " ".join(val.strip().split())
            if cleaned == "" and not spec.get("required"):
                continue
            if cleaned.lower() in _JUNK_STRINGS:
                return None, f"{key} rejected junk value {val!r}"
            if ftype == "url":
                parsed = urlparse(cleaned)
                if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
                    return None, f"{key} must be a valid http(s) URL"
                if spec.get("block_private_ips", True) and _is_blocked_host(parsed.hostname):
                    return None, f"{key} private, CGNAT, or loopback host blocked"
                normalized[key] = cleaned
            elif ftype == "email":
                low = cleaned.lower()
                if not _EMAIL_RE.match(low):
                    return None, f"{key} must be a valid email address"
                normalized[key] = low
            elif ftype == "domain":
                low = cleaned.lower()
                if low.startswith(("http://", "https://")):
                    low = (urlparse(low).hostname or "").lower()
                low = low.removeprefix("www.").strip("/")
                if not _DOMAIN_RE.match(low):
                    return None, f"{key} must be a valid domain name"
                normalized[key] = low
            else:
                normalized[key] = cleaned
        elif ftype == "int":
            if isinstance(val, bool) or not isinstance(val, int):
                return None, f"{key} must be an integer"
            normalized[key] = val
        elif ftype == "float":
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return None, f"{key} must be a number"
            normalized[key] = float(val)
        elif ftype == "bool":
            if not isinstance(val, bool):
                return None, f"{key} must be a boolean"
            normalized[key] = val
        else:
            normalized[key] = val

    for spec in schema:
        name = str(spec.get("name") or "")
        if name and name not in normalized:
            if spec.get("default") is not None:
                normalized[name] = spec["default"]
            elif spec.get("required"):
                return None, f"missing required field: {name}"
    return derive_identity_fields(normalized), None


def detect_fake_200(status_code: int, body: Any, raw_text: str = "", required_fields: list[str] = ()) -> str | None:
    if not (200 <= int(status_code) < 300):
        return f"http_{status_code}"
    raw_lower = (raw_text or "").strip().lower()
    for marker in _FAKE_200_MARKERS:
        if marker in raw_lower[:2048]:
            return f"fake_200_html_marker:{marker}"
    if isinstance(body, str):
        body_lower = body.strip().lower()
        for marker in _FAKE_200_MARKERS:
            if marker in body_lower[:2048]:
                return f"fake_200_body_marker:{marker}"
        return "fake_200_non_structured_string"
    if isinstance(body, dict):
        if body.get("ok") is False or body.get("success") is False:
            return "fake_200_ok_false"
        if body.get("error") not in (None, "", False):
            return "fake_200_embedded_error"
        st = str(body.get("status") or "").strip().lower()
        if st in ("error", "failed", "denied", "blocked", "rate_limited", "insufficient_credits"):
            return f"fake_200_status_{st}"
        if is_empty_payload(body, required_fields):
            return "empty_payload"
        missing = [f for f in required_fields if body.get(f) in (None, "", [], {})]
        if missing:
            return f"missing_required_fields:{','.join(missing)}"
        return None
    if is_empty_payload(body, required_fields):
        return "empty_payload"
    return None


def check_consensus(candidates: list[dict[str, Any]], confirm_field: str) -> dict[str, Any]:
    buckets: dict[str, list[str]] = {}
    for idx, item in enumerate(candidates):
        if not isinstance(item, dict):
            continue
        val = item.get(confirm_field)
        if val in (None, "", [], {}):
            continue
        norm_val = " ".join(str(val).strip().lower().split())
        pid = str(item.get("source") or f"source_{idx}")
        buckets.setdefault(norm_val, []).append(pid)
    ranked = sorted(buckets.items(), key=lambda kv: (-len(set(kv[1])), kv[0]))
    top_val, top_sources = (ranked[0][0], sorted(set(ranked[0][1]))) if ranked else (None, [])
    return {
        "confirm_field": confirm_field,
        "consensus_reached": len(top_sources) >= 2,
        "agreement_count": len(top_sources),
        "agreed_value": top_val,
        "supporting_sources": top_sources,
    }


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    action = str(req.get("action") or "inspect_response").strip().lower()
    capability = str(req.get("capability") or "generic.capability").strip().lower()
    params = req.get("params") if isinstance(req.get("params"), dict) else {}
    schema = req.get("schema") if isinstance(req.get("schema"), list) else []
    required_fields = [str(x) for x in (req.get("required_fields") or []) if str(x).strip()]

    norm_params, err_422 = normalize_and_validate_inputs(params, schema)
    if err_422 is not None or norm_params is None:
        out = {
            "ok": False,
            "action": action,
            "status_code": 422,
            "billable": False,
            "charged_micros": 0,
            "error": "VALIDATION_422",
            "detail": err_422 or "invalid inputs",
        }
        _, out["receipt_sha256"] = canonical_payload_json(out)
        return out

    key_hash, canonical_params = canonical_key_hash(capability, norm_params)
    volatile = is_volatile_capability(capability)

    if action == "canonical_key":
        out: dict[str, Any] = {
            "ok": True,
            "action": action,
            "capability": capability,
            "cache_key_hash": key_hash,
            "volatile_ttl_never": volatile,
            "normalized_params": canonical_params,
            "billable": True,
        }
        _, out["receipt_sha256"] = canonical_payload_json(out)
        return out

    if action == "consensus":
        confirm_field = str(req.get("confirm_field") or (required_fields[0] if required_fields else "")).strip()
        if not confirm_field:
            return {"ok": False, "action": action, "status_code": 422, "billable": False, "error": "MISSING_CONFIRM_FIELD"}
        candidates = req.get("candidates") if isinstance(req.get("candidates"), list) else []
        cons = check_consensus(candidates, confirm_field)
        out = {
            "ok": bool(cons["consensus_reached"]),
            "action": action,
            "capability": capability,
            "cache_key_hash": key_hash,
            "consensus": cons,
            "billable": bool(cons["consensus_reached"]),
        }
        _, out["receipt_sha256"] = canonical_payload_json(out)
        return out

    # Default: inspect_response (anti-fake-200 + empty payload gate)
    resp = req.get("response") if isinstance(req.get("response"), dict) else {}
    status_code = int(resp.get("status_code", 200))
    body = resp.get("body")
    raw_text = str(resp.get("raw_text") or "")
    fake_reason = detect_fake_200(status_code, body, raw_text=raw_text, required_fields=required_fields)
    passed = fake_reason is None
    out = {
        "ok": passed,
        "action": action,
        "capability": capability,
        "status_code": 200 if passed else 502,
        "anti_fake_200_passed": passed,
        "failure_reason": fake_reason,
        "cache_eligible": bool(passed and not volatile),
        "cache_key_hash": key_hash,
        "volatile_ttl_never": volatile,
        "normalized_params": canonical_params,
        "billable": passed,
    }
    _, out["receipt_sha256"] = canonical_payload_json(out)
    return out
