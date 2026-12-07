"""L2 Sovereign Civilization Hand: Stateful-AnyWorker FSM Validator & Zero-Secret Redactor."""

from __future__ import annotations

import hashlib
import json
from typing import Any

VALID_STATE_TRANSITIONS: dict[str, frozenset[str]] = {
    "CREATED": frozenset({"RUNNING", "FAILED_UNBILLED"}),
    "RUNNING": frozenset({"RUNNING", "WAITING_HUMAN", "RETRY_BACKOFF", "VERIFIED_DONE", "FAILED_UNBILLED"}),
    "WAITING_HUMAN": frozenset({"RUNNING", "WAITING_HUMAN", "RETRY_BACKOFF", "VERIFIED_DONE", "FAILED_UNBILLED"}),
    "RETRY_BACKOFF": frozenset({"RUNNING", "RETRY_BACKOFF", "WAITING_HUMAN", "VERIFIED_DONE", "FAILED_UNBILLED"}),
    "VERIFIED_DONE": frozenset(),
    "FAILED_UNBILLED": frozenset(),
}

SENSITIVE_FIELD_MARKERS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "token",
    "authorization",
    "cookie",
    "private_key",
    "bearer",
    "credential",
)

SAAS_VENDOR_MATRIX: dict[str, dict[str, Any]] = {
    "datadog": {"name": "Datadog", "avg_monthly_usd": 3800, "oss_replacement": "Prometheus + Grafana + OpenTelemetry", "oss_monthly_usd": 190},
    "snowflake": {"name": "Snowflake", "avg_monthly_usd": 5200, "oss_replacement": "DuckDB + ClickHouse + Parquet S3", "oss_monthly_usd": 340},
    "auth0": {"name": "Auth0", "avg_monthly_usd": 1650, "oss_replacement": "Keycloak / Better-Auth OIDC", "oss_monthly_usd": 75},
    "algolia": {"name": "Algolia", "avg_monthly_usd": 1400, "oss_replacement": "Meilisearch / Typesense", "oss_monthly_usd": 85},
    "zapier": {"name": "Zapier", "avg_monthly_usd": 790, "oss_replacement": "Stateful-AnyWorker + n8n Self-Hosted", "oss_monthly_usd": 45},
    "hubspot": {"name": "HubSpot", "avg_monthly_usd": 2900, "oss_replacement": "Twenty CRM + Listmonk", "oss_monthly_usd": 110},
    "salesforce": {"name": "Salesforce", "avg_monthly_usd": 6400, "oss_replacement": "Twenty CRM + Postgres Event Ledger", "oss_monthly_usd": 240},
    "pagerduty": {"name": "PagerDuty", "avg_monthly_usd": 980, "oss_replacement": "Grafana OnCall + Webhook Escalator", "oss_monthly_usd": 40},
}


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def redact_sensitive_fields(obj: Any) -> tuple[Any, int]:
    redacted_count = 0

    def _walk(node: Any) -> Any:
        nonlocal redacted_count
        if isinstance(node, dict):
            cleaned: dict[str, Any] = {}
            for k, v in node.items():
                low = str(k).lower()
                if any(m in low for m in SENSITIVE_FIELD_MARKERS) and low not in ("zero_secret_auth_proxy", "session_clearance_id"):
                    cleaned[k] = "[REDACTED_ZERO_SECRET]"
                    redacted_count += 1
                else:
                    cleaned[k] = _walk(v)
            return cleaned
        if isinstance(node, list):
            return [_walk(x) for x in node]
        return node

    return _walk(obj), redacted_count


def compute_backoff_seconds(attempt: int, base_sec: float = 5.0, cap_sec: float = 1800.0) -> float:
    n = max(0, int(attempt))
    return round(min(float(cap_sec), float(base_sec) * (2 ** min(n, 16))), 2)


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    action = str(req.get("action") or "validate_transition").strip().lower()

    if action == "saas_escape_tco":
        vendors = [str(v).strip().lower() for v in (req.get("vendors") or []) if str(v).strip()]
        matched = []
        incumbent_mo = 0
        oss_mo = 0
        for v in vendors:
            if v in SAAS_VENDOR_MATRIX:
                row = SAAS_VENDOR_MATRIX[v]
                incumbent_mo += int(row["avg_monthly_usd"])
                oss_mo += int(row["oss_monthly_usd"])
                matched.append({"vendor_id": v, **row})
        if not matched:
            out = {"ok": False, "action": action, "error": "NO_MATCHED_VENDORS", "supported_vendors": sorted(SAAS_VENDOR_MATRIX)}
            out["receipt_sha256"] = _sha256_canonical(out)
            return out
        savings_mo = incumbent_mo - oss_mo
        collapse_pct = round((savings_mo / incumbent_mo) * 100.0, 2) if incumbent_mo > 0 else 0.0
        out = {
            "ok": True,
            "action": action,
            "matched_vendors": matched,
            "incumbent_monthly_usd": incumbent_mo,
            "oss_monthly_usd": oss_mo,
            "annual_savings_usd": savings_mo * 12,
            "tco_collapse_pct": collapse_pct,
        }
        out["receipt_sha256"] = _sha256_canonical(out)
        return out

    from_state = str(req.get("from_state") or "").strip().upper()
    to_state = str(req.get("to_state") or "").strip().upper()
    allowed = VALID_STATE_TRANSITIONS.get(from_state)
    valid = allowed is not None and to_state in allowed
    raw_payload = req.get("payload") if isinstance(req.get("payload"), dict) else {}
    redacted_payload, redacted_count = redact_sensitive_fields(raw_payload)
    payload_sha256 = _sha256_canonical(redacted_payload)
    prior_sha256 = str(req.get("prior_payload_sha256") or "").strip()
    idempotency_conflict = bool(prior_sha256 and prior_sha256 != payload_sha256)
    backoff_sec = compute_backoff_seconds(int(req.get("attempt", 0))) if to_state == "RETRY_BACKOFF" else 0.0

    out = {
        "ok": bool(valid and not idempotency_conflict),
        "action": action,
        "from_state": from_state,
        "to_state": to_state,
        "transition_valid": valid,
        "idempotency_conflict": idempotency_conflict,
        "redacted_fields_count": redacted_count,
        "redacted_payload": redacted_payload,
        "payload_sha256": payload_sha256,
        "retry_backoff_sec": backoff_sec,
        "allowed_next_states": sorted(allowed) if allowed is not None else [],
    }
    out["receipt_sha256"] = _sha256_canonical(out)
    return out
