"""L2 Sovereign Organ Hand: EU NIS2 Directive (EU) 2022/2555 Art. 23 SLA & Art. 21 Control Witness."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any

# EU NIS2 Directive (EU) 2022/2555 Article 21(2) ten minimum risk-management measures
ART21_REQUIRED_CONTROLS: tuple[str, ...] = (
    "risk_analysis",
    "incident_handling",
    "business_continuity",
    "supply_chain_security",
    "network_acquisition_security",
    "effectiveness_assessment",
    "cyber_hygiene_training",
    "cryptography_encryption",
    "hr_access_control",
    "mfa_secured_comms",
)

MAX_FINE_RULES: dict[str, dict[str, Any]] = {
    "essential": {"max_eur": 10_000_000, "max_global_turnover_pct": 2.0, "article": "Art. 34(4)"},
    "important": {"max_eur": 7_000_000, "max_global_turnover_pct": 1.4, "article": "Art. 34(5)"},
}


def _parse_utc(raw: str) -> datetime:
    s = str(raw or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evaluate_nis2_sla(
    *,
    entity_name: str,
    entity_class: str = "essential",
    detected_at_utc: str,
    evaluated_at_utc: str | None = None,
    art21_controls_present: list[str] | None = None,
) -> dict[str, Any]:
    eclass = str(entity_class or "essential").strip().lower()
    if eclass not in MAX_FINE_RULES:
        raise ValueError(f"entity_class must be 'essential' or 'important', got {eclass!r}")
    detected = _parse_utc(detected_at_utc)
    now_dt = _parse_utc(evaluated_at_utc) if evaluated_at_utc else datetime.now(timezone.utc)

    d_24h = detected + timedelta(hours=24)
    d_72h = detected + timedelta(hours=72)
    d_1m = d_72h + timedelta(days=30)

    present = {str(x).strip().lower() for x in (art21_controls_present or []) if str(x).strip()}
    missing = [c for c in ART21_REQUIRED_CONTROLS if c not in present]
    coverage_pct = round(100.0 * (len(ART21_REQUIRED_CONTROLS) - len(missing)) / len(ART21_REQUIRED_CONTROLS), 1)

    dossier: dict[str, Any] = {
        "ok": True,
        "schema_version": "eu_nis2_24h_sla_witness.v1",
        "directive": "Directive (EU) 2022/2555 (NIS2)",
        "entity_name": str(entity_name).strip(),
        "entity_class": eclass,
        "detected_at_utc": _fmt_utc(detected),
        "evaluated_at_utc": _fmt_utc(now_dt),
        "early_warning_deadline_utc": _fmt_utc(d_24h),
        "incident_notification_deadline_utc": _fmt_utc(d_72h),
        "final_report_deadline_utc": _fmt_utc(d_1m),
        "early_warning_breached": now_dt > d_24h,
        "incident_notification_breached": now_dt > d_72h,
        "hours_to_24h_deadline": round((d_24h - now_dt).total_seconds() / 3600.0, 2),
        "art21_coverage_pct": coverage_pct,
        "art21_missing_controls": missing,
        "statutory_penalty_ceiling": MAX_FINE_RULES[eclass],
    }
    canonical = json.dumps(dossier, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    dossier["dossier_sha256"] = hashlib.sha256(canonical).hexdigest()
    return dossier


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    entity_name = str(req.get("entity_name") or "").strip()
    detected_at = str(req.get("detected_at_utc") or "").strip()
    if not entity_name or not detected_at:
        return {"ok": False, "outcome": "fail", "error": "MISSING_FIELDS", "detail": "Require entity_name and detected_at_utc"}
    try:
        return evaluate_nis2_sla(
            entity_name=entity_name,
            entity_class=str(req.get("entity_class") or "essential"),
            detected_at_utc=detected_at,
            evaluated_at_utc=req.get("evaluated_at_utc"),
            art21_controls_present=req.get("art21_controls_present") if isinstance(req.get("art21_controls_present"), list) else [],
        )
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "VALIDATION_ERROR", "detail": str(exc)}
