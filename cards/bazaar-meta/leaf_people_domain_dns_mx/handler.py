"""L0_leaf Recipe: Domain DNS / MX / Null-MX / SPF / DMARC / Entra Checker."""

from __future__ import annotations

from typing import Any

from people_engine import resolve_and_verify_domain


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    context = dict(ctx or {})
    target = str(req.get("domain") or req.get("company") or "").strip()
    if not target:
        return {"ok": False, "outcome": "fail", "error": "MISSING_DOMAIN"}
    kwargs: dict[str, Any] = {"company_hint": str(req.get("company") or "")}
    for key in ("doh_query", "http_get", "dns_resolver"):
        if key in context and context[key] is not None:
            kwargs[key] = context[key]
    return resolve_and_verify_domain(target, **kwargs)
