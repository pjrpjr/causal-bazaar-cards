"""L0_leaf Recipe: 0%-Markup BYOK + Strict-Domain Bazaar Wholesale Bridge."""

from __future__ import annotations

from typing import Any

from people_engine import DEFAULT_STORE_URL, run_byok_or_wholesale_waterfall


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    context = dict(ctx or {})
    dom = str(req.get("domain") or "").strip()
    if not dom:
        return {"ok": False, "outcome": "fail", "error": "MISSING_DOMAIN"}
    kwargs: dict[str, Any] = {
        "domain": dom,
        "first_name": str(req.get("first_name") or ""),
        "last_name": str(req.get("last_name") or ""),
        "full_name": str(req.get("full_name") or req.get("name") or ""),
        "byok_keys": req.get("byok_keys") if isinstance(req.get("byok_keys"), dict) else None,
        "allow_wholesale": bool(req.get("allow_wholesale", False)),
        "buyer_token": str(req.get("byok_store_token") or context.get("buyer_token") or ""),
        "store_url": str(context.get("store_url") or DEFAULT_STORE_URL),
    }
    for key in ("http_json", "bazaar_invoke"):
        if key in context and context[key] is not None:
            kwargs[key] = context[key]
    try:
        return run_byok_or_wholesale_waterfall(**kwargs)
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "INVALID_OR_SSRF_DOMAIN", "detail": str(exc)}
