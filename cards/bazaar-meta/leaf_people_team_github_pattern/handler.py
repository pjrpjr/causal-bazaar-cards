"""L0_leaf Recipe: First-Party Team / Security.txt / NPM / PyPI / GitHub Discovery Leaf."""

from __future__ import annotations

from typing import Any

from people_engine import discover_people_and_patterns


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    context = dict(ctx or {})
    dom = str(req.get("domain") or "").strip()
    if not dom:
        return {"ok": False, "outcome": "fail", "error": "MISSING_DOMAIN"}
    kwargs: dict[str, Any] = {
        "role_filter": str(req.get("role") or ""),
        "max_pages": int(req.get("max_pages") or 5),
    }
    if context.get("http_get") is not None:
        kwargs["http_get"] = context["http_get"]
    try:
        return discover_people_and_patterns(dom, **kwargs)
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "INVALID_OR_SSRF_DOMAIN", "detail": str(exc)}
