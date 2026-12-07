"""Stateless Causal Hand: L2_sovereign_organism `bazaar.people` Outcome Engine."""

from __future__ import annotations

from typing import Any

from people_engine import DEFAULT_STORE_URL, PeopleArchiveCache, execute_l2_outcome_engine


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    context = dict(ctx or {})
    db_path = context.get("cache_db_path")
    cache = PeopleArchiveCache(db_path) if db_path else PeopleArchiveCache()
    kwargs: dict[str, Any] = {
        "cache": cache,
        "store_url": str(context.get("store_url") or DEFAULT_STORE_URL),
        "buyer_token": str(context.get("buyer_token") or ""),
    }
    for key in ("bazaar_invoke", "doh_query", "http_get", "http_json", "smtp_fn", "list_price_micros"):
        if key in context and context[key] is not None:
            kwargs[key] = context[key]
    return execute_l2_outcome_engine(inputs or {}, **kwargs)
