"""Stateless Causal Hand: L1_meta_routed `bazaar.people.*` Verified-Only Super-Card."""

from __future__ import annotations

from typing import Any

from people_engine import PeopleArchiveCache, execute_l1_routed


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    context = dict(ctx or {})
    db_path = context.get("cache_db_path")
    cache = PeopleArchiveCache(db_path) if db_path else PeopleArchiveCache()
    kwargs: dict[str, Any] = {"cache": cache}
    for key in ("doh_query", "http_get", "http_json", "smtp_fn", "bazaar_invoke", "dns_resolver", "list_price_micros"):
        if key in context and context[key] is not None:
            kwargs[key] = context[key]
    return execute_l1_routed(inputs or {}, **kwargs)
