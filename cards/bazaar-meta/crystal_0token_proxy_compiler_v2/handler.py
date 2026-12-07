"""SPEC-014 Real External Write/Delivery Causal Hand entrypoint."""

from __future__ import annotations

from typing import Any

from crystal_proxy_server import handle_crystal_card_invocation

DEFAULT_OVERRIDES: dict[str, Any] = {}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    merged = dict(DEFAULT_OVERRIDES)
    if isinstance(inputs, dict):
        merged.update(inputs)
    return handle_crystal_card_invocation(merged)
