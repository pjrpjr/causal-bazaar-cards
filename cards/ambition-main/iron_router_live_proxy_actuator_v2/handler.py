"""SPEC-014 Real External Write/Delivery Causal Hand entrypoint."""

from __future__ import annotations

from typing import Any

from actuators_v2 import run_iron_router_live_proxy_actuator_v2

DEFAULT_OVERRIDES: dict[str, Any] = {"proxy_url": "https://ironrouter.fastmesh.dev"}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    merged = dict(DEFAULT_OVERRIDES)
    if isinstance(inputs, dict):
        merged.update(inputs)
    return run_iron_router_live_proxy_actuator_v2(merged)
