"""Stateless Causal Hand (`L2_sovereign_organism`): apex_platform_genome_radar_live ($0.05)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any

_CARD_DIR = Path(__file__).resolve().parent
if str(_CARD_DIR) not in sys.path:
    sys.path.insert(0, str(_CARD_DIR))

from _ag_crawler import seed_only_bootstrap  # noqa: E402
from _ag_engine import LIST_PRICE_MICROS, query_genome  # noqa: E402

CARD_ID = "apex_platform_genome_radar_live"
HAND_ID = "h_apex_platform_genome_radar_v1"
LIVE_DB_PATH = Path(os.environ.get("APEX_GENOME_DB_PATH", "/root/ainaive-work/apex_genome_radar/genome.sqlite3"))


def _resolve_db_path(ctx: dict[str, Any] | None) -> Path:
    context = dict(ctx or {})
    if context.get("genome_db_path"):
        return Path(str(context["genome_db_path"])).expanduser().resolve()
    if LIVE_DB_PATH.is_file():
        return LIVE_DB_PATH
    fallback = _CARD_DIR / ".state" / "apex_genome_fallback.sqlite3"
    if not fallback.is_file():
        fallback.parent.mkdir(parents=True, exist_ok=True)
        seed_only_bootstrap(fallback, _CARD_DIR / "data" / "apex_platforms_seed.json")
    return fallback


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    db_path = _resolve_db_path(ctx)
    res = query_genome(req, db_path, price_micros=LIST_PRICE_MICROS)
    res["card_id"] = CARD_ID
    res["hand_id"] = HAND_ID
    return res
