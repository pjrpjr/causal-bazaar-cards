"""Stateless Causal Hand (`L2_sovereign_organism`): dark_matter_residual_and_redteam_radar_live ($0.12)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

_CARD_DIR = Path(__file__).resolve().parent
if str(_CARD_DIR) not in sys.path:
    sys.path.insert(0, str(_CARD_DIR))

import _fa_store  # noqa: E402
import _fa_telescopes  # noqa: E402

CARD_ID = "dark_matter_residual_and_redteam_radar_live"
HAND_ID = "h_dark_matter_redteam_radar_v1"
LIVE_VAULT_DB = Path(os.environ.get("FIND_ANYTHING_VAULT_DB", "/root/ainaive-work/find_anything_hq/state/find_anything_vault.sqlite3"))
LIVE_TELEMETRY_DB = Path(os.environ.get("FIND_ANYTHING_TELEMETRY_DB", "/root/ainaive-work/find_anything_hq/telemetry/meta_telemetry.sqlite3"))


def _resolve_paths(ctx: dict[str, Any] | None) -> tuple[Path, Path]:
    context = dict(ctx or {})
    if context.get("vault_db_path") and context.get("telemetry_db_path"):
        return Path(str(context["vault_db_path"])).resolve(), Path(str(context["telemetry_db_path"])).resolve()
    if LIVE_VAULT_DB.is_file():
        return LIVE_VAULT_DB, LIVE_TELEMETRY_DB
    state_dir = _CARD_DIR / ".state"
    vdb = state_dir / "fallback_vault.sqlite3"
    tdb = state_dir / "fallback_telemetry.sqlite3"
    _fa_store.ensure_seed_fallback(vdb)
    return vdb, tdb


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    vdb, tdb = _resolve_paths(ctx)
    return _fa_telescopes.run_dark_matter_redteam_radar(
        dict(inputs or {}),
        vault_db=vdb,
        telemetry_db=tdb,
        price_micros=_fa_telescopes.DARKMATTER_LIST_PRICE_MICROS,
    )
