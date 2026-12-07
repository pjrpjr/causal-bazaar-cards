"""Stateless Causal Hand (L1_meta_routed): bazaar_intel_ad_social_waterfall_live ($0.025)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
from typing import Any

_CARD_DIR = Path(__file__).resolve().parent
if str(_CARD_DIR) not in sys.path:
    sys.path.insert(0, str(_CARD_DIR))

from archive_cache import ArchiveCache  # noqa: E402
from ssrf_fake200 import SSRFBlockedError, canonical_json, utc_now_iso  # noqa: E402
from waterfall_l1 import AdSocialWaterfallRouter, L1_PRICE_MICROS  # noqa: E402

CARD_ID = "bazaar_intel_ad_social_waterfall_live"
HAND_ID = "h_bazaar_intel_l1_v1"


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    context = dict(ctx or {})
    allow_live = bool(req.get("allow_live", context.get("allow_live", True)))
    cache_path = context.get("cache_db_path")
    cache = ArchiveCache(cache_path) if cache_path else None
    try:
        router = AdSocialWaterfallRouter(cache=cache)
        bazaar_invoker = context.get("bazaar_invoker")
        res = router.run_waterfall(req, allow_live=allow_live, bazaar_invoker=bazaar_invoker)
        res["card_id"] = CARD_ID
        res["hand_id"] = HAND_ID
        res.setdefault("evidence_sha256", hashlib.sha256(canonical_json(res).encode("utf-8")).hexdigest())
        res["sealed_at_utc"] = utc_now_iso()
        return res
    except (SSRFBlockedError, ValueError) as exc:
        return {
            "ok": False,
            "card_id": CARD_ID,
            "competitor": str(req.get("competitor") or ""),
            "signals_count": 0,
            "signals": [],
            "billing": {"billed_micros": 0, "charge_status": "zero_charge_voided", "void_reason": str(exc)},
            "billed_micros": 0,
            "list_price_micros": L1_PRICE_MICROS,
            "evidence_sha256": hashlib.sha256(str(exc).encode("utf-8")).hexdigest(),
            "error": str(exc),
        }
    finally:
        if cache is not None:
            cache.close()
