"""Stateless Causal Hand: Honeypot-Shielded Live Bounty Cash-Pool EV Radar."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from bounty_cash_harvester import scan_live_bounties


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    try:
        min_usd = float(req.get("min_usd") if req.get("min_usd") is not None else 25.0)
        per_query = max(1, min(15, int(req.get("per_query") or 8)))
        verify_top = max(0, min(6, int(req.get("verify_top_repos") if req.get("verify_top_repos") is not None else 3)))
    except (TypeError, ValueError) as exc:
        return {"ok": False, "card_id": "cash_mouth_locked_bounty_radar", "error": f"bad_params: {exc}"}

    include_superteam = bool(req.get("include_superteam", True))
    scan = scan_live_bounties(
        queries=(
            '"polar.sh" bounty state:open is:issue',
            '"algora.io/bounties" state:open is:issue',
            '"[BOUNTY" OR "[Bounty" state:open is:issue',
        ),
        per_query=per_query,
        min_usd=min_usd,
        github_token=str(req.get("github_token") or ""),
        include_superteam=include_superteam,
        verify_top_repos=verify_top,
    )
    top = list(scan.get("top_bounties") or [])
    if not top:
        return {
            "ok": False,
            "card_id": "cash_mouth_locked_bounty_radar",
            "error": "no_verified_funded_bounties_found",
            "errors": scan.get("errors") or [],
            "billing": {"verified_only": True, "charged": False},
        }

    out = {
        "ok": True,
        "card_id": "cash_mouth_locked_bounty_radar",
        "scanned_at_utc": scan["scanned_at_utc"],
        "total_funded_found": len(top),
        "total_visible_usd": scan["total_visible_usd"],
        "total_ev_usd": scan["total_ev_usd"],
        "honeypot_shield": "active (blocks fake mirrors, bot farms & prompt-injection bait)",
        "top_bounties": top[:15],
        "billing": {"verified_only": True, "zero_charge_on_fail": True},
    }
    raw_canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(raw_canon).hexdigest()
    return out
