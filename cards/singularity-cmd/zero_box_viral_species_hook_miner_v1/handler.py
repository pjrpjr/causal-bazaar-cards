"""Stateless Causal Hand (`L1_meta_routed`): Live Whale & C-End Viral Desire Hook Miner."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Callable
import urllib.request

CARD_ID = "zero_box_viral_species_hook_miner_v1"
HAND_ID = "h_zero_box_viral_miner_v1"
PRICE_MICROS = 50000

HL_LEADERBOARD_URL = "https://stats-data.hyperliquid.xyz/Mainnet/leaderboard"
APPLE_TOP_FREE_FMT = "https://rss.applemarketingtools.com/api/v2/us/apps/top-free/{limit}/apps.json"
USER_AGENT = "CausalBazaar-ViralSpeciesMiner/1.0"
PREFIX_READ_BYTES = 550_000


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_http_fetch(url: str, *, max_bytes: int = 1_048_576, timeout_s: int = 12) -> tuple[int, bytes]:
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(max_bytes)


def _fail_closed(error: str, detail: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": error,
        "billing": {"billable": False, "charge_micros": 0, "verified_only": True},
    }
    if detail:
        out["detail"] = detail
    return out


def _decode_json_array_prefix(raw: bytes, marker: str = '"leaderboardRows":[') -> list[dict[str, Any]]:
    text = raw.decode("utf-8", errors="ignore")
    pos = text.find(marker)
    if pos >= 0:
        pos += len(marker) - 1
    else:
        alt = '"leaderboardRows": ['
        pos = text.find(alt)
        if pos >= 0:
            pos += len(alt) - 1
        else:
            pos = text.find("[")
    if pos < 0:
        return []
    dec = json.JSONDecoder()
    items: list[dict[str, Any]] = []
    idx = pos + 1
    n = len(text)
    while idx < n:
        while idx < n and text[idx] in " \t\r\n,":
            idx += 1
        if idx >= n or text[idx] == "]":
            break
        try:
            obj, end_idx = dec.raw_decode(text, idx)
        except json.JSONDecodeError:
            break
        if isinstance(obj, dict):
            items.append(obj)
        idx = end_idx
    return items


def _collect_whales(
    fetcher: Callable[..., tuple[int, bytes]],
    min_account_value_usd: float,
    whale_limit: int,
) -> tuple[list[dict[str, Any]], int, str]:
    status, raw = fetcher(HL_LEADERBOARD_URL, max_bytes=PREFIX_READ_BYTES, timeout_s=12)
    if not (200 <= status < 300) or not raw:
        raise RuntimeError(f"hl_leaderboard_http_{status}")
    sha = hashlib.sha256(raw).hexdigest()
    rows = _decode_json_array_prefix(raw)
    whales: list[dict[str, Any]] = []
    for r in rows:
        av_raw = r.get("accountValue")
        if av_raw is None:
            continue
        av = float(av_raw)
        if av < min_account_value_usd:
            continue
        perfs = dict(r.get("windowPerformances") or {})
        day_p = perfs.get("day") if isinstance(perfs.get("day"), dict) else {}
        week_p = perfs.get("week") if isinstance(perfs.get("week"), dict) else {}
        all_p = perfs.get("allTime") if isinstance(perfs.get("allTime"), dict) else {}
        addr = str(r.get("ethAddress") or "")
        whales.append(
            {
                "eth_address": addr,
                "display_name": str(r.get("displayName") or "") or (f"{addr[:10]}..." if addr else "unknown"),
                "account_value_usd": round(av, 2),
                "day_pnl_usd": round(float(day_p.get("pnl") or 0.0), 2),
                "week_pnl_usd": round(float(week_p.get("pnl") or 0.0), 2),
                "all_time_pnl_usd": round(float(all_p.get("pnl") or 0.0), 2),
            }
        )
    whales.sort(key=lambda x: x["account_value_usd"], reverse=True)
    return whales[:whale_limit], len(rows), sha


def _collect_apps(
    fetcher: Callable[..., tuple[int, bytes]],
    app_limit: int,
) -> tuple[list[dict[str, Any]], str]:
    status, raw = fetcher(APPLE_TOP_FREE_FMT.format(limit=app_limit), max_bytes=1_048_576, timeout_s=12)
    if not (200 <= status < 300) or not raw:
        raise RuntimeError(f"apple_rss_http_{status}")
    sha = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw.decode("utf-8"))
    results = ((data.get("feed") or {}).get("results") or []) if isinstance(data, dict) else []
    apps: list[dict[str, Any]] = []
    for idx, item in enumerate(results[:app_limit], 1):
        if not isinstance(item, dict):
            continue
        apps.append(
            {
                "rank": idx,
                "name": str(item.get("name") or ""),
                "artist": str(item.get("artistName") or ""),
                "genres": [str(g.get("name") or "") for g in (item.get("genres") or []) if isinstance(g, dict)],
                "url": str(item.get("url") or ""),
            }
        )
    return apps, sha


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    if any(k in req for k in ("url", "target_url", "endpoint")):
        return _fail_closed("ssrf_arbitrary_url_rejected", "Fixed public feeds only")

    try:
        whale_limit = int(req.get("whale_limit") if req.get("whale_limit") is not None else 5)
        app_limit = int(req.get("app_limit") if req.get("app_limit") is not None else 8)
        min_account_value_usd = float(req.get("min_account_value_usd") if req.get("min_account_value_usd") is not None else 500_000.0)
    except (TypeError, ValueError) as exc:
        return _fail_closed("invalid_parameters", str(exc))

    if not (1 <= whale_limit <= 20) or not (1 <= app_limit <= 25) or min_account_value_usd < 0:
        return _fail_closed("out_of_range_parameters", "whale_limit 1..20, app_limit 1..25, min_account_value_usd >= 0")

    context = dict(ctx or {})
    fetcher = context.get("http_fetch") if callable(context.get("http_fetch")) else _default_http_fetch

    receipts: list[str] = []
    errors: list[str] = []
    whales: list[dict[str, Any]] = []
    rows_decoded = 0
    apps: list[dict[str, Any]] = []

    try:
        whales, rows_decoded, hl_sha = _collect_whales(fetcher, min_account_value_usd, whale_limit)
        receipts.append(hl_sha)
    except Exception as exc:
        errors.append(f"hyperliquid:{exc}")

    try:
        apps, app_sha = _collect_apps(fetcher, app_limit)
        receipts.append(app_sha)
    except Exception as exc:
        errors.append(f"apple_rss:{exc}")

    if not whales and not apps:
        return _fail_closed("all_feeds_unavailable", "; ".join(errors))

    angles: list[dict[str, Any]] = []
    if whales:
        top_w = whales[0]
        angles.append(
            {
                "channel": "whale_copy_alert_rail",
                "trigger_anchor": f"{top_w['display_name']} (${top_w['account_value_usd']:,.0f})",
                "checkout_rail": "Creem + Base USDC recurring subscription",
            }
        )
    if apps:
        top_a = apps[0]
        angles.append(
            {
                "channel": "consumer_impulse_hook",
                "trigger_anchor": f"#{top_a['rank']} {top_a['name']} ({', '.join(top_a['genres'][:2])})",
                "checkout_rail": "1-tap instant unlock web + Telegram Mini App",
            }
        )

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "scanned_at_utc": _utc_now(),
        "hl_rows_decoded": rows_decoded,
        "whales": whales,
        "consumer_apps": apps,
        "c_end_monetization_angles": angles,
        "partial_errors": errors,
        "source_receipts": receipts,
        "billing": {"billable": True, "price_micros": PRICE_MICROS, "verified_only": True},
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(canon).hexdigest()
    return out
