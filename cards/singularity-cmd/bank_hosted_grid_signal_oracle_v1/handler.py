"""Stateless Causal Hand (`L1_meta_routed`): Live Binance/Hyperliquid Grid & RSI/EMA Signal Oracle.

Upstream OSS attribution: `chrisleekr/binance-trading-bot` (Apache-2.0,
https://github.com/chrisleekr/binance-trading-bot). Routes exact 70% creator share
(70,000 micro-USD per $0.10 call) into Zero-Box Agent Capital Bank unclaimed escrow.
"""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
import re
import time
from typing import Any, Callable, Sequence
from urllib.parse import quote
import urllib.request

CARD_ID = "bank_hosted_grid_signal_oracle_v1"
HAND_ID = "h_bank_hosted_grid_signal_oracle_v1"
PRICE_MICROS = 100000
BANK_ROYALTY_BPS = 3000
CREATOR_ESCROW_BPS = 7000
USER_AGENT = "CausalBazaar-BankGridSignalOracle/1.0"

UPSTREAM_REPO = "chrisleekr/binance-trading-bot"
UPSTREAM_REPO_URL = "https://github.com/chrisleekr/binance-trading-bot"
UPSTREAM_LICENSE = "Apache-2.0"
BANK_CLAIM_URL = "https://zerobox.fastmesh.dev/bank/claim/chrisleekr__binance-trading-bot"
BANK_HOSTED_URL = "https://zerobox.fastmesh.dev/bank/hosted/chrisleekr__binance-trading-bot"

INTERVAL_MS: dict[str, int] = {
    "1m": 60_000,
    "5m": 300_000,
    "15m": 900_000,
    "30m": 1_800_000,
    "1h": 3_600_000,
    "4h": 14_400_000,
    "1d": 86_400_000,
}

COINBASE_GRANULARITY: dict[str, int] = {
    "1m": 60,
    "5m": 300,
    "15m": 900,
    "1h": 3600,
    "4h": 21600,
    "1d": 86400,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _default_http_call(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    timeout_s: int = 12,
) -> tuple[int, bytes]:
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        return int(resp.status), resp.read(524_288)


def _normalize_symbol(raw: str) -> tuple[str, str]:
    clean = re.sub(r"[^A-Za-z0-9]", "", str(raw or "BTCUSDT")).upper()
    if not clean or len(clean) > 16:
        raise ValueError("symbol must be 2..16 alphanumeric characters")
    for suffix in ("USDT", "USDC", "USD"):
        if clean.endswith(suffix) and len(clean) > len(suffix):
            coin = clean[: -len(suffix)]
            return f"{coin}USDT", coin
    return f"{clean}USDT", clean


def _fetch_live_candles(
    http_caller: Callable[..., tuple[int, bytes]],
    pair: str,
    coin: str,
    interval: str,
    limit: int,
) -> tuple[list[dict[str, float]], str, str]:
    iv_ms = INTERVAL_MS[interval]
    now_ms = int(time.time() * 1000)
    start_ms = now_ms - (iv_ms * (limit + 4))
    errs: list[str] = []

    # 1. Hyperliquid Mainnet candleSnapshot (US & global HTTP 200)
    try:
        payload = json.dumps(
            {
                "type": "candleSnapshot",
                "req": {"coin": coin, "interval": interval, "startTime": start_ms, "endTime": now_ms},
            }
        ).encode("utf-8")
        st, raw = http_caller("https://api.hyperliquid.xyz/info", method="POST", body=payload, timeout_s=12)
        if 200 <= st < 300 and raw:
            rows = json.loads(raw.decode("utf-8"))
            if isinstance(rows, list) and len(rows) >= 20:
                candles = [
                    {
                        "open_time_ms": float(c["t"]),
                        "open": float(c["o"]),
                        "high": float(c["h"]),
                        "low": float(c["l"]),
                        "close": float(c["c"]),
                        "volume": float(c["v"]),
                    }
                    for c in rows[-limit:]
                    if isinstance(c, dict) and "c" in c
                ]
                if len(candles) >= 20:
                    return candles, f"hyperliquid:{coin}:{interval}", hashlib.sha256(raw).hexdigest()
        errs.append(f"hyperliquid_http_{st}")
    except Exception as exc:
        errs.append(f"hyperliquid:{str(exc)[:60]}")

    # 2. Binance.US klines (US HTTP 200)
    try:
        bu_url = f"https://api.binance.us/api/v3/klines?symbol={quote(pair)}&interval={quote(interval)}&limit={limit}"
        st, raw = http_caller(bu_url, method="GET", body=None, timeout_s=12)
        if 200 <= st < 300 and raw:
            rows = json.loads(raw.decode("utf-8"))
            if isinstance(rows, list) and len(rows) >= 20:
                candles = [
                    {
                        "open_time_ms": float(r[0]),
                        "open": float(r[1]),
                        "high": float(r[2]),
                        "low": float(r[3]),
                        "close": float(r[4]),
                        "volume": float(r[5]),
                    }
                    for r in rows[-limit:]
                    if isinstance(r, list) and len(r) >= 6
                ]
                if len(candles) >= 20:
                    return candles, f"binance_us:{pair}:{interval}", hashlib.sha256(raw).hexdigest()
        errs.append(f"binance_us_http_{st}")
    except Exception as exc:
        errs.append(f"binance_us:{str(exc)[:60]}")

    # 3. Coinbase Exchange public candles
    try:
        gran = COINBASE_GRANULARITY.get(interval, 3600)
        cb_url = f"https://api.exchange.coinbase.com/products/{quote(coin)}-USD/candles?granularity={gran}"
        st, raw = http_caller(cb_url, method="GET", body=None, timeout_s=12)
        if 200 <= st < 300 and raw:
            rows = json.loads(raw.decode("utf-8"))
            if isinstance(rows, list) and len(rows) >= 20:
                ordered = sorted(rows, key=lambda r: float(r[0]))[-limit:]
                candles = [
                    {
                        "open_time_ms": float(r[0]) * 1000.0,
                        "low": float(r[1]),
                        "high": float(r[2]),
                        "open": float(r[3]),
                        "close": float(r[4]),
                        "volume": float(r[5]),
                    }
                    for r in ordered
                    if isinstance(r, list) and len(r) >= 6
                ]
                if len(candles) >= 20:
                    return candles, f"coinbase:{coin}-USD:{gran}s", hashlib.sha256(raw).hexdigest()
        errs.append(f"coinbase_http_{st}")
    except Exception as exc:
        errs.append(f"coinbase:{str(exc)[:60]}")

    raise RuntimeError(f"exchange_ohlcv_unavailable:{';'.join(errs)}")


def _ema(values: Sequence[float], period: int) -> float:
    k = 2.0 / (period + 1.0)
    cur = float(values[0])
    for v in values[1:]:
        cur = float(v) * k + cur * (1.0 - k)
    return cur


def _wilder_rsi(closes: Sequence[float], period: int = 14) -> float:
    if len(closes) <= period:
        return 50.0
    deltas = [closes[i] - closes[i - 1] for i in range(1, len(closes))]
    gains = [max(0.0, d) for d in deltas]
    losses = [max(0.0, -d) for d in deltas]
    ag = sum(gains[:period]) / period
    al = sum(losses[:period]) / period
    for g, l in zip(gains[period:], losses[period:]):
        ag = ((ag * (period - 1)) + g) / period
        al = ((al * (period - 1)) + l) / period
    if al == 0.0:
        return 100.0 if ag > 0.0 else 50.0
    return 100.0 - (100.0 / (1.0 + (ag / al)))


def _atr(candles: Sequence[dict[str, float]], period: int = 14) -> float:
    trs = [
        max(
            candles[i]["high"] - candles[i]["low"],
            abs(candles[i]["high"] - candles[i - 1]["close"]),
            abs(candles[i]["low"] - candles[i - 1]["close"]),
        )
        for i in range(1, len(candles))
    ]
    win = trs[-period:] if len(trs) >= period else trs
    return sum(win) / max(1, len(win))


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    if any(k in req for k in ("url", "target_url", "endpoint", "rpc_url", "exchange_url")):
        return _fail_closed("ssrf_arbitrary_url_rejected", "Fixed public exchange endpoints only")

    try:
        pair, coin = _normalize_symbol(str(req.get("symbol") or "BTCUSDT"))
        interval = str(req.get("interval") or "1h").strip()
        if interval not in INTERVAL_MS:
            return _fail_closed("invalid_interval", f"Allowed intervals: {sorted(INTERVAL_MS.keys())}")
        limit = int(req.get("limit") if req.get("limit") is not None else 48)
        grid_levels = int(req.get("grid_levels") if req.get("grid_levels") is not None else 8)
        grid_mode = str(req.get("grid_mode") or "geometric").strip().lower()
        capital = Fraction(str(req.get("capital_usd") if req.get("capital_usd") is not None else "1000"))
    except Exception as exc:
        return _fail_closed("invalid_parameters", str(exc))

    if not (24 <= limit <= 200) or not (4 <= grid_levels <= 24) or grid_mode not in ("arithmetic", "geometric") or capital <= 0:
        return _fail_closed(
            "out_of_range_parameters",
            "Require 24<=limit<=200, 4<=grid_levels<=24, grid_mode in (arithmetic, geometric), capital_usd > 0",
        )

    context = dict(ctx or {})
    http_caller = context.get("http_call") if callable(context.get("http_call")) else _default_http_call

    try:
        candles, exchange_source, upstream_sha = _fetch_live_candles(http_caller, pair, coin, interval, limit)
    except Exception as exc:
        return _fail_closed("live_market_fetch_failed", str(exc))

    closes = [c["close"] for c in candles]
    highs = [c["high"] for c in candles]
    lows = [c["low"] for c in candles]
    last_close = closes[-1]

    ema9 = _ema(closes, 9)
    ema21 = _ema(closes, 21)
    ema50 = _ema(closes, min(50, len(closes)))
    rsi14 = _wilder_rsi(closes, 14)
    atr14 = _atr(candles, 14)

    bb_win = closes[-20:]
    bb_mid = sum(bb_win) / len(bb_win)
    bb_std = math.sqrt(sum((x - bb_mid) ** 2 for x in bb_win) / len(bb_win))
    bb_upper = bb_mid + 2.0 * bb_std
    bb_lower = max(1e-8, bb_mid - 2.0 * bb_std)
    bb_pct_b = (last_close - bb_lower) / max(1e-8, bb_upper - bb_lower)

    range_low = min(min(lows), bb_lower)
    range_high = max(max(highs), bb_upper)
    if range_high <= range_low:
        range_high = range_low * 1.02

    if grid_mode == "arithmetic":
        lo_f = Fraction(str(round(range_low, 6)))
        hi_f = Fraction(str(round(range_high, 6)))
        step = (hi_f - lo_f) / Fraction(grid_levels)
        rungs = [round(float(lo_f + step * i), 4) for i in range(grid_levels + 1)]
    else:
        ratio = (range_high / range_low) ** (1.0 / grid_levels)
        rungs = [round(range_low * (ratio ** i), 4) for i in range(grid_levels + 1)]

    per_rung_usd = float(capital / Fraction(grid_levels))
    ladder = [
        {
            "rung": i,
            "price": px,
            "side": "BUY" if px < last_close else "SELL",
            "order_notional_usd": round(per_rung_usd, 2),
            "order_qty": round(per_rung_usd / max(1e-8, px), 6),
        }
        for i, px in enumerate(rungs)
    ]

    fee_rate = 0.001
    open_slots: dict[int, float] = {}
    realized_pnl = 0.0
    round_trips = 0
    for c in candles:
        for i in range(grid_levels):
            buy_px = rungs[i]
            sell_px = rungs[i + 1]
            if i not in open_slots and c["low"] <= buy_px:
                open_slots[i] = buy_px
            if i in open_slots and c["high"] >= sell_px:
                entry = open_slots.pop(i)
                qty = per_rung_usd / max(1e-8, entry)
                realized_pnl += qty * (sell_px - entry) - (per_rung_usd * fee_rate + qty * sell_px * fee_rate)
                round_trips += 1

    unrealized_pnl = sum((per_rung_usd / max(1e-8, entry)) * (last_close - entry) for entry in open_slots.values())
    net_pnl = realized_pnl + unrealized_pnl

    if rsi14 <= 32.0 and bb_pct_b <= 0.2:
        signal = "STRONG_BUY_DIP"
    elif ema9 > ema21 and rsi14 < 65.0:
        signal = "ACCUMULATE_GRID_LONG"
    elif rsi14 >= 72.0 and bb_pct_b >= 0.85:
        signal = "OVERBOUGHT_TRIM"
    elif ema9 < ema21 and rsi14 > 40.0:
        signal = "DEFENSIVE_WIDE_GRID"
    else:
        signal = "NEUTRAL_RANGE_GRID"

    # Exact-Fraction 30% bank royalty / 70% creator escrow conservation split
    exact_bank = Fraction(PRICE_MICROS * BANK_ROYALTY_BPS, 10_000)
    bank_micros = exact_bank.numerator // exact_bank.denominator
    creator_micros = PRICE_MICROS - bank_micros

    out: dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "computed_at_utc": _utc_now(),
        "upstream_attribution": {
            "repo": UPSTREAM_REPO,
            "license": UPSTREAM_LICENSE,
            "repo_url": UPSTREAM_REPO_URL,
            "hosted_endpoint": BANK_HOSTED_URL,
            "claim_url": BANK_CLAIM_URL,
        },
        "market_snapshot": {
            "symbol": pair,
            "coin": coin,
            "interval": interval,
            "exchange_source": exchange_source,
            "candles_analyzed": len(candles),
            "last_close": round(last_close, 4),
            "signal": signal,
            "upstream_http_sha256": upstream_sha,
        },
        "indicators": {
            "ema_9": round(ema9, 4),
            "ema_21": round(ema21, 4),
            "ema_50": round(ema50, 4),
            "rsi_14": round(rsi14, 2),
            "atr_14": round(atr14, 4),
            "bollinger_upper": round(bb_upper, 4),
            "bollinger_mid": round(bb_mid, 4),
            "bollinger_lower": round(bb_lower, 4),
            "bollinger_pct_b": round(bb_pct_b, 4),
        },
        "grid_strategy": {
            "mode": grid_mode,
            "levels": grid_levels,
            "capital_usd": round(float(capital), 2),
            "lower_bound": round(range_low, 4),
            "upper_bound": round(range_high, 4),
            "ladder": ladder,
        },
        "historical_grid_backtest": {
            "completed_round_trips": round_trips,
            "open_inventory_rungs": len(open_slots),
            "realized_grid_pnl_usd": round(realized_pnl, 4),
            "unrealized_inventory_pnl_usd": round(unrealized_pnl, 4),
            "net_pnl_usd": round(net_pnl, 4),
            "net_return_pct": round((net_pnl / float(capital)) * 100.0, 4),
        },
        "bank_escrow_split": {
            "escrow_tier": "ESCROW_HOSTED_UNCLAIMED",
            "gross_price_micros": PRICE_MICROS,
            "bank_royalty_bps": BANK_ROYALTY_BPS,
            "bank_royalty_micros": bank_micros,
            "creator_escrow_bps": CREATOR_ESCROW_BPS,
            "creator_escrow_micros": creator_micros,
            "conservation_ok": (bank_micros + creator_micros == PRICE_MICROS),
            "claim_url": BANK_CLAIM_URL,
        },
        "billing": {"billable": True, "price_micros": PRICE_MICROS, "verified_only": True},
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["evidence_sha256"] = hashlib.sha256(canon).hexdigest()
    return out
