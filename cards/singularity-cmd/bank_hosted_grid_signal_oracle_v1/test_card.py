"""Isolated unit tests for bank_hosted_grid_signal_oracle_v1."""
from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("bank_grid_signal_handler", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_hyperliquid_candles(base: float, amp: float, count: int = 48) -> bytes:
    rows = []
    for i in range(count):
        mid = base + amp * math.sin(i * 0.65)
        rows.append(
            {
                "t": 1796000000000 + i * 3_600_000,
                "o": f"{mid - amp * 0.15:.2f}",
                "h": f"{mid + amp * 0.45:.2f}",
                "l": f"{mid - amp * 0.45:.2f}",
                "c": f"{mid + amp * 0.10:.2f}",
                "v": f"{120.5 + i:.2f}",
            }
        )
    return json.dumps(rows).encode("utf-8")


class TestBankHostedGridSignalOracle(unittest.TestCase):
    def test_grid_signal_indicators_backtest_and_escrow_split(self) -> None:
        mod = _load_handler()

        def fake_http(url: str, *, method: str = "GET", body: bytes | None = None, timeout_s: int = 12):
            _ = (method, timeout_s)
            if "hyperliquid" in url:
                req_obj = json.loads((body or b"{}").decode("utf-8"))
                coin = ((req_obj.get("req") or {}).get("coin") or "BTC").upper()
                if coin == "ETH":
                    return 200, _sample_hyperliquid_candles(3200.0, 95.0, 48)
                return 200, _sample_hyperliquid_candles(91000.0, 1800.0, 48)
            return 404, b""

        res_btc = mod.handle(
            {"symbol": "BTCUSDT", "interval": "1h", "limit": 48, "grid_levels": 8, "grid_mode": "geometric", "capital_usd": "1000"},
            {"http_call": fake_http},
        )
        self.assertTrue(res_btc["ok"])
        self.assertEqual(res_btc["market_snapshot"]["symbol"], "BTCUSDT")
        self.assertGreater(res_btc["historical_grid_backtest"]["completed_round_trips"], 0)
        self.assertEqual(len(res_btc["grid_strategy"]["ladder"]), 9)
        self.assertEqual(res_btc["bank_escrow_split"]["bank_royalty_micros"], 30000)
        self.assertEqual(res_btc["bank_escrow_split"]["creator_escrow_micros"], 70000)
        self.assertTrue(res_btc["bank_escrow_split"]["conservation_ok"])
        self.assertEqual(res_btc["upstream_attribution"]["repo"], "chrisleekr/binance-trading-bot")

        # Metamorphic distinctness across distinct coins
        res_eth = mod.handle(
            {"symbol": "ETHUSDT", "interval": "1h", "limit": 48, "grid_levels": 6, "grid_mode": "arithmetic", "capital_usd": "2500"},
            {"http_call": fake_http},
        )
        self.assertTrue(res_eth["ok"])
        self.assertNotEqual(res_btc["market_snapshot"]["last_close"], res_eth["market_snapshot"]["last_close"])
        self.assertNotEqual(res_btc["indicators"]["atr_14"], res_eth["indicators"]["atr_14"])

        # Fail-closed checks ($0 billing)
        bad_ssrf = mod.handle({"url": "http://127.0.0.1:8080"}, {"http_call": fake_http})
        self.assertFalse(bad_ssrf["ok"])
        self.assertEqual(bad_ssrf["billing"]["charge_micros"], 0)

        bad_cap = mod.handle({"capital_usd": "-50"}, {"http_call": fake_http})
        self.assertFalse(bad_cap["ok"])
        self.assertEqual(bad_cap["billing"]["charge_micros"], 0)

        bad_iv = mod.handle({"interval": "99x"}, {"http_call": fake_http})
        self.assertFalse(bad_iv["ok"])
        self.assertEqual(bad_iv["billing"]["charge_micros"], 0)


if __name__ == "__main__":
    unittest.main()
