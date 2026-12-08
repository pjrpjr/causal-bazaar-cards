#!/usr/bin/env python3
"""Unit tests for veritas_flash_arb_aave_liq_oracle_pro."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


def _encode_aggregate3_return(items: list[tuple[bool, bytes]]) -> str:
    encoded: list[bytes] = []
    for ok_f, data in items:
        encoded.append(handler._pad32_int(1 if ok_f else 0) + handler._pad32_int(64) + handler._pad32_bytes(data))
    head = 32 * len(encoded)
    offs: list[bytes] = []
    cur = head
    for tup in encoded:
        offs.append(handler._pad32_int(cur))
        cur += len(tup)
    raw = handler._pad32_int(32) + handler._pad32_int(len(encoded)) + b"".join(offs) + b"".join(encoded)
    return "0x" + raw.hex()


class TestVeritasFlashAaveOracleCard(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        r1 = handler.handle({"chains": ["solana"], "include_tsa": False})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["billing"]["charged_micros"], 0)

        r2 = handler.handle({"chains": [], "include_tsa": False})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["billing"]["charged_micros"], 0)

        r3 = handler.handle({"chains": ["base"], "borrowers": ["not-an-addr"], "include_tsa": False})
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["billing"]["charged_micros"], 0)

    def test_multicall3_abi_roundtrip_and_spread_aave_decoding(self) -> None:
        weth = handler._pad32_addr("0x4200000000000000000000000000000000000006")
        usdc = handler._pad32_addr("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        # sqrtPriceX96 for WETH/USDC = 2500.0 (dec0=18, dec1=6 -> raw ratio = 2500e-12 -> sqrt = 5e-5 * 2^96)
        sqrt_2500 = int(5e-5 * (1 << 96))
        sqrt_2515 = int(((2515e-12) ** 0.5) * (1 << 96))
        slot0_a = handler._pad32_int(sqrt_2500) + handler._pad32_int(0)
        slot0_b = handler._pad32_int(sqrt_2515) + handler._pad32_int(0)
        liq = handler._pad32_int(10 ** 18)
        fee_500 = handler._pad32_int(500)
        reserves_v2 = handler._pad32_int(100 * 10 ** 18) + handler._pad32_int(251_000 * 10 ** 6) + handler._pad32_int(1)
        v2_fee_30 = handler._pad32_int(30)

        base_items: list[tuple[bool, bytes]] = []
        base_specs = [p for p in handler.LIVE_POOLS if p["chain"] == "base"]
        for idx, sp in enumerate(base_specs):
            base_items.append((True, weth))
            base_items.append((True, usdc))
            if sp["kind"] == "cl":
                base_items.append((True, slot0_a if idx % 2 == 0 else slot0_b))
                base_items.append((True, liq))
                base_items.append((True, fee_500))
            else:
                base_items.append((True, reserves_v2))
                base_items.append((True, v2_fee_30))
        mc_pools_hex = _encode_aggregate3_return(base_items)

        aave_word = (
            handler._pad32_int(10_000 * 10 ** 8)
            + handler._pad32_int(9_500 * 10 ** 8)
            + handler._pad32_int(100 * 10 ** 8)
            + handler._pad32_int(8250)
            + handler._pad32_int(8000)
            + handler._pad32_int(int(0.98 * 10 ** 18))
        )
        mc_aave_hex = _encode_aggregate3_return([(True, aave_word)])

        def fake_rpc(chain: str, method: str, params: list) -> tuple[bool, object, str]:
            if method == "eth_blockNumber":
                return True, hex(30_000_000), "https://mock-rpc"
            if method == "eth_getLogs":
                return True, [], "https://mock-rpc"
            if method == "eth_call":
                call_data = str(params[0]["data"])
                if handler.SEL_AAVE_ACCOUNT_DATA.hex() in call_data:
                    return True, mc_aave_hex, "https://mock-rpc"
                return True, mc_pools_hex, "https://mock-rpc"
            return False, "unexpected", ""

        with patch.object(handler, "_rpc_call", side_effect=fake_rpc):
            out = handler.handle({
                "chains": ["base"],
                "borrowers": ["0x000000000000000000000000000000000000dEaD"],
                "include_aave": True,
                "include_tsa": False,
            })

        self.assertTrue(out["ok"])
        self.assertEqual(out["pools_live"], len(base_specs))
        self.assertGreater(len(out["spread_opportunities"]), 0)
        self.assertTrue(any(s["executable_now"] for s in out["spread_opportunities"]))
        self.assertEqual(out["aave_v3_watchlist"]["borrowers_scanned"], 1)
        self.assertEqual(out["aave_v3_watchlist"]["liquidatable_now"], 1)
        self.assertEqual(out["billing"]["charged_micros"], 500_000)


if __name__ == "__main__":
    unittest.main()
