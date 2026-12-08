"""Causal Hand: Base/Arbitrum Multi-Venue Flash-Arb & Aave V3 Health-Factor Live Oracle ($0.50)."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import re
from typing import Any, Mapping, Optional, Sequence
import urllib.error
import urllib.request

CARD_ID = "veritas_flash_arb_aave_liq_oracle_pro"
HAND_ID = "h_veritas_flash_aave_oracle_v1"
PRICE_MICROS = 500_000
USED_CARDS = ["defi_amm_slippage_and_liquidation_cliff_oracle", "multi_tsa_rfc3161_failover_molecule"]

USER_AGENT = "VeritasFlashAaveOraclePro/1.0 (ops@fastmesh.dev)"
MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
AAVE_V3_POOL_BASE = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
AERO_V2_FACTORY_BASE = "0x420DD381b31aEf6683db6B902084cB0FFECe40Da"

SEL_AGGREGATE3 = bytes.fromhex("82ad56cb")
SEL_TOKEN0 = bytes.fromhex("0dfe1681")
SEL_TOKEN1 = bytes.fromhex("d21220a7")
SEL_FEE = bytes.fromhex("ddca3f43")
SEL_SLOT0 = bytes.fromhex("3850c7bd")
SEL_LIQUIDITY = bytes.fromhex("1a686502")
SEL_GET_RESERVES = bytes.fromhex("0902f1ac")
SEL_AERO_V2_GET_FEE = bytes.fromhex("cc56b2c5")
SEL_AAVE_ACCOUNT_DATA = bytes.fromhex("bf92857c")
AAVE_BORROW_TOPIC0 = "0xb3d084820fb1a9decffb176436bd02558d15fac9b0ddfed8c465bc7359d7dce0"

CHAIN_RPCS: dict[str, tuple[str, ...]] = {
    "base": (
        "https://base-rpc.publicnode.com",
        "https://mainnet.base.org",
        "https://1rpc.io/base",
    ),
    "arbitrum": (
        "https://arbitrum-one-rpc.publicnode.com",
        "https://arb1.arbitrum.io/rpc",
        "https://1rpc.io/arb",
    ),
}

KNOWN_TOKENS: dict[str, tuple[str, int]] = {
    "0x4200000000000000000000000000000000000006": ("WETH", 18),
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": ("USDC", 6),
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": ("cbBTC", 8),
    "0x82af49447d8a07e3bd95bd0d56f35241523fbab1": ("WETH", 18),
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831": ("USDC", 6),
}

LIVE_POOLS: tuple[dict[str, str], ...] = (
    {"pool_id": "base_univ3_weth_usdc_005", "chain": "base", "venue": "UniswapV3_Base", "kind": "cl", "address": "0xd0b53D9277642d899DF5C87A3966A349A798F224"},
    {"pool_id": "base_univ3_weth_usdc_001", "chain": "base", "venue": "UniswapV3_Base", "kind": "cl", "address": "0xb4CB800910B228ED3d0834cF79D697127BBB00e5"},
    {"pool_id": "base_univ3_weth_usdc_030", "chain": "base", "venue": "UniswapV3_Base", "kind": "cl", "address": "0x6c561B446416E1A00E8E93E221854d6eA4171372"},
    {"pool_id": "base_aero_cl_weth_usdc_ts100", "chain": "base", "venue": "AerodromeSlipstream_Base", "kind": "cl", "address": "0xb2cc224c1c9feE385f8ad6a55b4d94E92359DC59"},
    {"pool_id": "base_aero_cl_weth_usdc_ts1", "chain": "base", "venue": "AerodromeSlipstream_Base", "kind": "cl", "address": "0xdbc6998296caA1652A810dc8D3BaF4A8294330f1"},
    {"pool_id": "base_aero_v2_weth_usdc_vol", "chain": "base", "venue": "AerodromeV2_Base", "kind": "v2", "address": "0xcDAC0d6c6C59727a65F871236188350531885C43"},
    {"pool_id": "base_univ3_cbbtc_usdc_005", "chain": "base", "venue": "UniswapV3_Base", "kind": "cl", "address": "0xfBB6Eed8e7aa03B138556eeDaF5D271A5E1e43ef"},
    {"pool_id": "base_aero_cl_cbbtc_usdc_ts100", "chain": "base", "venue": "AerodromeSlipstream_Base", "kind": "cl", "address": "0x4e962BB3889Bf030368F56810A9c96B83CB3E778"},
    {"pool_id": "arb_univ3_weth_usdc_005", "chain": "arbitrum", "venue": "UniswapV3_Arbitrum", "kind": "cl", "address": "0xC6962004f452bE9203591991D15f6b388e09E8D0"},
)

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TSQ_PREFIX = bytes.fromhex("30390201013031300d060960864801650304020105000420")
_TSQ_SUFFIX = bytes.fromhex("0101ff")
_TSA_URLS = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "http://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)


def _fail(reason: str) -> dict[str, Any]:
    return {
        "ok": False,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": reason,
        "billing": {"billable": False, "charged_micros": 0, "policy": "verified_only_fail_closed"},
    }


def _sha256_obj(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _pad32_int(val: int) -> bytes:
    return int(val).to_bytes(32, "big", signed=False)


def _pad32_addr(addr: str) -> bytes:
    clean = addr.lower().removeprefix("0x")
    return (b"\x00" * 12) + bytes.fromhex(clean)


def _pad32_bytes(data: bytes) -> bytes:
    rem = len(data) % 32
    pad = (32 - rem) if rem else 0
    return _pad32_int(len(data)) + data + (b"\x00" * pad)


def _encode_aggregate3(calls: Sequence[tuple[str, bool, bytes]]) -> str:
    """Pure-stdlib ABI encoder for Multicall3.aggregate3((address,bool,bytes)[])."""
    encoded_tuples: list[bytes] = []
    for target, allow_fail, calldata in calls:
        tup = (
            _pad32_addr(target)
            + _pad32_int(1 if allow_fail else 0)
            + _pad32_int(96)
            + _pad32_bytes(calldata)
        )
        encoded_tuples.append(tup)
    head_len = 32 * len(encoded_tuples)
    offsets: list[bytes] = []
    cur = head_len
    for tup in encoded_tuples:
        offsets.append(_pad32_int(cur))
        cur += len(tup)
    body = _pad32_int(32) + _pad32_int(len(encoded_tuples)) + b"".join(offsets) + b"".join(encoded_tuples)
    return "0x" + (SEL_AGGREGATE3 + body).hex()


def _decode_aggregate3(hex_data: str) -> list[tuple[bool, bytes]]:
    """Pure-stdlib ABI decoder for Multicall3.aggregate3 -> (bool, bytes)[]."""
    raw = bytes.fromhex(hex_data.removeprefix("0x"))
    if len(raw) < 64:
        return []
    arr_off = int.from_bytes(raw[0:32], "big")
    n = int.from_bytes(raw[arr_off : arr_off + 32], "big")
    elems_base = arr_off + 32
    out: list[tuple[bool, bytes]] = []
    for i in range(n):
        rel = int.from_bytes(raw[elems_base + 32 * i : elems_base + 32 * (i + 1)], "big")
        t_start = elems_base + rel
        ok = int.from_bytes(raw[t_start : t_start + 32], "big") != 0
        b_rel = int.from_bytes(raw[t_start + 32 : t_start + 64], "big")
        b_start = t_start + b_rel
        b_len = int.from_bytes(raw[b_start : b_start + 32], "big")
        b_data = raw[b_start + 32 : b_start + 32 + b_len]
        out.append((ok, b_data))
    return out


def _rpc_call(chain: str, method: str, params: Sequence[Any], *, timeout: float = 10.0) -> tuple[bool, Any, str]:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode("utf-8")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_err = "all_rpcs_failed"
    for rpc_url in CHAIN_RPCS[chain]:
        req = urllib.request.Request(
            rpc_url,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
                doc = json.loads(raw)
                if "result" in doc and doc["result"] is not None:
                    return True, doc["result"], rpc_url
                last_err = str(doc.get("error") or "null_rpc_result")
        except urllib.error.HTTPError as exc:
            try:
                last_err = f"http_{exc.code}"
                exc.read(4096)
            finally:
                exc.close()
        except Exception as exc:
            last_err = str(exc)[:120]
    return False, last_err, ""


def _request_tsa(digest_hex: str) -> dict[str, Any]:
    tsq = _TSQ_PREFIX + bytes.fromhex(digest_hex) + _TSQ_SUFFIX
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for prov, url in _TSA_URLS:
        try:
            req = urllib.request.Request(
                url,
                data=tsq,
                headers={"Content-Type": "application/timestamp-query", "User-Agent": USER_AGENT},
                method="POST",
            )
            with opener.open(req, timeout=8.0) as resp:
                tsr = resp.read(256 * 1024)
                if resp.status == 200 and len(tsr) > 20 and bytes.fromhex(digest_hex) in tsr:
                    return {
                        "ok": True,
                        "tsa_provider": prov,
                        "digest_verified": True,
                        "tsr_sha256": hashlib.sha256(tsr).hexdigest(),
                        "tsr_base64": base64.b64encode(tsr).decode("ascii"),
                    }
        except Exception:
            continue
    return {"ok": False, "tsa_provider": "unavailable", "digest_sha256": digest_hex}


def _scan_chain_pools(chain: str) -> tuple[list[dict[str, Any]], Optional[int], str]:
    specs = [p for p in LIVE_POOLS if p["chain"] == chain]
    if not specs:
        return [], None, ""

    ok_bn, bn_hex, rpc_used = _rpc_call(chain, "eth_blockNumber", [])
    block_num = int(bn_hex, 16) if ok_bn and isinstance(bn_hex, str) else None

    calls: list[tuple[str, bool, bytes]] = []
    layout: list[tuple[dict[str, str], str]] = []
    for sp in specs:
        addr = sp["address"]
        calls.append((addr, True, SEL_TOKEN0))
        layout.append((sp, "token0"))
        calls.append((addr, True, SEL_TOKEN1))
        layout.append((sp, "token1"))
        if sp["kind"] == "cl":
            calls.append((addr, True, SEL_SLOT0))
            layout.append((sp, "slot0"))
            calls.append((addr, True, SEL_LIQUIDITY))
            layout.append((sp, "liquidity"))
            calls.append((addr, True, SEL_FEE))
            layout.append((sp, "fee"))
        else:
            calls.append((addr, True, SEL_GET_RESERVES))
            layout.append((sp, "reserves"))
            fee_cd = SEL_AERO_V2_GET_FEE + _pad32_addr(addr) + _pad32_int(0)
            calls.append((AERO_V2_FACTORY_BASE, True, fee_cd))
            layout.append((sp, "v2_fee"))

    calldata = _encode_aggregate3(calls)
    ok_mc, mc_hex, mc_rpc = _rpc_call(chain, "eth_call", [{"to": MULTICALL3, "data": calldata}, "latest"])
    if not ok_mc or not isinstance(mc_hex, str):
        return [], block_num, ""

    decoded = _decode_aggregate3(mc_hex)
    if len(decoded) != len(layout):
        return [], block_num, mc_rpc

    per_pool: dict[str, dict[str, Any]] = {sp["pool_id"]: {"spec": sp} for sp in specs}
    for (sp, field), (ok_flag, raw_bytes) in zip(layout, decoded):
        if ok_flag:
            per_pool[sp["pool_id"]][field] = raw_bytes

    results: list[dict[str, Any]] = []
    for sp in specs:
        bag = per_pool[sp["pool_id"]]
        t0_b = bag.get("token0", b"")
        t1_b = bag.get("token1", b"")
        if len(t0_b) < 32 or len(t1_b) < 32:
            continue
        t0 = "0x" + t0_b[12:32].hex()
        t1 = "0x" + t1_b[12:32].hex()
        sym0, dec0 = KNOWN_TOKENS.get(t0.lower(), ("TOK0", 18))
        sym1, dec1 = KNOWN_TOKENS.get(t1.lower(), ("TOK1", 18))

        price_base_in_quote: Optional[Fraction] = None
        pair_label = f"{sym0}/{sym1}"
        fee_bps: Optional[float] = None
        liquidity_str = "0"

        if sp["kind"] == "cl":
            slot0_b = bag.get("slot0", b"")
            liq_b = bag.get("liquidity", b"")
            fee_b = bag.get("fee", b"")
            if len(slot0_b) < 64:
                continue
            sqrt_p = int.from_bytes(slot0_b[0:32], "big")
            if sqrt_p <= 0:
                continue
            raw_ratio = Fraction(sqrt_p * sqrt_p, 1 << 192) * Fraction(10 ** dec0, 10 ** dec1)
            if sym1 == "USDC":
                price_base_in_quote = raw_ratio
                pair_label = f"{sym0}/USDC"
            elif sym0 == "USDC" and raw_ratio > 0:
                price_base_in_quote = Fraction(1, 1) / raw_ratio
                pair_label = f"{sym1}/USDC"
            if len(fee_b) >= 32:
                fee_ppm = int.from_bytes(fee_b[0:32], "big")
                fee_bps = round(fee_ppm / 100.0, 4)
            if len(liq_b) >= 32:
                liquidity_str = str(int.from_bytes(liq_b[0:32], "big"))
        else:
            res_b = bag.get("reserves", b"")
            v2_fee_b = bag.get("v2_fee", b"")
            if len(res_b) < 64:
                continue
            r0 = int.from_bytes(res_b[0:32], "big")
            r1 = int.from_bytes(res_b[32:64], "big")
            if r0 <= 0 or r1 <= 0:
                continue
            raw_ratio = Fraction(r1, r0) * Fraction(10 ** dec0, 10 ** dec1)
            if sym1 == "USDC":
                price_base_in_quote = raw_ratio
                pair_label = f"{sym0}/USDC"
            elif sym0 == "USDC" and raw_ratio > 0:
                price_base_in_quote = Fraction(1, 1) / raw_ratio
                pair_label = f"{sym1}/USDC"
            if len(v2_fee_b) >= 32:
                fee_bps = float(int.from_bytes(v2_fee_b[0:32], "big"))
            liquidity_str = f"r0={r0},r1={r1}"

        if price_base_in_quote is None or fee_bps is None:
            continue

        results.append({
            "pool_id": sp["pool_id"],
            "chain": chain,
            "venue": sp["venue"],
            "kind": sp["kind"],
            "address": sp["address"],
            "pair": pair_label,
            "token0": t0,
            "token1": t1,
            "price_usdc": round(float(price_base_in_quote), 6),
            "fee_bps": fee_bps,
            "liquidity": liquidity_str,
            "block_number": block_num,
        })
    return results, block_num, mc_rpc or rpc_used


def _compute_spreads(pools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    spreads: list[dict[str, Any]] = []
    n = len(pools)
    for i in range(n):
        for j in range(i + 1, n):
            a, b = pools[i], pools[j]
            if a["pair"] != b["pair"]:
                continue
            pa = Fraction(str(a["price_usdc"]))
            pb = Fraction(str(b["price_usdc"]))
            if pa <= 0 or pb <= 0:
                continue
            low, high = (a, b) if pa <= pb else (b, a)
            p_low = min(pa, pb)
            p_high = max(pa, pb)
            gross_bps = float((p_high - p_low) / p_low * 10_000)
            combined_fee_bps = float(low["fee_bps"]) + float(high["fee_bps"])
            net_bps = gross_bps - combined_fee_bps
            spreads.append({
                "pair": a["pair"],
                "same_chain_atomic": a["chain"] == b["chain"],
                "buy_pool": low["pool_id"],
                "buy_venue": low["venue"],
                "buy_price_usdc": low["price_usdc"],
                "sell_pool": high["pool_id"],
                "sell_venue": high["venue"],
                "sell_price_usdc": high["price_usdc"],
                "gross_spread_bps": round(gross_bps, 4),
                "combined_fee_bps": round(combined_fee_bps, 4),
                "net_spread_bps": round(net_bps, 4),
                "executable_now": bool(a["chain"] == b["chain"] and net_bps > 0.0),
            })
    spreads.sort(key=lambda r: r["net_spread_bps"], reverse=True)
    return spreads


def _scan_base_aave_v3(
    extra_borrowers: Sequence[str],
    block_num: Optional[int],
    max_borrowers: int = 16,
) -> dict[str, Any]:
    discovered: list[str] = []
    for addr in extra_borrowers:
        if _ADDR_RE.match(addr) and addr.lower() not in {x.lower() for x in discovered}:
            discovered.append(addr)

    if block_num is not None and len(discovered) < max_borrowers:
        from_blk = max(0, block_num - 1800)
        ok_logs, logs, _ = _rpc_call(
            "base",
            "eth_getLogs",
            [{
                "address": AAVE_V3_POOL_BASE,
                "fromBlock": hex(from_blk),
                "toBlock": hex(block_num),
                "topics": [AAVE_BORROW_TOPIC0],
            }],
        )
        if ok_logs and isinstance(logs, list):
            seen = {x.lower() for x in discovered}
            for log in reversed(logs):
                topics = log.get("topics") if isinstance(log, dict) else None
                if isinstance(topics, list) and len(topics) >= 3:
                    addr = "0x" + str(topics[2])[-40:]
                    if _ADDR_RE.match(addr) and addr.lower() not in seen:
                        seen.add(addr.lower())
                        discovered.append(addr)
                        if len(discovered) >= max_borrowers:
                            break

    if not discovered:
        return {"borrowers_scanned": 0, "liquidatable_now": 0, "near_liquidation": 0, "borrowers": []}

    calls = [(AAVE_V3_POOL_BASE, True, SEL_AAVE_ACCOUNT_DATA + _pad32_addr(b)) for b in discovered]
    ok_mc, mc_hex, _ = _rpc_call("base", "eth_call", [{"to": MULTICALL3, "data": _encode_aggregate3(calls)}, "latest"])
    if not ok_mc or not isinstance(mc_hex, str):
        return {"borrowers_scanned": 0, "liquidatable_now": 0, "near_liquidation": 0, "borrowers": []}

    decoded = _decode_aggregate3(mc_hex)
    rows: list[dict[str, Any]] = []
    for addr, (ok_f, raw) in zip(discovered, decoded):
        if not ok_f or len(raw) < 192:
            continue
        tot_coll = int.from_bytes(raw[0:32], "big")
        tot_debt = int.from_bytes(raw[32:64], "big")
        avail_borrow = int.from_bytes(raw[64:96], "big")
        liq_thresh = int.from_bytes(raw[96:128], "big")
        ltv = int.from_bytes(raw[128:160], "big")
        hf_wad = int.from_bytes(raw[160:192], "big")
        if tot_debt == 0:
            continue
        hf_val = float(Fraction(hf_wad, 10 ** 18)) if hf_wad < (10 ** 30) else None
        rows.append({
            "borrower": addr,
            "total_collateral_usd": round(tot_coll / 1e8, 2),
            "total_debt_usd": round(tot_debt / 1e8, 2),
            "available_borrows_usd": round(avail_borrow / 1e8, 2),
            "liquidation_threshold_bps": liq_thresh,
            "ltv_bps": ltv,
            "health_factor": round(hf_val, 6) if hf_val is not None else None,
            "liquidatable_now": bool(hf_val is not None and hf_val < 1.0),
            "near_liquidation": bool(hf_val is not None and hf_val < 1.15),
        })
    rows.sort(key=lambda r: r["health_factor"] if r["health_factor"] is not None else 999999.0)
    return {
        "borrowers_scanned": len(rows),
        "liquidatable_now": sum(1 for r in rows if r["liquidatable_now"]),
        "near_liquidation": sum(1 for r in rows if r["near_liquidation"]),
        "borrowers": rows,
    }


def handle(inputs: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(inputs, dict):
        return _fail("inputs_must_be_dict")

    chains_in = inputs.get("chains", ["base", "arbitrum"])
    if not isinstance(chains_in, list) or not chains_in:
        return _fail("chains_must_be_non_empty_list")
    chains = [str(c).lower().strip() for c in chains_in]
    if any(c not in CHAIN_RPCS for c in chains):
        return _fail("unsupported_chain_allowed_base_arbitrum")

    borrowers_in = inputs.get("borrowers") or []
    if not isinstance(borrowers_in, list) or any(not isinstance(b, str) or not _ADDR_RE.match(b) for b in borrowers_in):
        return _fail("invalid_borrower_address_list")

    include_aave = bool(inputs.get("include_aave", True))
    include_tsa = bool(inputs.get("include_tsa", True))

    all_pools: list[dict[str, Any]] = []
    chain_blocks: dict[str, Optional[int]] = {}
    rpcs_used: dict[str, str] = {}
    for ch in dict.fromkeys(chains):
        ch_pools, blk, rpc_u = _scan_chain_pools(ch)
        all_pools.extend(ch_pools)
        chain_blocks[ch] = blk
        if rpc_u:
            rpcs_used[ch] = rpc_u

    if not all_pools:
        return _fail("upstream_multicall3_rpc_unavailable")

    spreads = _compute_spreads(all_pools)
    aave_watchlist = (
        _scan_base_aave_v3(borrowers_in, chain_blocks.get("base"))
        if include_aave and "base" in chain_blocks
        else {"borrowers_scanned": 0, "liquidatable_now": 0, "near_liquidation": 0, "borrowers": []}
    )

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_payload = {
        "scanned_at_utc": now_utc,
        "chains_scanned": list(chain_blocks.keys()),
        "chain_blocks": chain_blocks,
        "rpcs_used": rpcs_used,
        "pools_live": len(all_pools),
        "pools": all_pools,
        "spread_opportunities": spreads,
        "executable_now_count": sum(1 for s in spreads if s["executable_now"]),
        "aave_v3_watchlist": aave_watchlist,
    }
    evidence_sha256 = _sha256_obj(core_payload)
    tsa_receipt = _request_tsa(evidence_sha256) if include_tsa else {"ok": False, "skipped": True, "digest_sha256": evidence_sha256}

    return {
        "ok": True,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "used_cards": USED_CARDS,
        **core_payload,
        "rfc3161_tsr": tsa_receipt,
        "evidence_sha256": evidence_sha256,
        "billing": {
            "billable": True,
            "charged_micros": PRICE_MICROS,
            "cache_repeat_micros": PRICE_MICROS // 10,
            "policy": "verified_only_archive_cache_100_10",
        },
    }
