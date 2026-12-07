"""PD-012 Sovereign Molecule Causal Hand: MCP + HTTP 402 x402 Base USDC Paid Gateway & Official Registry/Glama/Smithery Packaging Wrapper.

Card ID: mcp_x402_paid_gateway_wrapper
Hand ID: hand_pd012_mcp_x402_wrapper_v1
Layer:   L1_meta_routed (curated) | Parent Meta: fastcash-evm-bounty-drift-clearing
Price:   $0.0060/call (6,000 micros fresh live verification)
         ArchiveCache hit: $0.0006/call (600 micros, 10% repeat pricing)
         Invalid wallet / tools schema / paid_routes / failed verification: $0.0000/call (fail-closed)

Pure Python 3.12+ standard library only (0 third-party dependencies).
Reuses battle-tested Keccak-256 / EIP-55 / EIP-712 ERC-3009 / secp256k1 ecrecover
primitives from `expansion_e20_x402_agent_buyer` and dual-framing STDIO MCP patterns
from `pjrpjr/iron-atoms` (live on Official MCP Registry `io.github.pjrpjr/iron-atoms`).
"""

from __future__ import annotations

import ast
import base64
import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import types
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = "pd012_mcp_x402_wrapper.v1"
CARD_ID = "mcp_x402_paid_gateway_wrapper"
HAND_ID = "hand_pd012_mcp_x402_wrapper_v1"
PARENT_META = "fastcash-evm-bounty-drift-clearing"

LIST_PRICE_MICROS = 6_000       # $0.0060 fresh
CACHE_HIT_PRICE_MICROS = 600    # $0.0006 (10% ArchiveCache repeat price)
DEFAULT_CACHE_TTL_SEC = 86_400  # 24h ArchiveCache TTL
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604_800     # 7d max TTL

MCP_PROTOCOL_VERSION = "2025-06-18"
OFFICIAL_SERVER_SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
GLAMA_SCHEMA_URL = "https://glama.ai/mcp/schemas/server.json"

DEFAULT_BAZAAR_X402_INFO_URL = "https://store-v2.206.189.67.53.sslip.io/x402/info"
DEFAULT_BAZAAR_PAY_TO = "0x3A12566500467fa34987BB54791E450680Aa4d7B"

BASE_MAINNET_CHAIN_ID = 8453
BASE_MAINNET_NETWORK = "eip155:8453"
BASE_MAINNET_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_MAINNET_USDC_NAME = "USD Coin"
BASE_MAINNET_USDC_VERSION = "2"
BASE_MAINNET_USDC_DECIMALS = 6
BASE_MAINNET_USDC_DOMAIN_SEPARATOR = (
    "0x02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f"
)

MAX_TOOLS = 64
MAX_PAID_ROUTES = 64
MAX_PRICE_MICROS = 100_000_000  # $100.00 per route ceiling
MAX_402_INFO_BYTES = 256 * 1024

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SIG65_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,63}$")
_PROP_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")
_ROUTE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/{}:-]{1,120}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{2,80}$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.+-]+)?$")
_MAINTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$")
_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".localdomain",
)
_VALID_JSON_SCHEMA_TYPES = frozenset({"string", "number", "integer", "boolean", "array", "object", "null"})
_VALID_HTTP_METHODS = frozenset({"GET", "POST"})
_ALLOWED_INPUT_KEYS = frozenset(
    {
        "tools",
        "paid_routes",
        "recipient_wallet",
        "service_name",
        "namespace",
        "version",
        "title",
        "description",
        "mcp_endpoint",
        "base_url",
        "repo_url",
        "repo_id",
        "homepage_url",
        "oci_image",
        "maintainers",
        "bazaar_x402_info_url",
        "verify_live_x402_info",
        "force_live",
        "cache_ttl_sec",
        "timeout_sec",
        "max_timeout_seconds",
        "x402_version",
        "archive_cache_db",
    }
)


# ---------------------------------------------------------------------------
# Pure-Python Keccak-256, EIP-55, EIP-712 ERC-3009 & secp256k1 (from E20 SDK)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_HALF_N = _SECP_N // 2
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_G = (_SECP_GX, _SECP_GY)


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(lanes: List[int]) -> None:
    for rc in _KECCAK_RC:
        c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(0, 25, 5):
                lanes[x + y] ^= dx
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(lanes[x + 5 * y], _KECCAK_ROT[x][y])
        for y in range(0, 25, 5):
            t0, t1, t2, t3, t4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            lanes[y] = t0 ^ ((~t1 & _MASK64) & t2)
            lanes[y + 1] = t1 ^ ((~t2 & _MASK64) & t3)
            lanes[y + 2] = t2 ^ ((~t3 & _MASK64) & t4)
            lanes[y + 3] = t3 ^ ((~t4 & _MASK64) & t0)
            lanes[y + 4] = t4 ^ ((~t0 & _MASK64) & t1)
        lanes[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (rate=136 bytes, pad=0x01..0x80)."""
    raw = bytes(data)
    rate = 136
    lanes = [0] * 25
    pad_len = rate - (len(raw) % rate)
    padded = bytearray(raw)
    if pad_len == 1:
        padded.append(0x81)
    else:
        padded.append(0x01)
        padded.extend(b"\x00" * (pad_len - 2))
        padded.append(0x80)
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lanes[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        _keccak_f1600(lanes)
    out = bytearray()
    for i in range(4):
        out.extend(lanes[i].to_bytes(8, "little"))
    return bytes(out)


def to_checksum_address(address: str) -> str:
    if not isinstance(address, str) or not _EVM_ADDR_RE.match(address):
        raise ValueError(f"invalid EVM address format: {address!r}")
    lower_hex = address[2:].lower()
    digest = keccak256(lower_hex.encode("ascii")).hex()
    chars = ["0x"]
    for ch, hch in zip(lower_hex, digest):
        if ch in "abcdef" and int(hch, 16) >= 8:
            chars.append(ch.upper())
        else:
            chars.append(ch)
    return "".join(chars)


def normalize_evm_address(address: Any, *, allow_zero: bool = False) -> str:
    """Validate EVM address format, EIP-55 mixed-case checksum, and non-zero guard."""
    if not isinstance(address, str):
        raise ValueError(f"recipient_wallet must be a 0x hex EVM string, got {type(address).__name__}")
    raw = address.strip()
    if not _EVM_ADDR_RE.match(raw):
        raise ValueError(f"invalid EVM address format (expected 0x + 40 hex chars): {raw!r}")
    body = raw[2:]
    checksummed = to_checksum_address(raw)
    if body != body.lower() and body != body.upper() and raw != checksummed:
        raise ValueError(f"EIP-55 mixed-case checksum mismatch for address {raw}")
    if not allow_zero and checksummed.lower() == "0x" + ("0" * 40):
        raise ValueError("zero EVM address (0x000...000) is forbidden")
    return checksummed


EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
    b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)


def compute_eip712_domain_separator(
    *,
    name: str = BASE_MAINNET_USDC_NAME,
    version: str = BASE_MAINNET_USDC_VERSION,
    chain_id: int = BASE_MAINNET_CHAIN_ID,
    verifying_contract: str = BASE_MAINNET_USDC_CONTRACT,
) -> bytes:
    norm_contract = normalize_evm_address(verifying_contract, allow_zero=False)
    encoded = b"".join(
        (
            EIP712_DOMAIN_TYPEHASH,
            keccak256(name.encode("utf-8")),
            keccak256(version.encode("utf-8")),
            int(chain_id).to_bytes(32, "big"),
            (b"\x00" * 12) + bytes.fromhex(norm_contract[2:]),
        )
    )
    return keccak256(encoded)


def compute_erc3009_digest(
    *,
    from_address: str,
    to_address: str,
    value_micros: int,
    valid_after: int,
    valid_before: int,
    nonce_hex: str,
    chain_id: int = BASE_MAINNET_CHAIN_ID,
    verifying_contract: str = BASE_MAINNET_USDC_CONTRACT,
    token_name: str = BASE_MAINNET_USDC_NAME,
    token_version: str = BASE_MAINNET_USDC_VERSION,
) -> Tuple[str, str, str]:
    norm_from = normalize_evm_address(from_address, allow_zero=False)
    norm_to = normalize_evm_address(to_address, allow_zero=False)
    if not isinstance(nonce_hex, str) or not _BYTES32_RE.match(nonce_hex):
        raise ValueError("nonce must be 32-byte 0x hex")
    domain_sep = compute_eip712_domain_separator(
        name=token_name,
        version=token_version,
        chain_id=chain_id,
        verifying_contract=verifying_contract,
    )
    struct_hash = keccak256(
        b"".join(
            (
                TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                (b"\x00" * 12) + bytes.fromhex(norm_from[2:]),
                (b"\x00" * 12) + bytes.fromhex(norm_to[2:]),
                int(value_micros).to_bytes(32, "big"),
                int(valid_after).to_bytes(32, "big"),
                int(valid_before).to_bytes(32, "big"),
                bytes.fromhex(nonce_hex[2:]),
            )
        )
    )
    digest = keccak256(b"\x19\x01" + domain_sep + struct_hash)
    return "0x" + domain_sep.hex(), "0x" + struct_hash.hex(), "0x" + digest.hex()


def _point_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _SECP_P) % _SECP_P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _SECP_P, -1, _SECP_P) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _point_mul(k: int, pt: Tuple[int, int] = _SECP_G) -> Optional[Tuple[int, int]]:
    k = k % _SECP_N
    if k == 0:
        return None
    res: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _pubkey_to_address(pt: Tuple[int, int]) -> str:
    raw = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    return to_checksum_address("0x" + keccak256(raw)[-20:].hex())


def _rfc6979_sign(priv_int: int, digest32: bytes) -> Tuple[int, int, int]:
    x = priv_int.to_bytes(32, "big")
    z = int.from_bytes(digest32, "big")
    h1 = (z % _SECP_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = hmac.new(k_mac, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    k_mac = hmac.new(k_mac, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _SECP_N:
            r_pt = _point_mul(cand, _SECP_G)
            if r_pt is not None:
                r = r_pt[0] % _SECP_N
                if r != 0:
                    s = (pow(cand, -1, _SECP_N) * (z + r * priv_int)) % _SECP_N
                    if s != 0:
                        recid = r_pt[1] & 1
                        if s > _SECP_HALF_N:
                            s = _SECP_N - s
                            recid ^= 1
                        return r, s, 27 + recid
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()


def ecrecover_address(digest_hex: str, signature_hex: str) -> str:
    if not isinstance(digest_hex, str) or not _BYTES32_RE.match(digest_hex):
        raise ValueError("invalid 32-byte digest hex")
    if not isinstance(signature_hex, str) or not _SIG65_RE.match(signature_hex):
        raise ValueError("signature must be 65-byte 0x hex (r||s||v)")
    sig = bytes.fromhex(signature_hex[2:])
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if not (1 <= r < _SECP_N) or not (1 <= s <= _SECP_HALF_N):
        raise ValueError("signature (r, s) invalid or high-S malleable")
    if v in (27, 28):
        recid = v - 27
    elif v in (0, 1):
        recid = v
    else:
        raise ValueError(f"invalid recovery id v={v}")
    x = r
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        raise ValueError("signature R point not on secp256k1")
    if (y & 1) != recid:
        y = _SECP_P - y
    r_pt = (x, y)
    z = int.from_bytes(bytes.fromhex(digest_hex[2:]), "big")
    r_inv = pow(r, -1, _SECP_N)
    u1 = (-z * r_inv) % _SECP_N
    u2 = (s * r_inv) % _SECP_N
    q_pt = _point_add(_point_mul(u1, _SECP_G), _point_mul(u2, r_pt))
    if q_pt is None:
        raise ValueError("ecrecover produced point at infinity")
    return _pubkey_to_address(q_pt)


def _synthetic_test_signer(seed_tag: str) -> Tuple[str, Callable[[str], str]]:
    """Deterministic TEST-ONLY ephemeral secp256k1 signer for loopback 402 self-verification."""
    derived = int.from_bytes(
        hashlib.sha256(b"PD012_LOOPBACK_TEST_ONLY:" + seed_tag.encode("utf-8")).digest(), "big"
    )
    priv = (derived % (_SECP_N - 1)) + 1
    pub = _point_mul(priv, _SECP_G)
    assert pub is not None
    addr = _pubkey_to_address(pub)

    def _sign(digest_hex: str) -> str:
        r, s, v = _rfc6979_sign(priv, bytes.fromhex(digest_hex[2:]))
        return "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])).hex()

    return addr, _sign


# ---------------------------------------------------------------------------
# Fail-Closed Error Builder & Utilities
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def _fail(error_code: str, detail: str, *, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": False,
        "outcome": "fail",
        "error": str(error_code),
        "detail": str(detail),
        "mcp_endpoint": "",
        "server_json": {},
        "glama_smithery_manifests": {},
        "template_files": {},
        "x402_challenge_verified": False,
        "billing": {
            "verified_only": True,
            "billable": False,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "paid_micros": 0,
            "discount_pct": 100,
            "tier": "fail_closed_zero_charge",
        },
        "paid_micros": 0,
        "evidence_sha256": _canonical_sha256({"error": error_code, "detail": detail}),
        "captured_at_utc": _utc_now_iso(),
    }
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Strict Input Normalization & Verification (Fail-Closed $0)
# ---------------------------------------------------------------------------


def _slugify(raw: str, fallback: str = "sovereign-mcp-x402-gateway") -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)[:60].strip("-")
    if len(cleaned) < 2 or not _SLUG_RE.match(cleaned):
        return fallback
    return cleaned


def _validate_public_https_url(url: str, *, field_name: str, allow_loopback_http: bool = False) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{field_name} must be a non-empty URL string")
    raw = url.strip()
    if any(ch in raw for ch in ("\r", "\n", "\t", " ", "\x00")):
        raise ValueError(f"{field_name} contains forbidden control/whitespace characters")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name} must not contain credentials")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"{field_name} missing hostname")
    if allow_loopback_http and scheme == "http" and host in ("127.0.0.1", "localhost"):
        return raw.rstrip("/")
    if scheme != "https":
        raise ValueError(f"{field_name} must use https:// scheme (got {scheme!r})")
    if any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES) or host == "localhost":
        raise ValueError(f"{field_name} points to forbidden private/local hostname {host!r}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise ValueError(f"{field_name} points to non-global IP {host!r}")
    except ValueError as exc:
        if "non-global" in str(exc):
            raise
        if not _HOST_RE.match(host):
            raise ValueError(f"{field_name} has invalid hostname {host!r}")
    return raw.rstrip("/")


def _assert_host_resolves_globally(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records for {host}")
    for _, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if not ip.is_global:
            raise ValueError(f"SSRF blocked: {host} resolved to non-global address {ip}")


def _validate_json_schema_object(schema: Any, *, tool_name: str) -> Dict[str, Any]:
    if not isinstance(schema, dict):
        raise ValueError(f"tools[{tool_name}].inputSchema must be a JSON Schema object")
    if schema.get("type") != "object":
        raise ValueError(f"tools[{tool_name}].inputSchema.type must be 'object'")
    props = schema.get("properties")
    if props is None:
        props = {}
    if not isinstance(props, dict):
        raise ValueError(f"tools[{tool_name}].inputSchema.properties must be a dict")
    if len(props) > 64:
        raise ValueError(f"tools[{tool_name}].inputSchema.properties exceeds 64 keys")
    clean_props: Dict[str, Any] = {}
    for pname, pspec in props.items():
        if not isinstance(pname, str) or not _PROP_NAME_RE.match(pname):
            raise ValueError(f"tools[{tool_name}].inputSchema invalid property name {pname!r}")
        if not isinstance(pspec, dict):
            raise ValueError(f"tools[{tool_name}].inputSchema.properties[{pname!r}] must be an object")
        ptype = pspec.get("type")
        if ptype is not None:
            if isinstance(ptype, str):
                if ptype not in _VALID_JSON_SCHEMA_TYPES:
                    raise ValueError(
                        f"tools[{tool_name}].inputSchema.properties[{pname!r}] invalid type {ptype!r}"
                    )
            elif isinstance(ptype, list):
                if not ptype or any(not isinstance(t, str) or t not in _VALID_JSON_SCHEMA_TYPES for t in ptype):
                    raise ValueError(
                        f"tools[{tool_name}].inputSchema.properties[{pname!r}] invalid type list"
                    )
            else:
                raise ValueError(f"tools[{tool_name}].inputSchema.properties[{pname!r}] invalid type field")
        # Ensure strict JSON serializability (no NaN/Inf/custom objects)
        _canonical_json(pspec)
        clean_props[pname] = dict(pspec)

    req_raw = schema.get("required")
    clean_required: List[str] = []
    if req_raw is not None:
        if not isinstance(req_raw, list):
            raise ValueError(f"tools[{tool_name}].inputSchema.required must be a list of property names")
        seen_req: set[str] = set()
        for rname in req_raw:
            if not isinstance(rname, str) or not _PROP_NAME_RE.match(rname):
                raise ValueError(f"tools[{tool_name}].inputSchema.required contains invalid name {rname!r}")
            if clean_props and rname not in clean_props:
                raise ValueError(
                    f"tools[{tool_name}].inputSchema.required references undeclared property {rname!r}"
                )
            if rname not in seen_req:
                clean_required.append(rname)
                seen_req.add(rname)

    addl = schema.get("additionalProperties", False)
    if not isinstance(addl, (bool, dict)):
        raise ValueError(f"tools[{tool_name}].inputSchema.additionalProperties must be bool or object")

    norm_schema: Dict[str, Any] = {
        "type": "object",
        "properties": clean_props,
        "additionalProperties": addl,
    }
    if clean_required:
        norm_schema["required"] = clean_required
    return norm_schema


def _validate_strict_price_micros(val: Any, *, field_name: str, allow_zero: bool = False) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{field_name} must be an exact integer (micro-USD), got {type(val).__name__}")
    lo = 0 if allow_zero else 1
    if val < lo or val > MAX_PRICE_MICROS:
        raise ValueError(f"{field_name} must be in [{lo}, {MAX_PRICE_MICROS}], got {val}")
    return val


def validate_and_normalize_inputs(raw_inputs: Any) -> Dict[str, Any]:
    """Validate PD-012 inputs strictly; raises ValueError on any schema or wallet violation."""
    if not isinstance(raw_inputs, dict):
        raise ValueError(f"Input payload must be a JSON object, got {type(raw_inputs).__name__}")

    unknown = sorted(k for k in raw_inputs.keys() if k not in _ALLOWED_INPUT_KEYS)
    if unknown:
        raise ValueError(f"Unsupported input keys: {unknown}")

    if "recipient_wallet" not in raw_inputs:
        raise ValueError("Missing required field: recipient_wallet")
    recipient_wallet = normalize_evm_address(raw_inputs.get("recipient_wallet"), allow_zero=False)

    raw_tools = raw_inputs.get("tools")
    if not isinstance(raw_tools, list) or not raw_tools:
        raise ValueError("tools must be a non-empty list of MCP tool definitions")
    if len(raw_tools) > MAX_TOOLS:
        raise ValueError(f"tools exceeds maximum limit of {MAX_TOOLS}")

    tools_norm: List[Dict[str, Any]] = []
    seen_tools: set[str] = set()
    tool_prices_inline: Dict[str, int] = {}
    for idx, item in enumerate(raw_tools):
        if not isinstance(item, dict):
            raise ValueError(f"tools[{idx}] must be an object, got {type(item).__name__}")
        tname = item.get("name")
        if not isinstance(tname, str) or not _TOOL_NAME_RE.match(tname.strip()):
            raise ValueError(f"tools[{idx}].name invalid (must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{{1,63}}$): {tname!r}")
        tname = tname.strip()
        if tname in seen_tools:
            raise ValueError(f"Duplicate tool name in tools[]: {tname!r}")
        seen_tools.add(tname)

        desc = item.get("description")
        if not isinstance(desc, str) or not desc.strip() or len(desc.strip()) > 1024:
            raise ValueError(f"tools[{tname}].description must be a non-empty string (<=1024 chars)")

        raw_schema = item.get("inputSchema")
        if raw_schema is None:
            raise ValueError(f"tools[{tname}] missing required inputSchema")
        clean_schema = _validate_json_schema_object(raw_schema, tool_name=tname)

        entry: Dict[str, Any] = {
            "name": tname,
            "description": desc.strip(),
            "inputSchema": clean_schema,
        }
        if "price_micros" in item and item["price_micros"] is not None:
            pm = _validate_strict_price_micros(item["price_micros"], field_name=f"tools[{tname}].price_micros", allow_zero=True)
            if pm > 0:
                tool_prices_inline[tname] = pm
                entry["price_micros"] = pm
        tools_norm.append(entry)

    raw_paid_routes = raw_inputs.get("paid_routes")
    if not isinstance(raw_paid_routes, dict) or not raw_paid_routes:
        raise ValueError("paid_routes must be a non-empty object mapping HTTP routes or tool names to USDC micro-prices")
    if len(raw_paid_routes) > MAX_PAID_ROUTES:
        raise ValueError(f"paid_routes exceeds maximum limit of {MAX_PAID_ROUTES}")

    max_to_default = raw_inputs.get("max_timeout_seconds", 60)
    if isinstance(max_to_default, bool) or not isinstance(max_to_default, int) or not (5 <= max_to_default <= 3600):
        raise ValueError("max_timeout_seconds must be an integer in [5, 3600]")

    paid_routes_norm: Dict[str, Dict[str, Any]] = {}
    paid_tools_map: Dict[str, int] = dict(tool_prices_inline)

    for raw_key, raw_cfg in raw_paid_routes.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError("paid_routes keys must be non-empty strings")
        rkey = raw_key.strip()
        if any(ch in rkey for ch in ("\r", "\n", "\x00", "..", " ", "\t")):
            raise ValueError(f"paid_routes key contains forbidden characters or path traversal: {rkey!r}")

        bound_tool = ""
        if rkey.startswith("/"):
            if not _ROUTE_PATH_RE.match(rkey):
                raise ValueError(f"paid_routes path invalid: {rkey!r}")
            route_path = rkey
        elif rkey.startswith("tools/call:"):
            tref = rkey.split(":", 1)[1].strip()
            if tref not in seen_tools:
                raise ValueError(f"paid_routes references unknown tool {tref!r}")
            bound_tool = tref
            route_path = f"/x402/use/{tref}"
        elif rkey in seen_tools:
            bound_tool = rkey
            route_path = f"/x402/use/{rkey}"
        else:
            raise ValueError(
                f"paid_routes key {rkey!r} must be an HTTP path starting with '/' or a declared tool name"
            )

        if isinstance(raw_cfg, int) and not isinstance(raw_cfg, bool):
            price_micros = _validate_strict_price_micros(raw_cfg, field_name=f"paid_routes[{rkey}]", allow_zero=False)
            method = "POST"
            rdesc = f"Base Mainnet USDC x402 paid route {route_path}"
            rtimeout = max_to_default
        elif isinstance(raw_cfg, dict):
            raw_pm = raw_cfg.get("price_micros", raw_cfg.get("amount_micros"))
            if raw_pm is None:
                raise ValueError(f"paid_routes[{rkey}] missing integer price_micros")
            price_micros = _validate_strict_price_micros(raw_pm, field_name=f"paid_routes[{rkey}].price_micros", allow_zero=False)
            method = str(raw_cfg.get("method") or "POST").strip().upper()
            if method not in _VALID_HTTP_METHODS:
                raise ValueError(f"paid_routes[{rkey}].method must be GET or POST")
            rdesc = str(raw_cfg.get("description") or f"Base Mainnet USDC x402 paid route {route_path}").strip()[:300]
            rt_raw = raw_cfg.get("max_timeout_seconds", max_to_default)
            if isinstance(rt_raw, bool) or not isinstance(rt_raw, int) or not (5 <= rt_raw <= 3600):
                raise ValueError(f"paid_routes[{rkey}].max_timeout_seconds must be int in [5, 3600]")
            rtimeout = rt_raw
            explicit_tool = str(raw_cfg.get("tool_name") or "").strip()
            if explicit_tool:
                if explicit_tool not in seen_tools:
                    raise ValueError(f"paid_routes[{rkey}].tool_name {explicit_tool!r} is not declared in tools[]")
                bound_tool = explicit_tool
        else:
            raise ValueError(f"paid_routes[{rkey}] must be integer price_micros or config object")

        if route_path in paid_routes_norm:
            raise ValueError(f"Duplicate normalized paid route path: {route_path!r}")
        paid_routes_norm[route_path] = {
            "path": route_path,
            "method": method,
            "price_micros": price_micros,
            "price_usd": f"${price_micros / 1_000_000:.6f}".rstrip("0").rstrip(".") if price_micros % 1_000_000 else f"${price_micros // 1_000_000}.00",
            "max_timeout_seconds": rtimeout,
            "description": rdesc,
            "tool_name": bound_tool,
        }
        if bound_tool:
            paid_tools_map[bound_tool] = price_micros

    service_name = _slugify(
        str(raw_inputs.get("service_name") or tools_norm[0]["name"].replace("_", "-")),
        fallback="sovereign-mcp-x402-gateway",
    )
    namespace = str(raw_inputs.get("namespace") or "io.github.pjrpjr").strip().lower()
    if not _NAMESPACE_RE.match(namespace):
        raise ValueError(f"Invalid namespace: {namespace!r}")

    version = str(raw_inputs.get("version") or "1.0.0").strip()
    if not _SEMVER_RE.match(version):
        raise ValueError(f"Invalid semver version: {version!r}")

    title = str(raw_inputs.get("title") or f"{service_name} MCP + x402 Gateway").strip()[:120]
    description = str(
        raw_inputs.get("description")
        or f"Zero-dependency stdio + StreamableHTTP /mcp server with Base Mainnet USDC x402 paywall ({len(tools_norm)} tools, {len(paid_routes_norm)} paid routes)."
    ).strip()[:200]

    raw_mcp_ep = raw_inputs.get("mcp_endpoint")
    raw_base_url = raw_inputs.get("base_url")
    if raw_mcp_ep is not None:
        mcp_endpoint = _validate_public_https_url(str(raw_mcp_ep), field_name="mcp_endpoint")
        if not urllib.parse.urlsplit(mcp_endpoint).path:
            mcp_endpoint = f"{mcp_endpoint}/mcp"
        parsed_ep = urllib.parse.urlsplit(mcp_endpoint)
        base_url = f"{parsed_ep.scheme}://{parsed_ep.netloc}"
    elif raw_base_url is not None:
        base_url = _validate_public_https_url(str(raw_base_url), field_name="base_url")
        mcp_endpoint = f"{base_url}/mcp"
    else:
        base_url = f"https://{service_name}.fastmesh.dev"
        mcp_endpoint = f"{base_url}/mcp"

    repo_url = str(raw_inputs.get("repo_url") or f"https://github.com/pjrpjr/{service_name}").strip()
    _validate_public_https_url(repo_url, field_name="repo_url")
    repo_id = str(raw_inputs.get("repo_id") or "").strip()[:64]

    homepage_url = str(raw_inputs.get("homepage_url") or f"https://pjrpjr.github.io/{service_name}/").strip()
    _validate_public_https_url(homepage_url, field_name="homepage_url")

    oci_image = str(raw_inputs.get("oci_image") or f"ghcr.io/pjrpjr/{service_name}:{version}").strip()
    if any(ch in oci_image for ch in ("\r", "\n", " ", "\t", ";", "|", "&")):
        raise ValueError("oci_image contains forbidden characters")

    raw_maintainers = raw_inputs.get("maintainers")
    if raw_maintainers is None:
        maintainers = ["pjrpjr"]
    else:
        if not isinstance(raw_maintainers, list) or not raw_maintainers or len(raw_maintainers) > 16:
            raise ValueError("maintainers must be a non-empty list of 1..16 GitHub handles")
        maintainers = []
        for m in raw_maintainers:
            if not isinstance(m, str) or not _MAINTAINER_RE.match(m.strip()):
                raise ValueError(f"invalid maintainer handle: {m!r}")
            maintainers.append(m.strip())

    x402_info_url = _validate_public_https_url(
        str(raw_inputs.get("bazaar_x402_info_url") or DEFAULT_BAZAAR_X402_INFO_URL),
        field_name="bazaar_x402_info_url",
    )

    verify_live_x402 = raw_inputs.get("verify_live_x402_info", True)
    if not isinstance(verify_live_x402, bool):
        raise ValueError("verify_live_x402_info must be boolean")

    force_live = raw_inputs.get("force_live", False)
    if not isinstance(force_live, bool):
        raise ValueError("force_live must be boolean")

    cache_ttl_sec = raw_inputs.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC)
    if isinstance(cache_ttl_sec, bool) or not isinstance(cache_ttl_sec, int):
        raise ValueError("cache_ttl_sec must be an integer")
    if cache_ttl_sec != 0 and not (MIN_CACHE_TTL_SEC <= cache_ttl_sec <= MAX_CACHE_TTL_SEC):
        raise ValueError(f"cache_ttl_sec must be 0 or in [{MIN_CACHE_TTL_SEC}, {MAX_CACHE_TTL_SEC}]")

    timeout_sec = raw_inputs.get("timeout_sec", 10.0)
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
        or not (1.0 <= float(timeout_sec) <= 25.0)
    ):
        raise ValueError("timeout_sec must be a finite number in [1.0, 25.0]")

    x402_ver = raw_inputs.get("x402_version", 2)
    if isinstance(x402_ver, bool) or x402_ver not in (1, 2):
        raise ValueError("x402_version must be 1 or 2")

    return {
        "tools": tools_norm,
        "paid_routes": paid_routes_norm,
        "paid_tools": paid_tools_map,
        "recipient_wallet": recipient_wallet,
        "service_name": service_name,
        "namespace": namespace,
        "registry_name": f"{namespace}/{service_name}",
        "version": version,
        "title": title,
        "description": description,
        "base_url": base_url,
        "mcp_endpoint": mcp_endpoint,
        "repo_url": repo_url,
        "repo_id": repo_id,
        "homepage_url": homepage_url,
        "oci_image": oci_image,
        "maintainers": maintainers,
        "bazaar_x402_info_url": x402_info_url,
        "verify_live_x402_info": verify_live_x402,
        "force_live": force_live,
        "cache_ttl_sec": cache_ttl_sec,
        "timeout_sec": float(timeout_sec),
        "max_timeout_seconds": max_to_default,
        "x402_version": x402_ver,
        "archive_cache_db": str(raw_inputs.get("archive_cache_db") or ""),
    }


# ---------------------------------------------------------------------------
# Live /x402/info Network & PayTo Verification (SSRF-Hardened, No Redirects)
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked ({code}) for security",
            headers,
            fp,
        )


def fetch_and_verify_live_x402_info(
    info_url: str,
    *,
    recipient_wallet: str,
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    """Fetch live Causal Bazaar /x402/info and verify Base Mainnet USDC parameters."""
    clean_url = _validate_public_https_url(info_url, field_name="bazaar_x402_info_url")
    _assert_host_resolves_globally(clean_url)

    handlers: List[Any] = [_NoRedirectHandler()]
    if os.environ.get("IRON_DIRECT_HTTP", "").strip() == "1":
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    req_urls = [clean_url]
    if clean_url == DEFAULT_BAZAAR_X402_INFO_URL:
        req_urls.append("https://bazaar.fastmesh.dev/x402/info")

    last_exc: Optional[Exception] = None
    status = 0
    raw = b""
    used_url = clean_url
    latency_ms = 0
    for attempt in range(3):
        candidate_url = req_urls[min(attempt, len(req_urls) - 1)]
        if candidate_url != clean_url:
            _assert_host_resolves_globally(candidate_url)
        req = urllib.request.Request(
            candidate_url,
            method="GET",
            headers={
                "Accept": "application/json",
                "User-Agent": "CausalBazaar-PD012-Wrapper/1.0 (+https://bazaar.fastmesh.dev)",
            },
        )
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                status = int(getattr(resp, "status", 200))
                raw = resp.read(MAX_402_INFO_BYTES + 1)
            latency_ms = int((time.monotonic() - t0) * 1000)
            used_url = candidate_url
            if status == 200:
                break
            last_exc = ValueError(f"Live /x402/info returned HTTP {status}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
        if attempt < 2:
            time.sleep(0.4 * (attempt + 1))
    else:
        raise ValueError(f"Live /x402/info unreachable after retries: {last_exc}")

    if len(raw) > MAX_402_INFO_BYTES:
        raise ValueError("Live /x402/info response exceeded 256 KiB cap")
    if status != 200:
        raise ValueError(f"Live /x402/info returned HTTP {status}")
    clean_url = used_url

    raw_sha256 = hashlib.sha256(raw).hexdigest()
    body = json.loads(raw.decode("utf-8"))
    if not isinstance(body, dict) or not body.get("ok"):
        raise ValueError("Live /x402/info did not return ok=true")

    network = str(body.get("network") or "").strip().lower()
    chain_id = body.get("chainId")
    asset = body.get("asset") if isinstance(body.get("asset"), dict) else {}
    usdc_contract_raw = str(asset.get("contract") or "")
    usdc_decimals = asset.get("decimals")
    bazaar_pay_to_raw = str(body.get("payTo") or body.get("deposit_address") or "")

    if network != BASE_MAINNET_NETWORK:
        raise ValueError(f"Live /x402/info network mismatch: expected {BASE_MAINNET_NETWORK}, got {network!r}")
    if chain_id != BASE_MAINNET_CHAIN_ID:
        raise ValueError(f"Live /x402/info chainId mismatch: expected {BASE_MAINNET_CHAIN_ID}, got {chain_id!r}")
    usdc_contract = normalize_evm_address(usdc_contract_raw, allow_zero=False)
    if usdc_contract.lower() != BASE_MAINNET_USDC_CONTRACT.lower():
        raise ValueError(f"Live /x402/info USDC contract mismatch: got {usdc_contract}")
    if usdc_decimals != BASE_MAINNET_USDC_DECIMALS:
        raise ValueError(f"Live /x402/info USDC decimals mismatch: got {usdc_decimals!r}")
    bazaar_pay_to = normalize_evm_address(bazaar_pay_to_raw, allow_zero=False)
    if not bool(body.get("enabled")):
        raise ValueError("Live /x402/info reports enabled=false")

    computed_dom_sep = "0x" + compute_eip712_domain_separator(
        name=BASE_MAINNET_USDC_NAME,
        version=BASE_MAINNET_USDC_VERSION,
        chain_id=BASE_MAINNET_CHAIN_ID,
        verifying_contract=usdc_contract,
    ).hex()
    if computed_dom_sep.lower() != BASE_MAINNET_USDC_DOMAIN_SEPARATOR.lower():
        raise ValueError("Computed Base Mainnet USDC EIP-712 DOMAIN_SEPARATOR mismatch")

    return {
        "verified": True,
        "source": "live_https",
        "info_url": clean_url,
        "http_status": status,
        "latency_ms": latency_ms,
        "raw_http_sha256": raw_sha256,
        "x402_version_advertised": int(body.get("x402Version") or 1),
        "scheme": str(body.get("scheme") or "exact"),
        "network": network,
        "chain_id": int(chain_id),
        "usdc_contract": usdc_contract,
        "usdc_decimals": int(usdc_decimals),
        "eip712_domain_separator": computed_dom_sep,
        "bazaar_pay_to": bazaar_pay_to,
        "recipient_wallet": recipient_wallet,
        "recipient_matches_bazaar_pay_to": recipient_wallet.lower() == bazaar_pay_to.lower(),
        "readiness": str(body.get("readiness") or "ready"),
        "per_call_payments_enabled": bool(body.get("perCallPaymentsEnabled", True)),
        "protocol_headers": body.get("protocolHeaders") if isinstance(body.get("protocolHeaders"), dict) else {},
    }


# ---------------------------------------------------------------------------
# Template & Manifest Generators (Zero-Dep Python 3.12+ Stdlib)
# ---------------------------------------------------------------------------


def _build_gateway_server_py(spec: Dict[str, Any]) -> str:
    """Emit a directly runnable zero-dependency Python 3.12+ stdio + StreamableHTTP /mcp + HTTP 402 x402 server."""
    tools_literal = json.dumps(spec["tools"], indent=2, ensure_ascii=False)
    paid_routes_literal = json.dumps(spec["paid_routes"], indent=2, ensure_ascii=False)
    paid_tools_literal = json.dumps(spec["paid_tools"], indent=2, ensure_ascii=False)
    config_obj = {
        "service_name": spec["service_name"],
        "registry_name": spec["registry_name"],
        "title": spec["title"],
        "description": spec["description"],
        "version": spec["version"],
        "base_url": spec["base_url"],
        "mcp_endpoint": spec["mcp_endpoint"],
        "recipient_wallet": spec["recipient_wallet"],
        "network": BASE_MAINNET_NETWORK,
        "chain_id": BASE_MAINNET_CHAIN_ID,
        "usdc_contract": BASE_MAINNET_USDC_CONTRACT,
        "usdc_name": BASE_MAINNET_USDC_NAME,
        "usdc_version": BASE_MAINNET_USDC_VERSION,
        "usdc_decimals": BASE_MAINNET_USDC_DECIMALS,
        "domain_separator": BASE_MAINNET_USDC_DOMAIN_SEPARATOR,
        "x402_version": spec["x402_version"],
        "bazaar_x402_info_url": spec["bazaar_x402_info_url"],
    }
    config_literal = json.dumps(config_obj, indent=2, ensure_ascii=False)

    return f'''#!/usr/bin/env python3
"""Zero-Dependency Dual-Mode MCP (STDIO + StreamableHTTP /mcp) & HTTP 402 x402 Base Mainnet USDC Gateway.

Generated by Causal Bazaar PD-012 (`mcp_x402_paid_gateway_wrapper`).
Zero third-party dependencies (Python 3.12+ stdlib only).

Usage:
  python3 gateway_server.py stdio
  python3 gateway_server.py http --host 127.0.0.1 --port 8787
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import json
import os
import re
import secrets
import sys
import threading
import time
from typing import Any, BinaryIO, Callable, Dict, List, Mapping, Optional, Tuple

MCP_PROTOCOL_VERSION = {MCP_PROTOCOL_VERSION!r}
MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_HTTP_BODY_BYTES = 1 * 1024 * 1024

GATEWAY_CONFIG: Dict[str, Any] = json.loads({config_literal!r})
TOOLS_SPEC: List[Dict[str, Any]] = json.loads({tools_literal!r})
PAID_ROUTES: Dict[str, Dict[str, Any]] = json.loads({paid_routes_literal!r})
PAID_TOOLS: Dict[str, int] = json.loads({paid_tools_literal!r})

_TOOL_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {{}}
_USED_NONCES: Dict[str, int] = {{}}
_NONCE_LOCK = threading.Lock()

# --- Pure-Python Ethereum Keccak-256 + EIP-712 ERC-3009 + secp256k1 ecrecover ---
_MASK64 = (1 << 64) - 1
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56), (27, 20, 39, 8, 14),
)
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_HALF_N = _SECP_N // 2
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{{40}}$")
_B32_RE = re.compile(r"^0x[0-9a-fA-F]{{64}}$")
_SIG_RE = re.compile(r"^0x[0-9a-fA-F]{{130}}$")


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def keccak256(data: bytes) -> bytes:
    raw = bytes(data)
    rate = 136
    lanes = [0] * 25
    pad_len = rate - (len(raw) % rate)
    padded = bytearray(raw)
    if pad_len == 1:
        padded.append(0x81)
    else:
        padded.append(0x01)
        padded.extend(b"\\x00" * (pad_len - 2))
        padded.append(0x80)
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lanes[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        for rc in _KECCAK_RC:
            c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                dx = d[x]
                for y in range(0, 25, 5):
                    lanes[x + y] ^= dx
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(lanes[x + 5 * y], _KECCAK_ROT[x][y])
            for y in range(0, 25, 5):
                t0, t1, t2, t3, t4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
                lanes[y] = t0 ^ ((~t1 & _MASK64) & t2)
                lanes[y + 1] = t1 ^ ((~t2 & _MASK64) & t3)
                lanes[y + 2] = t2 ^ ((~t3 & _MASK64) & t4)
                lanes[y + 3] = t3 ^ ((~t4 & _MASK64) & t0)
                lanes[y + 4] = t4 ^ ((~t0 & _MASK64) & t1)
            lanes[0] ^= rc
    return b"".join(lanes[i].to_bytes(8, "little") for i in range(4))


def to_checksum_address(addr: str) -> str:
    if not isinstance(addr, str) or not _ADDR_RE.match(addr):
        raise ValueError("invalid EVM address")
    low = addr[2:].lower()
    dig = keccak256(low.encode("ascii")).hex()
    return "0x" + "".join(ch.upper() if (ch in "abcdef" and int(h, 16) >= 8) else ch for ch, h in zip(low, dig))


def _pt_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _SECP_P) % _SECP_P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _SECP_P, -1, _SECP_P) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _pt_mul(k: int, pt: Tuple[int, int] = _SECP_G) -> Optional[Tuple[int, int]]:
    k %= _SECP_N
    if k == 0:
        return None
    res: Optional[Tuple[int, int]] = None
    add: Optional[Tuple[int, int]] = pt
    while k:
        if k & 1:
            res = _pt_add(res, add)
        add = _pt_add(add, add)
        k >>= 1
    return res


def ecrecover(digest_hex: str, sig_hex: str) -> str:
    if not _B32_RE.match(digest_hex) or not _SIG_RE.match(sig_hex):
        raise ValueError("malformed digest or signature")
    sig = bytes.fromhex(sig_hex[2:])
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    if not (1 <= r < _SECP_N) or not (1 <= s <= _SECP_HALF_N):
        raise ValueError("invalid or high-S signature")
    recid = (v - 27) if v in (27, 28) else (v if v in (0, 1) else -1)
    if recid < 0:
        raise ValueError("invalid recovery id")
    y_sq = (pow(r, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        raise ValueError("invalid curve point")
    if (y & 1) != recid:
        y = _SECP_P - y
    z = int.from_bytes(bytes.fromhex(digest_hex[2:]), "big")
    r_inv = pow(r, -1, _SECP_N)
    q = _pt_add(_pt_mul((-z * r_inv) % _SECP_N, _SECP_G), _pt_mul((s * r_inv) % _SECP_N, (r, y)))
    if q is None:
        raise ValueError("point at infinity")
    raw = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return to_checksum_address("0x" + keccak256(raw)[-20:].hex())


_DOMAIN_TYPEHASH = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
_AUTH_TYPEHASH = keccak256(
    b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)
_DOMAIN_SEPARATOR = keccak256(
    b"".join(
        (
            _DOMAIN_TYPEHASH,
            keccak256(GATEWAY_CONFIG["usdc_name"].encode("utf-8")),
            keccak256(GATEWAY_CONFIG["usdc_version"].encode("utf-8")),
            int(GATEWAY_CONFIG["chain_id"]).to_bytes(32, "big"),
            (b"\\x00" * 12) + bytes.fromhex(GATEWAY_CONFIG["usdc_contract"][2:]),
        )
    )
)


def build_402_challenge(resource_url: str, price_micros: int, max_timeout_seconds: int = 60, description: str = "") -> Tuple[str, Dict[str, Any]]:
    """Build standard x402 v2 PAYMENT-REQUIRED base64 header and compatible JSON body."""
    accept_entry = {{
        "scheme": "exact",
        "network": GATEWAY_CONFIG["network"],
        "amount": str(price_micros),
        "maxAmountRequired": str(price_micros),
        "asset": GATEWAY_CONFIG["usdc_contract"],
        "payTo": GATEWAY_CONFIG["recipient_wallet"],
        "maxTimeoutSeconds": int(max_timeout_seconds),
        "resource": resource_url,
        "description": description or f"Base Mainnet USDC x402 payment for {{resource_url}}",
        "mimeType": "application/json",
        "extra": {{
            "name": GATEWAY_CONFIG["usdc_name"],
            "version": GATEWAY_CONFIG["usdc_version"],
        }},
    }}
    challenge_obj = {{
        "x402Version": int(GATEWAY_CONFIG.get("x402_version", 2)),
        "error": "HTTP 402 Payment Required — Base Mainnet USDC x402 authorization required",
        "resource": {{"url": resource_url}},
        "accepts": [accept_entry],
        "card_price_micros": int(price_micros),
        "aborted_before_invoke": True,
        "charged_micros": 0,
    }}
    hdr_b64 = base64.b64encode(
        json.dumps(challenge_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).decode("ascii")
    return hdr_b64, challenge_obj


def verify_x402_payment_header(raw_header: str, *, required_micros: int, now_ts: Optional[int] = None) -> Tuple[bool, Dict[str, Any]]:
    """Verify Base Mainnet USDC EIP-712 ERC-3009 PAYMENT-SIGNATURE (v2) or X-PAYMENT (v1) header."""
    if not isinstance(raw_header, str) or not raw_header.strip():
        return False, {{"error": "missing_payment_header"}}
    try:
        padded = raw_header.strip()
        rem = len(padded) % 4
        if rem:
            padded += "=" * (4 - rem)
        envelope = json.loads(base64.b64decode(padded, validate=True).decode("utf-8"))
        if not isinstance(envelope, dict):
            return False, {{"error": "invalid_payment_envelope"}}
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            return False, {{"error": "missing_payment_payload"}}
        sig = str(payload.get("signature") or "")
        auth = payload.get("authorization")
        if not isinstance(auth, dict):
            return False, {{"error": "missing_authorization"}}
        payer = to_checksum_address(str(auth.get("from") or ""))
        to_addr = to_checksum_address(str(auth.get("to") or ""))
        value = int(str(auth.get("value") or "-1"))
        valid_after = int(str(auth.get("validAfter") or "-1"))
        valid_before = int(str(auth.get("validBefore") or "-1"))
        nonce = str(auth.get("nonce") or "").lower()
        if not _B32_RE.match(nonce):
            return False, {{"error": "invalid_nonce"}}
        if to_addr.lower() != GATEWAY_CONFIG["recipient_wallet"].lower():
            return False, {{"error": "recipient_mismatch"}}
        if value < required_micros:
            return False, {{"error": "insufficient_payment_amount"}}
        now = int(time.time()) if now_ts is None else int(now_ts)
        if not (valid_after <= now < valid_before):
            return False, {{"error": "authorization_expired_or_not_yet_valid"}}
        struct_hash = keccak256(
            b"".join(
                (
                    _AUTH_TYPEHASH,
                    (b"\\x00" * 12) + bytes.fromhex(payer[2:]),
                    (b"\\x00" * 12) + bytes.fromhex(to_addr[2:]),
                    value.to_bytes(32, "big"),
                    valid_after.to_bytes(32, "big"),
                    valid_before.to_bytes(32, "big"),
                    bytes.fromhex(nonce[2:]),
                )
            )
        )
        digest_hex = "0x" + keccak256(b"\\x19\\x01" + _DOMAIN_SEPARATOR + struct_hash).hex()
        recovered = ecrecover(digest_hex, sig)
        if recovered.lower() != payer.lower():
            return False, {{"error": "ecrecover_signer_mismatch"}}
        with _NONCE_LOCK:
            if nonce in _USED_NONCES:
                return False, {{"error": "nonce_already_used"}}
            if len(_USED_NONCES) > 10_000:
                cutoff = now - 3600
                for k_old in [k for k, exp in _USED_NONCES.items() if exp < cutoff]:
                    _USED_NONCES.pop(k_old, None)
            _USED_NONCES[nonce] = valid_before
        receipt = {{
            "verified": True,
            "scheme": "exact",
            "network": GATEWAY_CONFIG["network"],
            "asset": GATEWAY_CONFIG["usdc_contract"],
            "payer": payer,
            "payTo": to_addr,
            "amount_micros": value,
            "nonce": nonce,
            "digest": digest_hex,
            "settled_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }}
        return True, receipt
    except Exception as exc:
        return False, {{"error": f"payment_verification_failed:{{type(exc).__name__}}:{{exc}}"}}


def register_tool_handler(name: str, fn: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
    _TOOL_HANDLERS[name] = fn


def _load_external_dispatch() -> Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]]:
    spec = os.environ.get("MCP_HANDLER_MODULE", "").strip()
    if not spec or ":" not in spec:
        return None
    mod_name, fn_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    return getattr(mod, fn_name)


def dispatch_tool(name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
    tool_spec = next((t for t in TOOLS_SPEC if t["name"] == name), None)
    if tool_spec is None:
        raise KeyError(f"Unknown tool: {{name}}")
    args = dict(arguments or {{}})
    req_fields = (tool_spec.get("inputSchema") or {{}}).get("required") or []
    missing = [f for f in req_fields if f not in args]
    if missing:
        raise ValueError(f"Missing required arguments for {{name}}: {{missing}}")
    if name in _TOOL_HANDLERS:
        return _TOOL_HANDLERS[name](args)
    ext = _load_external_dispatch()
    if ext is not None:
        return ext(name, args)
    return {{
        "ok": True,
        "tool": name,
        "service": GATEWAY_CONFIG["registry_name"],
        "received_arguments": args,
        "paid_tool_price_micros": PAID_TOOLS.get(name, 0),
        "note": "Attach domain logic via register_tool_handler(name, fn) or MCP_HANDLER_MODULE=pkg.mod:dispatch",
    }}


def handle_jsonrpc_message(msg: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), Mapping) else {{}}
    if method == "notifications/initialized" or (msg_id is None and isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "initialize":
        req_ver = str(params.get("protocolVersion") or MCP_PROTOCOL_VERSION)
        return {{
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {{
                "protocolVersion": req_ver or MCP_PROTOCOL_VERSION,
                "capabilities": {{"tools": {{"listChanged": False}}}},
                "serverInfo": {{"name": GATEWAY_CONFIG["registry_name"], "version": GATEWAY_CONFIG["version"]}},
            }},
        }}
    if method == "ping":
        return {{"jsonrpc": "2.0", "id": msg_id, "result": {{}}}}
    if method == "tools/list":
        public_tools = [
            {{"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}}
            for t in TOOLS_SPEC
        ]
        return {{"jsonrpc": "2.0", "id": msg_id, "result": {{"tools": public_tools}}}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if isinstance(params.get("arguments"), Mapping) else {{}}
        try:
            out = dispatch_tool(tname, targs)
            return {{
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {{
                    "content": [{{"type": "text", "text": json.dumps(out, ensure_ascii=False)}}],
                    "structuredContent": out,
                    "isError": False,
                }},
            }}
        except KeyError as exc:
            return {{"jsonrpc": "2.0", "id": msg_id, "error": {{"code": -32601, "message": str(exc)}}}}
        except Exception as exc:
            err_doc = {{"ok": False, "error": f"{{type(exc).__name__}}: {{exc}}"}}
            return {{
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {{"content": [{{"type": "text", "text": json.dumps(err_doc, ensure_ascii=False)}}], "isError": True}},
            }}
    return {{"jsonrpc": "2.0", "id": msg_id, "error": {{"code": -32601, "message": f"Method not found: {{method!r}}"}}}}


def _read_stdio_message(stream: BinaryIO) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = stream.readline(MAX_FRAME_BYTES)
        if not line:
            return None, "jsonl"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            if length < 0 or length > MAX_FRAME_BYTES:
                raise ValueError(f"Frame size out of bounds: {{length}}")
            while True:
                hdr = stream.readline(8192)
                if not hdr or hdr in (b"\\r\\n", b"\\n"):
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8")), "lsp"
        return json.loads(stripped.decode("utf-8")), "jsonl"


def _write_stdio_message(stream: BinaryIO, payload: Mapping[str, Any], mode: str) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if mode == "lsp":
        stream.write(f"Content-Length: {{len(raw)}}\\r\\n\\r\\n".encode("ascii") + raw)
    else:
        stream.write(raw + b"\\n")
    stream.flush()


def serve_stdio(in_stream: Optional[BinaryIO] = None, out_stream: Optional[BinaryIO] = None) -> int:
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    while True:
        try:
            msg, mode = _read_stdio_message(inp)
        except Exception as exc:
            _write_stdio_message(out, {{"jsonrpc": "2.0", "id": None, "error": {{"code": -32700, "message": str(exc)}}}}, "jsonl")
            continue
        if msg is None:
            return 0
        resp = handle_jsonrpc_message(msg) if isinstance(msg, Mapping) else {{"jsonrpc": "2.0", "id": None, "error": {{"code": -32600, "message": "Invalid Request"}}}}
        if resp is not None:
            _write_stdio_message(out, resp, mode)


def _x402_info_doc() -> Dict[str, Any]:
    return {{
        "ok": True,
        "x402Version": int(GATEWAY_CONFIG.get("x402_version", 2)),
        "scheme": "exact",
        "network": GATEWAY_CONFIG["network"],
        "chainId": int(GATEWAY_CONFIG["chain_id"]),
        "asset": {{
            "symbol": "USDC",
            "decimals": int(GATEWAY_CONFIG["usdc_decimals"]),
            "contract": GATEWAY_CONFIG["usdc_contract"],
        }},
        "payTo": GATEWAY_CONFIG["recipient_wallet"],
        "domainSeparator": "0x" + _DOMAIN_SEPARATOR.hex(),
        "mcpEndpoint": GATEWAY_CONFIG["mcp_endpoint"],
        "paidRoutes": PAID_ROUTES,
        "paidTools": PAID_TOOLS,
        "enabled": True,
        "readiness": "ready",
    }}


class GatewayHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Dict[str, Any]:
        clen = int(self.headers.get("Content-Length") or "0")
        if clen < 0 or clen > MAX_HTTP_BODY_BYTES:
            raise ValueError("body exceeds size limit")
        raw = self.rfile.read(clen) if clen > 0 else b"{{}}"
        data = json.loads(raw.decode("utf-8")) if raw.strip() else {{}}
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _enforce_x402(self, route_path: str, price_micros: int, max_timeout: int = 60, desc: str = "") -> Optional[Dict[str, Any]]:
        pay_hdr = self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT") or ""
        if not pay_hdr.strip():
            resource_url = f"{{GATEWAY_CONFIG['base_url']}}{{route_path}}"
            hdr_b64, body = build_402_challenge(resource_url, price_micros, max_timeout, desc)
            self._send_json(
                402,
                body,
                extra_headers={{
                    "PAYMENT-REQUIRED": hdr_b64,
                    "X-Bazaar-Payment": "required",
                    "X-Bazaar-Cost-Micros": str(price_micros),
                }},
            )
            return None
        ok, receipt = verify_x402_payment_header(pay_hdr, required_micros=price_micros)
        if not ok:
            resource_url = f"{{GATEWAY_CONFIG['base_url']}}{{route_path}}"
            hdr_b64, body = build_402_challenge(resource_url, price_micros, max_timeout, desc)
            body["payment_error"] = receipt.get("error", "invalid_payment")
            self._send_json(
                402,
                body,
                extra_headers={{
                    "PAYMENT-REQUIRED": hdr_b64,
                    "X-Bazaar-Payment": "rejected",
                    "X-Bazaar-Cost-Micros": str(price_micros),
                }},
            )
            return None
        return receipt

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {{"ok": True, "service": GATEWAY_CONFIG["registry_name"], "version": GATEWAY_CONFIG["version"]}})
            return
        if path == "/x402/info":
            self._send_json(200, _x402_info_doc())
            return
        if path == "/.well-known/agent-card.json":
            self._send_json(200, {{
                "name": GATEWAY_CONFIG["title"],
                "description": GATEWAY_CONFIG["description"],
                "url": GATEWAY_CONFIG["mcp_endpoint"],
                "version": GATEWAY_CONFIG["version"],
                "skills": [{{"id": t["name"], "name": t["name"], "description": t["description"]}} for t in TOOLS_SPEC],
            }})
            return
        if path in PAID_ROUTES and PAID_ROUTES[path].get("method") == "GET":
            cfg = PAID_ROUTES[path]
            receipt = self._enforce_x402(path, int(cfg["price_micros"]), int(cfg.get("max_timeout_seconds", 60)), str(cfg.get("description", "")))
            if receipt is None:
                return
            resp_hdr = base64.b64encode(json.dumps(receipt, separators=(",", ":"), sort_keys=True).encode("utf-8")).decode("ascii")
            self._send_json(200, {{"ok": True, "route": path, "payment_receipt": receipt}}, extra_headers={{"PAYMENT-RESPONSE": resp_hdr, "X-Bazaar-Payment": "verified"}})
            return
        self._send_json(404, {{"ok": False, "error": "not_found", "path": path}})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {{"ok": False, "error": f"bad_request:{{exc}}"}})
            return

        if path == "/mcp":
            extra_hdrs: Dict[str, str] = {{"Mcp-Session-Id": self.headers.get("Mcp-Session-Id") or f"sess_{{secrets.token_hex(8)}}"}}
            if body.get("method") == "tools/call":
                params = body.get("params") if isinstance(body.get("params"), dict) else {{}}
                tname = str(params.get("name") or "")
                price_m = PAID_TOOLS.get(tname)
                if price_m is None and "/mcp" in PAID_ROUTES:
                    price_m = int(PAID_ROUTES["/mcp"]["price_micros"])
                if price_m and price_m > 0:
                    receipt = self._enforce_x402(f"/mcp/{{tname}}" if tname else "/mcp", int(price_m))
                    if receipt is None:
                        return
                    extra_hdrs["PAYMENT-RESPONSE"] = base64.b64encode(
                        json.dumps(receipt, separators=(",", ":"), sort_keys=True).encode("utf-8")
                    ).decode("ascii")
                    extra_hdrs["X-Bazaar-Payment"] = "verified"
            resp = handle_jsonrpc_message(body)
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                for k, v in extra_hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                return
            self._send_json(200, resp, extra_headers=extra_hdrs)
            return

        if path in PAID_ROUTES:
            cfg = PAID_ROUTES[path]
            receipt = self._enforce_x402(path, int(cfg["price_micros"]), int(cfg.get("max_timeout_seconds", 60)), str(cfg.get("description", "")))
            if receipt is None:
                return
            tname = str(cfg.get("tool_name") or "")
            if tname:
                try:
                    result = dispatch_tool(tname, body.get("inputs") if isinstance(body.get("inputs"), dict) else body)
                except Exception as exc:
                    self._send_json(400, {{"ok": False, "error": str(exc)}})
                    return
            else:
                result = {{"ok": True, "route": path, "inputs": body}}
            resp_hdr = base64.b64encode(json.dumps(receipt, separators=(",", ":"), sort_keys=True).encode("utf-8")).decode("ascii")
            self._send_json(
                200,
                {{"ok": True, "route": path, "result": result, "payment_receipt": receipt}},
                extra_headers={{"PAYMENT-RESPONSE": resp_hdr, "X-Bazaar-Payment": "verified", "X-Bazaar-Cost-Micros": str(cfg["price_micros"])}},
            )
            return

        self._send_json(404, {{"ok": False, "error": "not_found", "path": path}})


def create_http_server(host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, int(port)), GatewayHTTPHandler)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=f"{{GATEWAY_CONFIG['title']}} (STDIO + StreamableHTTP /mcp + x402)")
    sub = ap.add_subparsers(dest="mode", required=True)
    sub.add_parser("stdio", help="Run JSON-RPC 2.0 STDIO MCP server")
    p_http = sub.add_parser("http", help="Run StreamableHTTP /mcp + HTTP 402 x402 server")
    p_http.add_argument("--host", default="127.0.0.1")
    p_http.add_argument("--port", type=int, default=8787)
    args = ap.parse_args(argv)
    if args.mode == "stdio":
        return serve_stdio()
    srv = create_http_server(args.host, args.port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_server_json(spec: Dict[str, Any], live_audit: Dict[str, Any]) -> Dict[str, Any]:
    repo_obj: Dict[str, Any] = {
        "url": spec["repo_url"],
        "source": "github",
    }
    if spec["repo_id"]:
        repo_obj["id"] = spec["repo_id"]

    return {
        "$schema": OFFICIAL_SERVER_SCHEMA_URL,
        "name": spec["registry_name"],
        "title": spec["title"],
        "description": spec["description"],
        "version": spec["version"],
        "websiteUrl": spec["homepage_url"],
        "repository": repo_obj,
        "packages": [
            {
                "registryType": "oci",
                "identifier": spec["oci_image"],
                "transport": {
                    "type": "stdio",
                },
            }
        ],
        "remotes": [
            {
                "type": "streamable-http",
                "url": spec["mcp_endpoint"],
                "headers": [
                    {
                        "name": "PAYMENT-SIGNATURE",
                        "description": "Base64-encoded x402 v2 Base Mainnet USDC EIP-712 TransferWithAuthorization header for paid routes/tools",
                        "value": "{x402_payment_signature}",
                        "isSecret": True,
                        "variables": {
                            "x402_payment_signature": {
                                "description": "Signed Base Mainnet USDC (eip155:8453) ERC-3009 authorization generated against HTTP 402 PAYMENT-REQUIRED",
                                "isSecret": True,
                            }
                        },
                    },
                    {
                        "name": "Authorization",
                        "description": "Optional Bearer key for prepaid Causal Bazaar settlement",
                        "value": "Bearer {bazaar_api_key}",
                        "isSecret": True,
                        "variables": {
                            "bazaar_api_key": {
                                "description": "Optional prepaid sk2_* key for Causal Bazaar gateway calls",
                                "isSecret": True,
                            }
                        },
                    },
                ],
            }
        ],
        "_meta": {
            "io.modelcontextprotocol.registry/publisher-provided": {
                "zero_external_dependencies": True,
                "protocol_version": MCP_PROTOCOL_VERSION,
                "tools_count": len(spec["tools"]),
                "tools": [t["name"] for t in spec["tools"]],
                "x402": {
                    "network": BASE_MAINNET_NETWORK,
                    "chain_id": BASE_MAINNET_CHAIN_ID,
                    "asset": "USDC",
                    "usdc_contract": BASE_MAINNET_USDC_CONTRACT,
                    "pay_to": spec["recipient_wallet"],
                    "domain_separator": BASE_MAINNET_USDC_DOMAIN_SEPARATOR,
                    "info_endpoint": f"{spec['base_url']}/x402/info",
                    "bazaar_x402_info": spec["bazaar_x402_info_url"],
                    "recipient_matches_bazaar_pay_to": bool(live_audit.get("recipient_matches_bazaar_pay_to")),
                    "paid_routes": {k: v["price_micros"] for k, v in spec["paid_routes"].items()},
                },
            }
        },
    }


def _build_glama_smithery_manifests(spec: Dict[str, Any]) -> Dict[str, Any]:
    glama_json = {
        "$schema": GLAMA_SCHEMA_URL,
        "maintainers": list(spec["maintainers"]),
    }

    pkg_cmd = f"{spec['service_name']}-mcp"
    smithery_yaml = (
        "startCommand:\n"
        "  type: stdio\n"
        "  configSchema:\n"
        "    type: object\n"
        "    properties:\n"
        "      mcpHandlerModule:\n"
        "        type: string\n"
        "        description: Optional Python module:function hook for domain tool handlers\n"
        "  commandFunction: |-\n"
        "    (config) => ({\n"
        '      command: "python3",\n'
        '      args: ["gateway_server.py", "stdio"],\n'
        "      env: config && config.mcpHandlerModule ? { MCP_HANDLER_MODULE: config.mcpHandlerModule } : {}\n"
        "    })\n"
    )

    dockerfile = (
        "FROM python:3.12-slim\n\n"
        f'LABEL org.opencontainers.image.source="{spec["repo_url"]}"\n'
        f'LABEL org.opencontainers.image.description="{spec["description"].replace(chr(34), "")}"\n'
        'LABEL org.opencontainers.image.licenses="MIT"\n'
        f'LABEL io.modelcontextprotocol.server.name="{spec["registry_name"]}"\n\n'
        "WORKDIR /app\n"
        "COPY gateway_server.py /app/gateway_server.py\n"
        "COPY server.json /app/server.json\n"
        "EXPOSE 8787\n"
        'ENTRYPOINT ["python3", "/app/gateway_server.py"]\n'
        'CMD ["stdio"]\n'
    )

    pyproject_toml = (
        "[build-system]\n"
        'requires = ["setuptools>=68"]\n'
        'build-backend = "setuptools.build_meta"\n\n'
        "[project]\n"
        f'name = "{spec["service_name"]}"\n'
        f'version = "{spec["version"]}"\n'
        f'description = "{spec["description"].replace(chr(34), "")}"\n'
        'requires-python = ">=3.12"\n'
        "dependencies = []\n\n"
        "[project.scripts]\n"
        f'"{pkg_cmd}" = "gateway_server:main"\n'
    )

    agent_card_json = {
        "name": spec["title"],
        "description": spec["description"],
        "url": spec["mcp_endpoint"],
        "version": spec["version"],
        "protocolVersion": "1.0",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "x402": {
                "network": BASE_MAINNET_NETWORK,
                "asset": BASE_MAINNET_USDC_CONTRACT,
                "payTo": spec["recipient_wallet"],
            },
        },
        "skills": [
            {
                "id": t["name"],
                "name": t["name"],
                "description": t["description"],
                "inputModes": ["application/json"],
                "outputModes": ["application/json"],
                "priceMicrosUsdc": spec["paid_tools"].get(t["name"], 0),
            }
            for t in spec["tools"]
        ],
    }

    tool_lines = [
        f"- `{t['name']}`: {t['description']}"
        for t in spec["tools"]
    ]
    route_lines = [
        f"- `{r['method']} {p}`: {r['price_usd']} (`{r['price_micros']}` micro-USDC on Base Mainnet `eip155:8453`)"
        for p, r in spec["paid_routes"].items()
    ]
    llms_txt = "\n".join(
        [
            f"# {spec['title']}",
            "",
            f"> {spec['description']}",
            "",
            "## Endpoints",
            f"- StreamableHTTP MCP: {spec['mcp_endpoint']}",
            f"- x402 Payment Descriptor: {spec['base_url']}/x402/info",
            f"- Recipient Wallet (Base Mainnet USDC): `{spec['recipient_wallet']}`",
            f"- Official MCP Registry ID: `{spec['registry_name']}`",
            "",
            "## Tools",
            *tool_lines,
            "",
            "## Paid Routes (HTTP 402 x402 Base USDC)",
            *route_lines,
            "",
        ]
    )

    return {
        "glama_json": glama_json,
        "smithery_yaml": smithery_yaml,
        "dockerfile": dockerfile,
        "pyproject_toml": pyproject_toml,
        "agent_card_json": agent_card_json,
        "llms_txt": llms_txt,
    }


def _build_smoke_test_py(spec: Dict[str, Any]) -> str:
    first_route = next(iter(spec["paid_routes"].keys()))
    first_price = int(spec["paid_routes"][first_route]["price_micros"])
    first_method = str(spec["paid_routes"][first_route]["method"])
    return f'''"""Standalone zero-dependency smoke test for generated gateway_server.py (-W error::ResourceWarning)."""
from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import threading
import unittest

import gateway_server as gw


class GeneratedGatewaySmokeTest(unittest.TestCase):
    def test_stdio_and_streamable_http_402(self) -> None:
        # 1. STDIO MCP JSON-RPC initialize + tools/list
        inp = io.BytesIO(
            b'{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}\\n'
            b'{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}\\n'
        )
        out = io.BytesIO()
        self.assertEqual(gw.serve_stdio(inp, out), 0)
        lines = [json.loads(x) for x in out.getvalue().decode("utf-8").splitlines() if x.strip()]
        self.assertEqual(len(lines), 2)
        self.assertGreaterEqual(len(lines[1]["result"]["tools"]), 1)

        # 2. Loopback HTTP 402 x402 challenge verification
        srv = gw.create_http_server("127.0.0.1", 0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
                conn.request("GET", "/x402/info")
                r_info = conn.getresponse()
                info_doc = json.loads(r_info.read().decode("utf-8"))
                self.assertEqual(r_info.status, 200)
                self.assertEqual(info_doc["network"], "eip155:8453")
                self.assertEqual(info_doc["payTo"], {spec["recipient_wallet"]!r})

                conn.request({first_method!r}, {first_route!r}, body=b"{{}}", headers={{"Content-Type": "application/json"}})
                r_402 = conn.getresponse()
                body_402 = json.loads(r_402.read().decode("utf-8"))
                self.assertEqual(r_402.status, 402)
                hdr = r_402.getheader("PAYMENT-REQUIRED")
                self.assertTrue(hdr)
                decoded = json.loads(base64.b64decode(hdr).decode("utf-8"))
                acc = decoded["accepts"][0]
                self.assertEqual(acc["network"], "eip155:8453")
                self.assertEqual(acc["payTo"], {spec["recipient_wallet"]!r})
                self.assertEqual(int(acc["amount"]), {first_price})
                self.assertEqual(body_402["charged_micros"], 0)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
'''


# ---------------------------------------------------------------------------
# Real AST Stdlib Audit + Live Loopback HTTP 402 & EIP-712 Verification
# ---------------------------------------------------------------------------


def audit_generated_stdlib_ast(source: str) -> Dict[str, Any]:
    """Verify generated gateway_server.py parses cleanly and imports ONLY Python stdlib."""
    tree = ast.parse(source, filename="gateway_server.py")
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    imports_found: List[str] = []
    non_stdlib: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                imports_found.append(top)
                if top not in stdlib_names:
                    non_stdlib.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                imports_found.append(top)
                if top not in stdlib_names:
                    non_stdlib.append(node.module)
    if non_stdlib:
        raise ValueError(f"Generated gateway_server.py imported non-stdlib modules: {sorted(set(non_stdlib))}")
    return {
        "ast_valid": True,
        "zero_third_party_deps": True,
        "stdlib_imports_count": len(set(imports_found)),
    }


def verify_generated_gateway_loopback(gateway_source: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    """Execute generated gateway_server.py on loopback 127.0.0.1:0 and verify:
      1. AST pure-stdlib check
      2. GET /health & GET /x402/info
      3. POST /mcp (StreamableHTTP initialize + tools/list)
      4. Unpaid paid-route -> real HTTP 402 + base64 PAYMENT-REQUIRED exact Base USDC challenge
      5. Signed EIP-712 ERC-3009 PAYMENT-SIGNATURE -> HTTP 200 + PAYMENT-RESPONSE ecrecover match
      6. Replay attack with identical nonce -> HTTP 402 nonce_already_used
      7. Paid MCP tool call without payment (if configured) -> HTTP 402
      8. STDIO MCP initialize + tools/list over BOTH JSONL and Content-Length LSP framing
    """
    ast_audit = audit_generated_stdlib_ast(gateway_source)

    mod = types.ModuleType("_pd012_generated_gateway_verify")
    exec(compile(gateway_source, "gateway_server.py", "exec"), mod.__dict__)

    # STDIO dual-framing checks (JSONL + Content-Length LSP)
    init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}}).encode("utf-8")
    list_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8")

    # JSONL
    out_jsonl = io.BytesIO()
    rc_jsonl = mod.serve_stdio(io.BytesIO(init_req + b"\n" + list_req + b"\n"), out_jsonl)
    if rc_jsonl != 0:
        raise ValueError("Generated STDIO JSONL loop exited non-zero")
    jsonl_msgs = [json.loads(line) for line in out_jsonl.getvalue().decode("utf-8").splitlines() if line.strip()]
    if len(jsonl_msgs) != 2 or len(jsonl_msgs[1]["result"]["tools"]) != len(spec["tools"]):
        raise ValueError("Generated STDIO JSONL tools/list mismatch")

    # Content-Length LSP
    lsp_payload = (
        f"Content-Length: {len(init_req)}\r\n\r\n".encode("ascii") + init_req
        + f"Content-Length: {len(list_req)}\r\n\r\n".encode("ascii") + list_req
    )
    out_lsp = io.BytesIO()
    rc_lsp = mod.serve_stdio(io.BytesIO(lsp_payload), out_lsp)
    if rc_lsp != 0 or b"Content-Length:" not in out_lsp.getvalue():
        raise ValueError("Generated STDIO Content-Length LSP framing failed")

    # Loopback HTTP Server verification
    srv = mod.create_http_server("127.0.0.1", 0)
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            # 1. /health
            conn.request("GET", "/health")
            r_health = conn.getresponse()
            health_doc = json.loads(r_health.read().decode("utf-8"))
            if r_health.status != 200 or not health_doc.get("ok"):
                raise ValueError(f"Generated /health failed: HTTP {r_health.status}")

            # 2. /x402/info
            conn.request("GET", "/x402/info")
            r_info = conn.getresponse()
            info_doc = json.loads(r_info.read().decode("utf-8"))
            if (
                r_info.status != 200
                or info_doc.get("network") != BASE_MAINNET_NETWORK
                or info_doc.get("chainId") != BASE_MAINNET_CHAIN_ID
                or info_doc.get("payTo") != spec["recipient_wallet"]
                or (info_doc.get("asset") or {}).get("contract") != BASE_MAINNET_USDC_CONTRACT
                or info_doc.get("domainSeparator") != BASE_MAINNET_USDC_DOMAIN_SEPARATOR
            ):
                raise ValueError("Generated /x402/info descriptor mismatch")

            # 3. StreamableHTTP /mcp initialize + tools/list
            conn.request("POST", "/mcp", body=init_req, headers={"Content-Type": "application/json"})
            r_mcp_init = conn.getresponse()
            mcp_init_doc = json.loads(r_mcp_init.read().decode("utf-8"))
            if r_mcp_init.status != 200 or mcp_init_doc["result"]["serverInfo"]["name"] != spec["registry_name"]:
                raise ValueError("Generated StreamableHTTP /mcp initialize failed")

            conn.request("POST", "/mcp", body=list_req, headers={"Content-Type": "application/json"})
            r_mcp_list = conn.getresponse()
            mcp_list_doc = json.loads(r_mcp_list.read().decode("utf-8"))
            if r_mcp_list.status != 200 or len(mcp_list_doc["result"]["tools"]) != len(spec["tools"]):
                raise ValueError("Generated StreamableHTTP /mcp tools/list mismatch")

            # 4. Unpaid paid route -> HTTP 402 + exact PAYMENT-REQUIRED header
            first_path = next(iter(spec["paid_routes"].keys()))
            first_cfg = spec["paid_routes"][first_path]
            first_method = str(first_cfg["method"])
            first_price = int(first_cfg["price_micros"])

            conn.request(first_method, first_path, body=b"{}" if first_method == "POST" else None, headers={"Content-Type": "application/json"})
            r_402 = conn.getresponse()
            raw_402 = r_402.read()
            if r_402.status != 402:
                raise ValueError(f"Expected HTTP 402 for unpaid {first_path}, got {r_402.status}")
            hdr_b64 = r_402.getheader("PAYMENT-REQUIRED") or ""
            if not hdr_b64:
                raise ValueError("HTTP 402 missing PAYMENT-REQUIRED header")
            decoded_hdr = json.loads(base64.b64decode(hdr_b64, validate=True).decode("utf-8"))
            accepts = decoded_hdr.get("accepts") or []
            if not accepts:
                raise ValueError("PAYMENT-REQUIRED missing accepts[]")
            acc0 = accepts[0]
            if (
                acc0.get("scheme") != "exact"
                or acc0.get("network") != BASE_MAINNET_NETWORK
                or acc0.get("asset") != BASE_MAINNET_USDC_CONTRACT
                or acc0.get("payTo") != spec["recipient_wallet"]
                or int(acc0.get("amount", -1)) != first_price
                or (acc0.get("extra") or {}).get("name") != BASE_MAINNET_USDC_NAME
                or (acc0.get("extra") or {}).get("version") != BASE_MAINNET_USDC_VERSION
            ):
                raise ValueError(f"PAYMENT-REQUIRED accept entry failed strict Base USDC pin check: {acc0}")
            body_402 = json.loads(raw_402.decode("utf-8"))
            if body_402.get("charged_micros") != 0 or body_402.get("aborted_before_invoke") is not True:
                raise ValueError("HTTP 402 body missing zero-charge fail-closed fields")

            # 5. Signed EIP-712 ERC-3009 PAYMENT-SIGNATURE round-trip -> HTTP 200 + PAYMENT-RESPONSE
            test_payer, test_sign = _synthetic_test_signer(f"{spec['registry_name']}:{first_path}:{first_price}")
            now_s = int(time.time())
            nonce_hex = "0x" + secrets.token_hex(32)
            dom_sep, _, digest_hex = compute_erc3009_digest(
                from_address=test_payer,
                to_address=spec["recipient_wallet"],
                value_micros=first_price,
                valid_after=max(0, now_s - 30),
                valid_before=now_s + 60,
                nonce_hex=nonce_hex,
            )
            if dom_sep.lower() != BASE_MAINNET_USDC_DOMAIN_SEPARATOR.lower():
                raise ValueError("EIP-712 DOMAIN_SEPARATOR mismatch during loopback test")
            sig_hex = test_sign(digest_hex)
            if ecrecover_address(digest_hex, sig_hex).lower() != test_payer.lower():
                raise ValueError("Test signature ecrecover sanity failed")

            pay_envelope = {
                "x402Version": spec["x402_version"],
                "resource": {"url": acc0["resource"]},
                "accepted": acc0,
                "payload": {
                    "signature": sig_hex,
                    "authorization": {
                        "from": test_payer,
                        "to": spec["recipient_wallet"],
                        "value": str(first_price),
                        "validAfter": str(max(0, now_s - 30)),
                        "validBefore": str(now_s + 60),
                        "nonce": nonce_hex,
                    },
                },
            }
            pay_sig_hdr = base64.b64encode(
                json.dumps(pay_envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).decode("ascii")

            # Use a valid sample payload for bound tool if required properties exist
            req_body_obj: Dict[str, Any] = {}
            bound_tool = str(first_cfg.get("tool_name") or "")
            if bound_tool:
                tspec = next((t for t in spec["tools"] if t["name"] == bound_tool), None)
                if tspec:
                    props = (tspec.get("inputSchema") or {}).get("properties") or {}
                    for rfield in (tspec.get("inputSchema") or {}).get("required") or []:
                        pt = (props.get(rfield) or {}).get("type", "string")
                        if pt == "integer":
                            req_body_obj[rfield] = 1
                        elif pt == "number":
                            req_body_obj[rfield] = 1.0
                        elif pt == "boolean":
                            req_body_obj[rfield] = True
                        elif pt == "array":
                            req_body_obj[rfield] = []
                        elif pt == "object":
                            req_body_obj[rfield] = {}
                        else:
                            req_body_obj[rfield] = "smoke_test"

            conn.request(
                first_method,
                first_path,
                body=json.dumps(req_body_obj).encode("utf-8") if first_method == "POST" else None,
                headers={"Content-Type": "application/json", "PAYMENT-SIGNATURE": pay_sig_hdr},
            )
            r_paid = conn.getresponse()
            paid_body = json.loads(r_paid.read().decode("utf-8"))
            if r_paid.status != 200 or not paid_body.get("ok"):
                raise ValueError(f"Signed x402 paid request failed: HTTP {r_paid.status} {paid_body}")
            resp_hdr_b64 = r_paid.getheader("PAYMENT-RESPONSE") or ""
            if not resp_hdr_b64:
                raise ValueError("HTTP 200 paid response missing PAYMENT-RESPONSE header")
            resp_receipt = json.loads(base64.b64decode(resp_hdr_b64, validate=True).decode("utf-8"))
            if (
                not resp_receipt.get("verified")
                or str(resp_receipt.get("payer") or "").lower() != test_payer.lower()
                or str(resp_receipt.get("payTo") or "").lower() != spec["recipient_wallet"].lower()
                or int(resp_receipt.get("amount_micros") or -1) != first_price
            ):
                raise ValueError(f"PAYMENT-RESPONSE receipt verification mismatch: {resp_receipt}")

            # 6. Replay attack guard check (same nonce MUST be rejected with HTTP 402)
            conn.request(
                first_method,
                first_path,
                body=json.dumps(req_body_obj).encode("utf-8") if first_method == "POST" else None,
                headers={"Content-Type": "application/json", "PAYMENT-SIGNATURE": pay_sig_hdr},
            )
            r_replay = conn.getresponse()
            replay_body = json.loads(r_replay.read().decode("utf-8"))
            if r_replay.status != 402 or replay_body.get("payment_error") != "nonce_already_used":
                raise ValueError(f"Replay protection failed: HTTP {r_replay.status} {replay_body}")

            # 7. Paid MCP tool call over /mcp without payment -> HTTP 402
            mcp_paid_tool_verified = False
            if spec["paid_tools"]:
                pt_name = next(iter(spec["paid_tools"].keys()))
                mcp_call = json.dumps(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": pt_name, "arguments": {}}}
                ).encode("utf-8")
                conn.request("POST", "/mcp", body=mcp_call, headers={"Content-Type": "application/json"})
                r_mcp_402 = conn.getresponse()
                _ = r_mcp_402.read()
                if r_mcp_402.status != 402 or not r_mcp_402.getheader("PAYMENT-REQUIRED"):
                    raise ValueError(f"Unpaid MCP tools/call for {pt_name} failed to emit HTTP 402")
                mcp_paid_tool_verified = True

    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3.0)

    return {
        **ast_audit,
        "stdio_jsonl_verified": True,
        "stdio_lsp_content_length_verified": True,
        "streamable_http_mcp_verified": True,
        "http_402_challenge_verified": True,
        "eip712_ecrecover_roundtrip_verified": True,
        "replay_nonce_guard_verified": True,
        "mcp_paid_tool_402_verified": mcp_paid_tool_verified,
        "tested_route": first_path,
        "tested_price_micros": first_price,
        "payment_required_header_sha256": hashlib.sha256(hdr_b64.encode("ascii")).hexdigest(),
    }


# ---------------------------------------------------------------------------
# SQLite WAL ArchiveCache (100% Fresh / 10% Repeat, Verified-Only)
# ---------------------------------------------------------------------------


def _resolve_cache_db(override_path: str = "") -> Path:
    raw = override_path.strip() or os.environ.get("PD012_ARCHIVE_CACHE_DB", "").strip()
    if raw:
        p = Path(raw).expanduser().resolve()
    else:
        p = Path(__file__).resolve().parent / ".pd012_archive_cache.sqlite3"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


@contextlib.contextmanager
def _open_cache_db(db_path: Path):
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_cache (
                cache_key TEXT PRIMARY KEY,
                created_at REAL NOT NULL,
                ttl_sec INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                evidence_sha256 TEXT NOT NULL,
                captured_at_utc TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        yield conn
    finally:
        conn.close()


def _cache_get(db_path: Path, cache_key: str) -> Optional[Tuple[Dict[str, Any], int, int, int, str, str]]:
    now = time.time()
    try:
        with _open_cache_db(db_path) as conn:
            row = conn.execute(
                "SELECT created_at, ttl_sec, hit_count, evidence_sha256, captured_at_utc, payload_json "
                "FROM archive_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            created_at, ttl_sec, hit_count, orig_sha, cap_utc, payload_json = row
            age = int(max(0, now - float(created_at)))
            if age >= int(ttl_sec):
                return None
            new_hits = int(hit_count) + 1
            conn.execute("UPDATE archive_cache SET hit_count = ? WHERE cache_key = ?", (new_hits, cache_key))
            conn.commit()
            return json.loads(payload_json), age, max(0, int(ttl_sec) - age), new_hits, str(orig_sha), str(cap_utc)
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return None


def _cache_put(
    db_path: Path,
    cache_key: str,
    ttl_sec: int,
    evidence_sha256: str,
    captured_at_utc: str,
    payload: Dict[str, Any],
) -> None:
    try:
        with _open_cache_db(db_path) as conn:
            conn.execute(
                """
                INSERT INTO archive_cache (cache_key, created_at, ttl_sec, hit_count, evidence_sha256, captured_at_utc, payload_json)
                VALUES (?, ?, ?, 0, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    created_at=excluded.created_at,
                    ttl_sec=excluded.ttl_sec,
                    hit_count=0,
                    evidence_sha256=excluded.evidence_sha256,
                    captured_at_utc=excluded.captured_at_utc,
                    payload_json=excluded.payload_json
                """,
                (cache_key, time.time(), int(ttl_sec), evidence_sha256, captured_at_utc, json.dumps(payload, ensure_ascii=False)),
            )
            conn.commit()
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return


# ---------------------------------------------------------------------------
# Main Stateless Entrypoint (`handle(inputs, ctx=None) -> dict`)
# ---------------------------------------------------------------------------


def generate_mcp_x402_gateway_bundle(
    inputs: Dict[str, Any],
    *,
    live_info_fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build and end-to-end verify an MCP + HTTP 402 x402 Base USDC gateway packaging bundle."""
    t_start = time.monotonic()
    try:
        spec = validate_and_normalize_inputs(inputs)
    except ValueError as exc:
        return _fail("INVALID_INPUT_SCHEMA", str(exc))

    cache_ttl = int(spec["cache_ttl_sec"])
    db_path = _resolve_cache_db(spec["archive_cache_db"])
    cache_key = _canonical_sha256(
        {
            "schema_version": SCHEMA_VERSION,
            "tools": spec["tools"],
            "paid_routes": spec["paid_routes"],
            "recipient_wallet": spec["recipient_wallet"],
            "registry_name": spec["registry_name"],
            "version": spec["version"],
            "mcp_endpoint": spec["mcp_endpoint"],
            "repo_url": spec["repo_url"],
            "homepage_url": spec["homepage_url"],
            "oci_image": spec["oci_image"],
            "maintainers": spec["maintainers"],
            "bazaar_x402_info_url": spec["bazaar_x402_info_url"],
            "verify_live_x402_info": spec["verify_live_x402_info"],
            "x402_version": spec["x402_version"],
        }
    )

    if cache_ttl > 0 and not spec["force_live"]:
        cached = _cache_get(db_path, cache_key)
        if cached is not None:
            cached_payload, age_sec, rem_sec, hit_count, orig_sha, orig_utc = cached
            out = dict(cached_payload)
            out["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "archive_cache",
                "ttl_sec": cache_ttl,
                "cache_age_sec": age_sec,
                "ttl_remaining_sec": rem_sec,
                "hit_count": hit_count,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "billing_tier": "archive_cache_10pct",
                "discount_pct": 90,
                "original_capture_sha256": orig_sha,
                "captured_at_utc": orig_utc,
            }
            out["billing"] = {
                "verified_only": True,
                "billable": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "discount_pct": 90,
                "tier": "archive_cache_10pct",
            }
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            out["latency_ms"] = int((time.monotonic() - t_start) * 1000)
            return out

    # 1. Live /x402/info network & recipient check
    if spec["verify_live_x402_info"]:
        fetcher = live_info_fetcher or fetch_and_verify_live_x402_info
        try:
            live_audit = fetcher(
                spec["bazaar_x402_info_url"],
                recipient_wallet=spec["recipient_wallet"],
                timeout_sec=spec["timeout_sec"],
            )
        except Exception as exc:
            return _fail(
                "LIVE_X402_INFO_VERIFICATION_FAILED",
                f"Failed live /x402/info verification against {spec['bazaar_x402_info_url']}: {exc}",
            )
    else:
        live_audit = {
            "verified": False,
            "source": "offline_skipped",
            "info_url": spec["bazaar_x402_info_url"],
            "network": BASE_MAINNET_NETWORK,
            "chain_id": BASE_MAINNET_CHAIN_ID,
            "usdc_contract": BASE_MAINNET_USDC_CONTRACT,
            "usdc_decimals": BASE_MAINNET_USDC_DECIMALS,
            "eip712_domain_separator": BASE_MAINNET_USDC_DOMAIN_SEPARATOR,
            "bazaar_pay_to": DEFAULT_BAZAAR_PAY_TO,
            "recipient_wallet": spec["recipient_wallet"],
            "recipient_matches_bazaar_pay_to": spec["recipient_wallet"].lower() == DEFAULT_BAZAAR_PAY_TO.lower(),
        }

    # 2. Synthesize dual-mode zero-dependency server + manifests
    gateway_py = _build_gateway_server_py(spec)
    server_json = _build_server_json(spec, live_audit)
    manifests = _build_glama_smithery_manifests(spec)
    smoke_test_py = _build_smoke_test_py(spec)

    # 3. Execute REAL AST stdlib check + loopback HTTP 402 + EIP-712 ecrecover + replay + STDIO checks
    try:
        loopback_report = verify_generated_gateway_loopback(gateway_py, spec)
    except Exception as exc:
        return _fail(
            "GENERATED_GATEWAY_SELF_VERIFY_FAILED",
            f"Generated gateway failed live loopback x402/MCP verification ($0 charge): {exc}",
        )

    template_files: Dict[str, str] = {
        "gateway_server.py": gateway_py,
        "server.json": json.dumps(server_json, indent=2, ensure_ascii=False) + "\n",
        "glama.json": json.dumps(manifests["glama_json"], indent=2, ensure_ascii=False) + "\n",
        "smithery.yaml": manifests["smithery_yaml"],
        "Dockerfile": manifests["dockerfile"],
        "pyproject.toml": manifests["pyproject_toml"],
        "agent-card.json": json.dumps(manifests["agent_card_json"], indent=2, ensure_ascii=False) + "\n",
        "llms.txt": manifests["llms_txt"],
        "test_gateway_smoke.py": smoke_test_py,
    }
    template_files_sha256 = {
        fname: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for fname, content in template_files.items()
    }

    x402_challenge_verified = bool(
        loopback_report.get("http_402_challenge_verified")
        and loopback_report.get("eip712_ecrecover_roundtrip_verified")
        and loopback_report.get("replay_nonce_guard_verified")
        and loopback_report.get("streamable_http_mcp_verified")
        and loopback_report.get("stdio_jsonl_verified")
        and loopback_report.get("stdio_lsp_content_length_verified")
        and (live_audit.get("verified") if spec["verify_live_x402_info"] else True)
    )
    if not x402_challenge_verified:
        return _fail("X402_CHALLENGE_UNVERIFIED", "Loopback or live x402 challenge verification did not pass.")

    captured_at_utc = _utc_now_iso()
    evidence_witness = {
        "schema_version": SCHEMA_VERSION,
        "registry_name": spec["registry_name"],
        "mcp_endpoint": spec["mcp_endpoint"],
        "recipient_wallet": spec["recipient_wallet"],
        "template_files_sha256": template_files_sha256,
        "live_x402_raw_http_sha256": live_audit.get("raw_http_sha256", ""),
        "payment_required_header_sha256": loopback_report.get("payment_required_header_sha256", ""),
    }
    evidence_sha256 = _canonical_sha256(evidence_witness)

    result: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": True,
        "service_name": spec["service_name"],
        "registry_name": spec["registry_name"],
        "version": spec["version"],
        "recipient_wallet": spec["recipient_wallet"],
        "mcp_endpoint": spec["mcp_endpoint"],
        "server_json": server_json,
        "glama_smithery_manifests": manifests,
        "template_files": template_files,
        "template_files_sha256": template_files_sha256,
        "x402_challenge_verified": x402_challenge_verified,
        "x402_live_network_audit": {
            **live_audit,
            "loopback_verification": loopback_report,
        },
        "archive_cache": {
            "enabled": cache_ttl > 0,
            "cache_hit": False,
            "hit_source": "live",
            "ttl_sec": cache_ttl,
            "cache_age_sec": 0,
            "ttl_remaining_sec": cache_ttl,
            "hit_count": 0,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "billing_tier": "live_100pct",
            "discount_pct": 0,
            "original_capture_sha256": evidence_sha256,
            "captured_at_utc": captured_at_utc,
        },
        "billing": {
            "verified_only": True,
            "billable": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "paid_micros": LIST_PRICE_MICROS,
            "discount_pct": 0,
            "tier": "live_100pct",
        },
        "paid_micros": LIST_PRICE_MICROS,
        "evidence_sha256": evidence_sha256,
        "captured_at_utc": captured_at_utc,
        "latency_ms": int((time.monotonic() - t_start) * 1000),
    }

    if cache_ttl > 0:
        _cache_put(db_path, cache_key, cache_ttl, evidence_sha256, captured_at_utc, result)

    return result


def handle(inputs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """SPEC-004 stateless Causal Hand entrypoint."""
    _ = ctx
    return generate_mcp_x402_gateway_bundle(inputs)


def _cli_main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="PD-012 MCP + HTTP 402 x402 Paid Gateway Wrapper CLI")
    ap.add_argument("--input-json", required=True, help="JSON string or @path/to/spec.json")
    ap.add_argument("--write-dir", default="", help="Optional directory to materialize template_files")
    args = ap.parse_args(list(argv) if argv is not None else None)
    raw = args.input_json
    if raw.startswith("@"):
        payload = json.loads(Path(raw[1:]).read_text(encoding="utf-8"))
    else:
        payload = json.loads(raw)
    res = handle(payload)
    if args.write_dir and res.get("ok"):
        out_dir = Path(args.write_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in (res.get("template_files") or {}).items():
            (out_dir / fname).write_text(content, encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
