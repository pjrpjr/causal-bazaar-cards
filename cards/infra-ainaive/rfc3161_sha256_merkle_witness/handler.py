"""Stateless Causal Hand: RFC 6962 Domain-Separated SHA-256 Merkle Tree & Proof Verifier."""

from __future__ import annotations

import hashlib
import json
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
MAX_RECORDS = 1024


def canonical_bytes(item: Any) -> bytes:
    if isinstance(item, bytes):
        return item
    if isinstance(item, str):
        return item.encode("utf-8")
    return json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_leaf(item: Any) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + canonical_bytes(item)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def build_merkle_tree(records: list[Any]) -> tuple[bytes, list[list[bytes]]]:
    if not records:
        return hashlib.sha256(b"").digest(), []
    level = [hash_leaf(r) for r in records]
    levels: list[list[bytes]] = [level]
    while len(level) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            nxt.append(hash_node(left, right))
        levels.append(nxt)
        level = nxt
    return level[0], levels


def build_inclusion_proof(levels: list[list[bytes]], index: int) -> list[dict[str, str]]:
    if not levels or index < 0 or index >= len(levels[0]):
        raise ValueError("verify_index out of range")
    proof: list[dict[str, str]] = []
    idx = index
    for level in levels[:-1]:
        if idx % 2 == 0:
            sib_idx = idx + 1 if idx + 1 < len(level) else idx
            proof.append({"position": "right", "hash": level[sib_idx].hex()})
        else:
            proof.append({"position": "left", "hash": level[idx - 1].hex()})
        idx //= 2
    return proof


def verify_inclusion_proof(leaf_hash_hex: str, proof: list[dict[str, str]], root_hex: str) -> bool:
    cur = bytes.fromhex(leaf_hash_hex)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["position"] == "left":
            cur = hash_node(sib, cur)
        elif step["position"] == "right":
            cur = hash_node(cur, sib)
        else:
            return False
    return cur.hex() == root_hex


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    records = req.get("records")
    if not isinstance(records, list) or not records:
        return {"ok": False, "outcome": "fail", "error": "MISSING_RECORDS", "detail": "Provide non-empty list 'records'"}
    if len(records) > MAX_RECORDS:
        return {"ok": False, "outcome": "fail", "error": "TOO_MANY_RECORDS", "detail": f"Max {MAX_RECORDS} records"}

    root, levels = build_merkle_tree(records)
    root_hex = root.hex()
    leaf_hashes = [h.hex() for h in levels[0]]
    out: dict[str, Any] = {
        "ok": True,
        "schema_version": "rfc6962_merkle_witness.v1",
        "merkle_root": root_hex,
        "leaf_count": len(records),
        "tree_depth": len(levels),
        "leaf_hashes": leaf_hashes,
        "proof_verified": None,
    }
    if "verify_index" in req and req["verify_index"] is not None:
        try:
            idx = int(req["verify_index"])
            proof = build_inclusion_proof(levels, idx)
            out["verify_index"] = idx
            out["inclusion_proof"] = proof
            out["proof_verified"] = verify_inclusion_proof(leaf_hashes[idx], proof, root_hex)
        except Exception as exc:
            return {"ok": False, "outcome": "fail", "error": "INVALID_VERIFY_INDEX", "detail": str(exc)}
    return out
