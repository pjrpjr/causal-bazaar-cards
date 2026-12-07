"""L0_leaf Supplier Adapter: Pure-stdlib RFC 3161 SHA-256 ASN.1 DER TimeStampReq & FreeTSA Client."""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.request
from typing import Any

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
# DER prefix for RFC 3161 TimeStampReq with SHA-256 OID (2.16.840.1.101.3.4.2.1), certReq=TRUE:
# SEQUENCE { INTEGER 1, MessageImprint { AlgId(SHA-256, NULL), OCTET STRING (32 bytes) }, BOOLEAN TRUE }
_TSQ_PREFIX = bytes.fromhex("30390201013031300d060960864801650304020105000420")
_TSQ_SUFFIX = bytes.fromhex("0101ff")
FREETSA_URL = "https://freetsa.org/tsr"


def build_rfc3161_tsq(digest_hex: str) -> bytes:
    if not _HEX64_RE.match(str(digest_hex or "")):
        raise ValueError("digest_sha256 must be a 64-character hex string")
    return _TSQ_PREFIX + bytes.fromhex(digest_hex.lower()) + _TSQ_SUFFIX


def submit_freetsa(tsq_der: bytes, *, timeout: int = 10) -> dict[str, Any]:
    req = urllib.request.Request(
        FREETSA_URL,
        data=tsq_der,
        method="POST",
        headers={"Content-Type": "application/timestamp-query", "User-Agent": "CausalBazaar-RFC3161-Leaf/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        tsr_bytes = resp.read(65_536)
        return {
            "tsa_url": FREETSA_URL,
            "http_status": int(resp.status),
            "tsr_bytes_len": len(tsr_bytes),
            "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
            "tsr_b64": base64.b64encode(tsr_bytes).decode("ascii"),
        }


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    digest = str(req.get("digest_sha256") or "").strip().lower()
    if not digest and "payload" in req:
        digest = hashlib.sha256(str(req["payload"]).encode("utf-8")).hexdigest()
    try:
        tsq = build_rfc3161_tsq(digest)
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "INVALID_DIGEST", "detail": str(exc)}

    out: dict[str, Any] = {
        "ok": True,
        "schema_version": "leaf_freetsa_rfc3161_tsr.v1",
        "digest_sha256": digest,
        "tsq_der_hex": tsq.hex(),
        "tsq_sha256": hashlib.sha256(tsq).hexdigest(),
        "submitted_live": False,
    }
    if bool(req.get("submit_live", False)):
        try:
            out["tsa_response"] = submit_freetsa(tsq, timeout=max(3, min(int(req.get("timeout", 10)), 15)))
            out["submitted_live"] = True
        except Exception as exc:
            return {"ok": False, "outcome": "fail", "error": "FREETSA_SUBMIT_FAILED", "detail": str(exc)[:240]}
    return out
