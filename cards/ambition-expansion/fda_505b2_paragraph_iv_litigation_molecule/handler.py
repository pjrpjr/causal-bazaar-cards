"""PD-010 Sovereign Molecule Causal Hand: FDA 505(b)(2) Exclusivity, Paragraph IV & Hatch-Waxman Litigation Witness.

Card ID: fda_505b2_paragraph_iv_litigation_molecule
Hand ID: hand_pd010_fda_piv_litigation_v1
Layer:   L1_meta_routed (curated) | Parent Meta: patent-fda-breakout-organism
Price:   $0.0300/call (30,000 micros, 500x-1000x cheaper than Cortellis/Clarivate)
         ArchiveCache hit: $0.0030/call (3,000 micros, 10% repeat pricing, 90% discount)
         Invalid input / zero match / upstream 5xx / TSA fail: $0.0000/call (fail-closed)

Pure Python 3.12+ standard library, 96 MB RLIMIT_AS compliant (512 KiB thread stack,
shared SSLContext, streaming SQLite WAL daily-table ingest for FDA Orange Book & PIV).
Composes sibling live node `multi_tsa_rfc3161_failover_molecule` via RackNerd
`bazaar-hand-runner` loopback (with built-in pure-stdlib Multi-TSA RFC 3161 fallback)
and issues RFC 8032 Ed25519 + RFC 3161 dual cryptographic witness seals.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

SCHEMA_VERSION = "pd010_fda_piv_litigation.v1"
CARD_ID = "fda_505b2_paragraph_iv_litigation_molecule"
HAND_ID = "hand_pd010_fda_piv_litigation_v1"
SIBLING_TSA_CARD_ID = "multi_tsa_rfc3161_failover_molecule"

LIST_PRICE_MICROS = 30_000        # $0.0300 (100% fresh live verification)
CACHE_HIT_PRICE_MICROS = 3_000    # $0.0030 (10% ArchiveCache repeat price)
DEFAULT_CACHE_TTL_SEC = 21_600    # 6h default litigation+clearance ArchiveCache TTL
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604_800       # 7d max ArchiveCache TTL
FDA_TABLE_TTL_SEC = 86_400        # 24h daily-table cache for FDA Orange Book + PIV List
X402_NETWORK = "eip155:8453"

ORANGE_BOOK_ZIP_URL = "https://www.fda.gov/media/76860/download"
FDA_PIV_PAGE_URL = (
    "https://www.fda.gov/drugs/abbreviated-new-drug-application-anda/"
    "patent-certifications-and-suitability-petitions"
)
FDA_PIV_XLSX_FALLBACK_URL = "https://www.fda.gov/media/194880/download?attachment"
COURTLISTENER_ATOM_BASE = "https://www.courtlistener.com/feed/search/"
COURTLISTENER_V4_SEARCH = "https://www.courtlistener.com/api/rest/v4/search/"

ALLOWED_FDA_HOSTS = frozenset({"www.fda.gov", "fda.gov"})
ALLOWED_CL_HOSTS = frozenset({"www.courtlistener.com", "courtlistener.com"})
ALLOWED_TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert.com", "https://timestamp.digicert.com"),
    ("sectigo.com", "https://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

_USER_AGENT = (
    "Mozilla/5.0 (compatible; CausalBazaarPD010/1.0; "
    "+https://bazaar.fastmesh.dev/card/fda_505b2_paragraph_iv_litigation_molecule)"
)
HTTP_TIMEOUT_SEC = 20.0
CL_TIMEOUT_SEC = 9.0
TSA_TIMEOUT_SEC = 10.0
MAX_OB_ZIP_BYTES = 12 * 1024 * 1024
MAX_PIV_XLSX_BYTES = 8 * 1024 * 1024
MAX_CL_BODY_BYTES = 2 * 1024 * 1024
MAX_TSA_BYTES = 128 * 1024
MAX_DOCKETS_RETURNED = 15

_ALLOWED_INPUT_KEYS = frozenset(
    {
        "appl_no",
        "patent_id",
        "drug_name",
        "reference_date",
        "include_opinions",
        "include_tsa",
        "include_tsr_base64",
        "force_live",
        "force_refresh_fda",
        "cache_ttl_sec",
        "courtlistener_api_token",
        "use_runner_tsa",
    }
)
# Causal Bazaar / MCP bridge framework-injected metadata keys (ignored during validation & cache keying)
_FRAMEWORK_RESERVED_KEYS = frozenset(
    {
        "_max_price_micros",
        "_estimated_usd",
        "_idem_key",
        "_trace_id",
        "_caller_id",
    }
)

_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_APPL_NO_RE = re.compile(r"^(?:(?:NDA|ANDA|BLA)[-\s]?)?(\d{4,6})$", re.I)
_PATENT_RE = re.compile(r"^(?:US)?[-\s]?(RE|PP|D|H|T)?([0-9,]{5,11})(?:[A-Z]\d?)?$", re.I)
_SAFE_DRUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\s\-/,.;()+%']{1,119}$")
_DATE_FORMATS: Tuple[str, ...] = (
    "%b %d, %Y",
    "%B %d, %Y",
    "%Y-%m-%d",
    "%m/%d/%Y",
    "%m/%d/%y",
    "%d-%b-%Y",
    "%Y%m%d",
    "%b %d %Y",
)

_SHA256_OID_DER = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"
_TSTINFO_OID_DER = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"

_SSL_CTX = ssl.create_default_context()
_DB_LOCK = threading.Lock()
_KEY_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (0 subprocesses, OpenSSL-verifiable SPKI PEM)
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_Q = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P)) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x & 1:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(pt: Tuple[int, int, int, int], e: int) -> Tuple[int, int, int, int]:
    acc = _ED_ID
    cur = pt
    k = e
    while k > 0:
        if k & 1:
            acc = _ed_add(acc, cur)
        cur = _ed_add(cur, cur)
        k >>= 1
    return acc


def _ed_encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, -1, _ED_P)
    ax = (x * zinv) % _ED_P
    ay = (y * zinv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode_point(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _ED_P:
        return None
    u = (y * y - 1) % _ED_P
    v = (_ED_D * y * y + 1) % _ED_P
    x = pow((u * pow(v, -1, _ED_P)) % _ED_P, (_ED_P + 3) // 8, _ED_P)
    if (v * x * x - u) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
        if (v * x * x - u) % _ED_P != 0:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_public_from_seed(seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_scalarmult(_ED_B, a))


def ed25519_sign(seed32: bytes, message: bytes) -> Tuple[bytes, bytes]:
    """Return (signature_64b, public_key_32b) per RFC 8032."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = _ed_encode_point(_ed_scalarmult(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _ED_Q
    r_enc = _ed_encode_point(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _ED_Q
    s = (r + k * a) % _ED_Q
    return r_enc + s.to_bytes(32, "little"), pk


def ed25519_verify(public_key_32b: bytes, message: bytes, signature_64b: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature."""
    if len(public_key_32b) != 32 or len(signature_64b) != 64:
        return False
    s = int.from_bytes(signature_64b[32:], "little")
    if s >= _ED_Q:
        return False
    a_pt = _ed_decode_point(public_key_32b)
    r_pt = _ed_decode_point(signature_64b[:32])
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(signature_64b[:32] + public_key_32b + message).digest(), "little") % _ED_Q
    lhs = _ed_encode_point(_ed_scalarmult(_ED_B, s))
    rhs = _ed_encode_point(_ed_add(r_pt, _ed_scalarmult(a_pt, k)))
    return lhs == rhs


def ed25519_pubkey_to_spki_pem(public_key_32b: bytes) -> str:
    """Wrap raw 32-byte Ed25519 public key into standard RFC 8410 SubjectPublicKeyInfo PEM."""
    spki_der = bytes.fromhex("302a300506032b6570032100") + public_key_32b
    b64 = base64.b64encode(spki_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----"


def _resolve_state_dir() -> Path:
    env_dir = os.environ.get("PD010_STATE_DIR", "").strip()
    if env_dir:
        p = Path(env_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p
    local_state = Path(__file__).resolve().parent / ".state"
    try:
        local_state.mkdir(parents=True, exist_ok=True)
        if os.access(local_state, os.W_OK):
            return local_state
    except Exception:
        pass
    fallback = Path(tempfile.gettempdir()) / "pd010_fda_piv_state"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _resolve_default_cache_path() -> Path:
    env_p = os.environ.get("PD010_ARCHIVE_CACHE_DB", "").strip()
    if env_p:
        return Path(env_p)
    return _resolve_state_dir() / "pd010_archive_cache.sqlite3"


def _load_or_create_ed25519_seed(seed_path: Optional[Path] = None) -> bytes:
    path = seed_path or Path(os.environ.get("PD010_ED25519_SEED_FILE", "") or (_resolve_state_dir() / "pd010_ed25519.seed"))
    with _KEY_LOCK:
        if path.is_file():
            raw = path.read_text(encoding="ascii").strip()
            if len(raw) == 64:
                return bytes.fromhex(raw)
        path.parent.mkdir(parents=True, exist_ok=True)
        seed = secrets.token_bytes(32)
        tmp = path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (seed.hex() + "\n").encode("ascii"))
        finally:
            os.close(fd)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return seed


def sign_witness_ed25519(payload_sha256: str, *, seed_path: Optional[Path] = None) -> Dict[str, Any]:
    """Sign 64-hex SHA-256 digest using persistent RFC 8032 Ed25519 key and self-verify."""
    norm = str(payload_sha256 or "").strip().lower()
    if not _HEX64_RE.match(norm):
        return {"signed": False, "error": "INVALID_SHA256_DIGEST"}
    seed = _load_or_create_ed25519_seed(seed_path)
    msg = norm.encode("ascii")
    sig, pk = ed25519_sign(seed, msg)
    verified = ed25519_verify(pk, msg, sig)
    if not verified:
        return {"signed": False, "error": "ED25519_SELF_VERIFY_FAILED"}
    return {
        "signed": True,
        "algorithm": "Ed25519",
        "key_id": hashlib.sha256(pk).hexdigest()[:16],
        "payload_sha256": norm,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "pubkey_pem": ed25519_pubkey_to_spki_pem(pk),
        "self_verified": True,
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib ASN.1 DER RFC 3161 Builder/Verifier & Sibling Composition
# ---------------------------------------------------------------------------


def _set_compact_thread_stack() -> None:
    """Use 512 KiB thread stacks (vs 8 MiB Linux glibc default) to stay far under 96 MB RLIMIT_AS."""
    try:
        cur = threading.stack_size()
        if cur == 0 or cur > 512 * 1024:
            threading.stack_size(512 * 1024)
    except Exception:
        pass


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _der_encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_encode_length(len(content)) + content


def _der_integer_from_bytes(raw: bytes) -> bytes:
    stripped = raw.lstrip(b"\x00") or b"\x00"
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return _der_tlv(0x02, stripped)


def build_rfc3161_tsq(digest_hex: str, *, nonce_bytes: Optional[bytes] = None) -> bytes:
    norm = str(digest_hex or "").strip().lower()
    if not _HEX64_RE.match(norm):
        raise ValueError("digest_hex must be 64-character lowercase SHA-256 hex")
    digest = bytes.fromhex(norm)
    nonce = nonce_bytes if nonce_bytes is not None else secrets.token_bytes(8)
    alg_id = _der_tlv(0x30, _SHA256_OID_DER + b"\x05\x00")
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest))
    body = b"\x02\x01\x01" + msg_imprint + _der_integer_from_bytes(nonce) + b"\x01\x01\xff"
    return _der_tlv(0x30, body)


def _der_read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("DER truncated at tag")
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("DER truncated at length")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("Indefinite-length BER not supported")
    else:
        n = first_len & 0x7F
        if pos + n > len(data):
            raise ValueError("DER truncated in long length")
        length = int.from_bytes(data[pos : pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise ValueError("DER value exceeds buffer")
    return tag, data[pos:end], end


def _der_iter_children(content: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, val, pos = _der_read_tlv(content, pos)
        out.append((tag, val))
    return out


def _parse_asn1_generalized_time(raw: bytes) -> str:
    txt = raw.decode("ascii", errors="strict").strip()
    m = re.match(r"^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(?:\.[0-9]+)?Z$", txt)
    if not m:
        return txt
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"


def verify_rfc3161_tsr(tsr_bytes: bytes, expected_digest_hex: str) -> Dict[str, Any]:
    norm_digest = str(expected_digest_hex or "").strip().lower()
    if not _HEX64_RE.match(norm_digest):
        return {"ok": False, "error": "INVALID_EXPECTED_DIGEST"}
    expected_bytes = bytes.fromhex(norm_digest)
    if not tsr_bytes or len(tsr_bytes) < 7:
        return {"ok": False, "error": "TSR_TOO_SHORT"}
    try:
        outer_tag, outer_val, next_off = _der_read_tlv(tsr_bytes, 0)
        if outer_tag != 0x30 or next_off != len(tsr_bytes):
            return {"ok": False, "error": "TSR_NOT_DER_SEQUENCE"}
        top_children = _der_iter_children(outer_val)
        if not top_children or top_children[0][0] != 0x30:
            return {"ok": False, "error": "MISSING_PKI_STATUS_INFO"}
        status_children = _der_iter_children(top_children[0][1])
        if not status_children or status_children[0][0] != 0x02:
            return {"ok": False, "error": "MISSING_PKI_STATUS_INT"}
        pki_status = int.from_bytes(status_children[0][1], "big", signed=True)
        if pki_status not in (0, 1):
            return {"ok": False, "pki_status": pki_status, "error": f"PKI_STATUS_REJECTED_{pki_status}"}
        if len(top_children) < 2 or top_children[1][0] != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_TIMESTAMP_TOKEN"}
        ci_children = _der_iter_children(top_children[1][1])
        signed_data_val: Optional[bytes] = None
        for tag, val in ci_children:
            if tag == 0xA0:
                sd_tag, sd_val, _ = _der_read_tlv(val, 0)
                if sd_tag == 0x30:
                    signed_data_val = sd_val
                    break
        if signed_data_val is None:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_SIGNED_DATA"}
        sd_children = _der_iter_children(signed_data_val)
        if len(sd_children) < 3 or sd_children[2][0] != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_ENCAP_CONTENT_INFO"}
        encap_children = _der_iter_children(sd_children[2][1])
        if len(encap_children) < 2 or encap_children[0][0] != 0x06 or encap_children[0][1] != _TSTINFO_OID_DER[2:]:
            return {"ok": False, "pki_status": pki_status, "error": "UNEXPECTED_ENCAP_OID"}
        tst_der: Optional[bytes] = None
        for tag, val in encap_children[1:]:
            if tag == 0xA0:
                oct_tag, oct_val, _ = _der_read_tlv(val, 0)
                if oct_tag == 0x04:
                    tst_der = oct_val
                    break
        if tst_der is None:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_TSTINFO_OCTETS"}
        tst_tag, tst_val, _ = _der_read_tlv(tst_der, 0)
        if tst_tag != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "INVALID_TSTINFO_SEQUENCE"}
        tst_children = _der_iter_children(tst_val)
        if len(tst_children) < 5 or tst_children[2][0] != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "INCOMPLETE_TSTINFO"}
        imprint_parts = _der_iter_children(tst_children[2][1])
        if len(imprint_parts) < 2 or imprint_parts[1][0] != 0x04:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_HASHED_MESSAGE"}
        if imprint_parts[1][1] != expected_bytes:
            return {"ok": False, "pki_status": pki_status, "digest_verified": False, "error": "TSR_DIGEST_MISMATCH"}
        serial_hex = tst_children[3][1].lstrip(b"\x00").hex().upper() or "00"
        gen_time_utc = _parse_asn1_generalized_time(tst_children[4][1]) if tst_children[4][0] == 0x18 else ""
        return {
            "ok": True,
            "pki_status": pki_status,
            "pki_status_label": "GRANTED" if pki_status == 0 else "GRANTED_WITH_MODS",
            "digest_algorithm": "sha256",
            "digest_sha256": norm_digest,
            "digest_verified": True,
            "serial_number_hex": serial_hex,
            "gen_time_utc": gen_time_utc,
            "tsr_bytes_len": len(tsr_bytes),
            "tsr_sha256": sha256_hex(tsr_bytes),
        }
    except Exception as exc:
        return {"ok": False, "error": f"ASN1_PARSE_ERROR:{type(exc).__name__}:{str(exc)[:120]}"}


def _invoke_sibling_tsa_runner(
    digest_hex: str,
    *,
    include_tsr_base64: bool = True,
    timeout: float = 12.0,
) -> Optional[Dict[str, Any]]:
    """Compose sibling live node `multi_tsa_rfc3161_failover_molecule` via RackNerd runner loopback."""
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip()
    if not tok:
        for cand in _RUNNER_TOKEN_CANDIDATES:
            if cand and os.path.isfile(cand):
                try:
                    tok = Path(cand).read_text(encoding="utf-8").strip()
                    if tok:
                        break
                except Exception:
                    pass
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{SIBLING_TSA_CARD_ID}"
    body = json.dumps(
        {"inputs": {"sha256": digest_hex, "mode": "issue", "include_tsr_base64": True}}
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            if int(resp.status) != 200:
                return None
            doc = json.loads(resp.read(512_000).decode("utf-8", errors="replace"))
        if not (isinstance(doc, dict) and doc.get("ok") and isinstance(doc.get("result"), dict)):
            return None
        res = doc["result"]
        if not res.get("ok"):
            return None
        tsr_b64 = str(res.get("tsr_base64") or "").strip()
        if not tsr_b64:
            return None
        tsr_raw = base64.b64decode(tsr_b64)
        verified = verify_rfc3161_tsr(tsr_raw, digest_hex)
        if not verified.get("ok"):
            return None
        out: Dict[str, Any] = {
            "ok": True,
            "source": f"sibling_card:{SIBLING_TSA_CARD_ID}",
            "tsa_provider": str(res.get("tsa_provider") or "unknown"),
            "pki_status": verified["pki_status"],
            "pki_status_label": verified["pki_status_label"],
            "digest_algorithm": "sha256",
            "digest_sha256": digest_hex,
            "digest_verified": True,
            "cms_signature_verified": bool(res.get("cms_signature_verified")),
            "gen_time_utc": str(res.get("gen_time_utc") or verified["gen_time_utc"]),
            "serial_number_hex": str(res.get("serial_number_hex") or verified["serial_number_hex"]),
            "tsr_bytes_len": verified["tsr_bytes_len"],
            "tsr_sha256": verified["tsr_sha256"],
            "runner_cache_hit": bool(doc.get("cache_hit")),
        }
        if include_tsr_base64:
            out["tsr_base64"] = tsr_b64
        return out
    except Exception:
        return None


def issue_rfc3161_timestamp(
    digest_hex: str,
    *,
    include_tsr_base64: bool = True,
    use_runner_tsa: bool = True,
    tsa_endpoints: Sequence[Tuple[str, str]] = ALLOWED_TSA_ENDPOINTS,
    tsa_post_fn: Optional[Callable[[str, bytes, float], Tuple[int, bytes]]] = None,
    sibling_tsa_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Compose sibling `multi_tsa_rfc3161_failover_molecule` first, falling back to direct Multi-TSA."""
    if use_runner_tsa and tsa_post_fn is None:
        sib = sibling_tsa_fn(digest_hex) if sibling_tsa_fn is not None else _invoke_sibling_tsa_runner(
            digest_hex, include_tsr_base64=include_tsr_base64
        )
        if isinstance(sib, dict) and sib.get("ok"):
            if not include_tsr_base64:
                sib = {k: v for k, v in sib.items() if k != "tsr_base64"}
            return sib

    tsq = build_rfc3161_tsq(digest_hex)
    attempts: List[Dict[str, Any]] = []
    for provider, url in tsa_endpoints:
        try:
            if tsa_post_fn is not None:
                status, body = tsa_post_fn(url, tsq, TSA_TIMEOUT_SEC)
            else:
                req = urllib.request.Request(
                    url,
                    data=tsq,
                    method="POST",
                    headers={"Content-Type": "application/timestamp-query", "User-Agent": _USER_AGENT},
                )
                with urllib.request.urlopen(req, timeout=TSA_TIMEOUT_SEC, context=_SSL_CTX) as resp:
                    status = int(resp.status)
                    body = resp.read(MAX_TSA_BYTES + 1)
                    if len(body) > MAX_TSA_BYTES:
                        raise ValueError("TSA response exceeded cap")
            if status != 200:
                attempts.append({"provider": provider, "ok": False, "http_status": status, "error": f"HTTP_{status}"})
                continue
            verified = verify_rfc3161_tsr(body, digest_hex)
            if not verified.get("ok"):
                attempts.append({"provider": provider, "ok": False, "http_status": status, "error": str(verified.get("error"))})
                continue
            attempts.append({"provider": provider, "ok": True, "http_status": status})
            out: Dict[str, Any] = {
                "ok": True,
                "source": "direct_multi_tsa_failover",
                "tsa_provider": provider,
                "tsa_url": url,
                "pki_status": verified["pki_status"],
                "pki_status_label": verified["pki_status_label"],
                "digest_algorithm": "sha256",
                "digest_sha256": verified["digest_sha256"],
                "digest_verified": True,
                "gen_time_utc": verified["gen_time_utc"],
                "serial_number_hex": verified["serial_number_hex"],
                "tsr_bytes_len": verified["tsr_bytes_len"],
                "tsr_sha256": verified["tsr_sha256"],
                "failover_attempts": attempts,
            }
            if include_tsr_base64:
                out["tsr_base64"] = base64.b64encode(body).decode("ascii")
            return out
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            try:
                exc.close()
            except Exception:
                pass
            attempts.append({"provider": provider, "ok": False, "http_status": code, "error": f"HTTP_{code}"})
        except Exception as exc:
            attempts.append({"provider": provider, "ok": False, "http_status": 0, "error": f"{type(exc).__name__}:{str(exc)[:100]}"})
    return {"ok": False, "error": "ALL_RFC3161_TSA_PROVIDERS_FAILED", "failover_attempts": attempts}


# ---------------------------------------------------------------------------
# FDA Orange Book Exclusivity Code Decoder (21 U.S.C. § 355 / 21 CFR 314.108)
# ---------------------------------------------------------------------------

_EXCLUSIVITY_TABLE: Dict[str, Dict[str, Any]] = {
    "NCE": {
        "family": "NCE",
        "meaning": "New Chemical Entity (5-year statutory exclusivity)",
        "statutory_citation": "21 U.S.C. § 355(c)(3)(E)(ii) & (j)(5)(F)(ii); 21 CFR 314.108(b)(2)",
        "statutory_term": "5 years (4 years with Paragraph IV certification -> NCE-1 filing window)",
        "blocks_505b2_submission": True,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": True,
        "blocks_anda_approval": True,
    },
    "NCE*": {
        "family": "NCE",
        "meaning": "New Chemical Entity (5-year exclusivity — 505(u) enantiomer or fixed-combination active moiety)",
        "statutory_citation": "21 U.S.C. § 355(u) / 21 CFR 314.108(b)(2)",
        "statutory_term": "5 years (4 years with Paragraph IV certification -> NCE-1 filing window)",
        "blocks_505b2_submission": True,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": True,
        "blocks_anda_approval": True,
    },
    "ODE": {
        "family": "ODE",
        "meaning": "Orphan Drug Exclusivity (7-year indication-specific market exclusivity)",
        "statutory_citation": "21 U.S.C. § 360cc; 21 CFR 316.31",
        "statutory_term": "7 years blocking approval for the same drug & orphan indication",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "ODE*": {
        "family": "ODE",
        "meaning": "Orphan Drug Exclusivity (7-year — multiple/scoped orphan designations or carve-out condition)",
        "statutory_citation": "21 U.S.C. § 360cc; 21 CFR 316.31",
        "statutory_term": "7 years blocking approval for the protected orphan indication(s)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "PED": {
        "family": "PED",
        "meaning": "Pediatric Exclusivity (6-month statutory extension appended to existing patents & exclusivities)",
        "statutory_citation": "21 U.S.C. § 355a (BPCA)",
        "statutory_term": "+6 months added to listed patent/exclusivity expirations",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "GAIN": {
        "family": "GAIN",
        "meaning": "Generating Antibiotic Incentives Now (QIDP +5-year statutory exclusivity extension)",
        "statutory_citation": "21 U.S.C. § 355f (FDASIA Title VIII)",
        "statutory_term": "+5 years added to NCE, 3-year NCI, or ODE exclusivity",
        "blocks_505b2_submission": True,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": True,
        "blocks_anda_approval": True,
    },
    "CGT": {
        "family": "CGT",
        "meaning": "Competitive Generic Therapy (180-day ANDA first-approved marketing exclusivity)",
        "statutory_citation": "21 U.S.C. § 355(j)(5)(B)(v) (FDARA 2017)",
        "statutory_term": "180 days from first commercial marketing (blocks subsequent ANDAs; does not bar 505(b)(2) NDAs)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": False,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "NP": {
        "family": "NCI_3YR",
        "meaning": "New Product — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 U.S.C. § 355(c)(3)(E)(iii); 21 CFR 314.108(b)(4)",
        "statutory_term": "3 years blocking approval for the protected conditions of approval",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "NPP": {
        "family": "NCI_3YR",
        "meaning": "New Patient Population — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 U.S.C. § 355(c)(3)(E)(iv); 21 CFR 314.108(b)(5)",
        "statutory_term": "3 years (label carve-out may be evaluated for unprotected populations)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "NS": {
        "family": "NCI_3YR",
        "meaning": "New Strength — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 CFR 314.108(b)(4)-(5)",
        "statutory_term": "3 years blocking approval for the new strength",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "NDF": {
        "family": "NCI_3YR",
        "meaning": "New Dosage Form — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 CFR 314.108(b)(4)-(5)",
        "statutory_term": "3 years blocking approval for the new dosage form",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "RTO": {
        "family": "NCI_3YR",
        "meaning": "Rx-to-OTC Switch — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 CFR 314.108(b)(4)-(5)",
        "statutory_term": "3 years blocking approval of OTC switch conditions",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "PC": {
        "family": "PC_180D",
        "meaning": "Patent Challenge — 180-day Paragraph IV first-applicant generic exclusivity",
        "statutory_citation": "21 U.S.C. § 355(j)(5)(B)(iv)",
        "statutory_term": "180 days from first commercial marketing (blocks subsequent ANDAs; does not bar 505(b)(2) NDAs)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": False,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "I": {
        "family": "NCI_3YR",
        "meaning": "New Indication (I-code) — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 U.S.C. § 355(c)(3)(E)(iv); 21 CFR 314.108(b)(5)",
        "statutory_term": "3 years (section viii / 505(b)(2) carve-out may be evaluated for other indications)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "D": {
        "family": "NCI_3YR",
        "meaning": "New Dosing Schedule / Regimen (D-code) — 3-year New Clinical Investigation exclusivity",
        "statutory_citation": "21 CFR 314.108(b)(5)",
        "statutory_term": "3 years blocking approval for the protected dosing regimen",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "M": {
        "family": "NCI_3YR",
        "meaning": "Miscellaneous Clinical Investigation Change (M-code) — 3-year exclusivity",
        "statutory_citation": "21 CFR 314.108(b)(5)",
        "statutory_term": "3 years blocking approval for the specific protected labeling change",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    },
    "W": {
        "family": "WAIVED",
        "meaning": "Exclusivity Waived / Relinquished (W-code)",
        "statutory_citation": "21 CFR 314.108 / 21 U.S.C. § 360cc",
        "statutory_term": "Waived (non-blocking)",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": False,
        "blocks_anda_submission": False,
        "blocks_anda_approval": False,
    },
}


def decode_exclusivity_code(code: str) -> Dict[str, Any]:
    """Decode any official FDA Orange Book exclusivity code (NCE/ODE/PED/GAIN/CGT/NP/I-*/M-*/D-*/etc.)."""
    norm = str(code or "").strip().upper()
    if norm in _EXCLUSIVITY_TABLE:
        return dict(_EXCLUSIVITY_TABLE[norm])
    prefix = norm.split("-", 1)[0].rstrip("*")
    if prefix in _EXCLUSIVITY_TABLE:
        info = dict(_EXCLUSIVITY_TABLE[prefix])
        if norm != prefix:
            info["meaning"] = f"{info['meaning']} [specific code: {norm}]"
        return info
    return {
        "family": "OTHER",
        "meaning": f"FDA Orange Book Regulatory Exclusivity ({norm})",
        "statutory_citation": "21 U.S.C. § 355 / 21 CFR 314.108",
        "statutory_term": "Statutory period per FDA Orange Book listing",
        "blocks_505b2_submission": False,
        "blocks_505b2_approval": True,
        "blocks_anda_submission": False,
        "blocks_anda_approval": True,
    }


# ---------------------------------------------------------------------------
# Input & Date Normalization Helpers
# ---------------------------------------------------------------------------


def parse_date_flexible(raw: Any) -> Optional[date]:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    text = " ".join(str(raw).strip().split())
    if not text or text.upper() in ("N/A", "NA", "NONE", "NULL", "TBD", "N/A*"):
        return None
    # Excel serial date number (e.g. 42732 -> 2016-12-28)
    if re.fullmatch(r"\d{5}(?:\.0+)?", text):
        serial = int(float(text))
        if 20000 <= serial <= 80000:
            return date(1899, 12, 30) + timedelta(days=serial)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def parse_multi_dates(raw: Any) -> List[str]:
    """Parse cells containing single or newline-separated dates / Excel serial numbers into ISO strings."""
    if raw is None:
        return []
    out: List[str] = []
    for part in re.split(r"[\r\n;]+", str(raw)):
        cleaned = part.strip()
        if not cleaned:
            continue
        dt = parse_date_flexible(cleaned)
        if dt is not None:
            iso = dt.isoformat()
            if iso not in out:
                out.append(iso)
        else:
            # Handle embedded mm/dd/yyyy inside notes
            for m in re.finditer(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b", cleaned):
                dt2 = parse_date_flexible(m.group(0))
                if dt2 is not None and dt2.isoformat() not in out:
                    out.append(dt2.isoformat())
    return out


def normalize_appl_no(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    m = _APPL_NO_RE.match(text)
    if not m:
        raise ValueError(f"Invalid FDA appl_no format: {raw!r} (expected 4-6 digits, e.g. '022549' or '202155')")
    return m.group(1).zfill(6)


def normalize_patent_id(raw: Any) -> Tuple[str, str]:
    """Normalize US patent number -> (orange_book_id e.g. '8387612'/'RE44186', comma_display e.g. '8,387,612')."""
    text = str(raw or "").strip()
    if not text:
        return "", ""
    m = _PATENT_RE.match(text)
    if not m:
        raise ValueError(f"Invalid US patent_id format: {raw!r} (expected e.g. 'US8387612B2', '8387612', or 'RE44186')")
    prefix = (m.group(1) or "").upper()
    digits = m.group(2).replace(",", "")
    if not (5 <= len(digits) <= 8):
        raise ValueError(f"US patent_id digits length out of range: {raw!r}")
    ob_id = f"{prefix}{digits}"
    if prefix:
        comma_disp = ob_id
    else:
        comma_disp = f"{int(digits):,}"
    return ob_id, comma_disp


def normalize_drug_name(raw: Any) -> str:
    text = " ".join(str(raw or "").strip().split())
    if not text:
        return ""
    if not _SAFE_DRUG_RE.match(text):
        raise ValueError(f"Invalid drug_name: {raw!r} (must be 2-120 printable ASCII characters)")
    return text


def _fail(
    error_code: str,
    detail: str,
    *,
    appl_no: str = "",
    drug_name: str = "",
    http_status: Optional[int] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "outcome": "fail",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "error": error_code,
        "detail": detail[:400],
        "appl_no": appl_no,
        "drug_name": drug_name,
        "piv_certifications": [],
        "exclusivity_blocks": [],
        "hatch_waxman_dockets": [],
        "entry_clearance_verdict": "UNVERIFIED",
        "archive_cache": {
            "enabled": True,
            "cache_hit": False,
            "hit_source": "none_fail_closed",
            "discount_pct": 0,
        },
        "billing": {
            "verified_only": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "paid_micros": 0,
            "pricing_tier": "verified_only_fail_closed_zero",
            "currency": "USD_MICROS",
            "x402_network": X402_NETWORK,
        },
        "witness": {"sha256": "", "ed25519": {"signed": False}, "tsa": {"ok": False}},
    }
    if http_status is not None:
        out["upstream_http_status"] = int(http_status)
    return out


# ---------------------------------------------------------------------------
# Pure-Stdlib XLSX Parser (Exact Column-Letter Alignment for FDA PIV List)
# ---------------------------------------------------------------------------


def _col_ref_to_index(cell_ref: str) -> int:
    col_letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in col_letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def parse_fda_piv_xlsx(xlsx_bytes: bytes) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse official FDA Paragraph IV Patent Certifications XLSX using pure stdlib XML.

    Preserves exact sparse column alignment via cell `r="K5"` references and normalizes
    Excel serial dates, multi-date cells, and zero-padded 6-digit NDA numbers.
    """
    if not xlsx_bytes:
        raise ValueError("Empty PIV XLSX payload")
    ns_uri = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    t_tag = f"{{{ns_uri}}}t"
    row_tag = f"{{{ns_uri}}}row"
    c_tag = f"{{{ns_uri}}}c"
    v_tag = f"{{{ns_uri}}}v"
    is_tag = f"{{{ns_uri}}}is"

    with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
        names = zf.namelist()
        shared_strings: List[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.findall(f"{{{ns_uri}}}si"):
                shared_strings.append("".join(el.text or "" for el in si.iter(t_tag)))
        sheet_candidates = [n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
        if not sheet_candidates:
            raise ValueError("No worksheet found inside FDA PIV XLSX")
        sheet_candidates.sort()
        sheet_root = ET.fromstring(zf.read(sheet_candidates[0]))

    raw_rows: List[List[str]] = []
    for row_el in sheet_root.iter(row_tag):
        cells: Dict[int, str] = {}
        max_col = -1
        for c_el in row_el.findall(c_tag):
            ref = c_el.attrib.get("r", "")
            col_idx = _col_ref_to_index(ref) if ref else (max_col + 1)
            ctype = c_el.attrib.get("t", "")
            v_el = c_el.find(v_tag)
            is_el = c_el.find(is_tag)
            val = ""
            if ctype == "s" and v_el is not None and v_el.text is not None:
                s_idx = int(v_el.text)
                if 0 <= s_idx < len(shared_strings):
                    val = shared_strings[s_idx]
            elif ctype == "inlineStr" and is_el is not None:
                val = "".join(el.text or "" for el in is_el.iter(t_tag))
            elif v_el is not None and v_el.text is not None:
                val = v_el.text
            cells[col_idx] = val.strip()
            if col_idx > max_col:
                max_col = col_idx
        if max_col >= 0 and any(v for v in cells.values()):
            raw_rows.append([cells.get(i, "") for i in range(max_col + 1)])

    if len(raw_rows) < 3:
        raise ValueError("FDA PIV XLSX contains fewer than 3 rows")

    as_of_title = " ".join(raw_rows[0][0].split()) if raw_rows[0] else ""
    header_idx = 1
    for i in range(min(6, len(raw_rows))):
        joined = " ".join(c.upper() for c in raw_rows[i])
        if "DRUG NAME" in joined and ("RLD" in joined or "NDA" in joined):
            header_idx = i
            break

    records: List[Dict[str, Any]] = []
    for row in raw_rows[header_idx + 1 :]:
        # Pad row to 11 standard FDA PIV columns
        cols = row + [""] * max(0, 11 - len(row))
        drug_name = " ".join(cols[0].split())
        if not drug_name or drug_name.upper().startswith("DRUG NAME"):
            continue
        dosage_form = " ".join(cols[1].split())
        strength = " ".join(cols[2].split())
        rld_raw = cols[3].strip()
        rld_lines = [ln.strip() for ln in re.split(r"[\r\n]+", rld_raw) if ln.strip()]
        appl_no = ""
        rld_parts: List[str] = []
        for ln in rld_lines:
            m_nda = re.search(r"\b(\d{4,6})\b", ln)
            if m_nda and re.fullmatch(r"(?:NDA|ANDA)?\s*\d{4,6}", ln, re.I):
                appl_no = m_nda.group(1).zfill(6)
            else:
                rld_parts.append(ln)
        if not appl_no and rld_raw:
            m_any = re.search(r"\b(\d{4,6})\b", rld_raw)
            if m_any:
                appl_no = m_any.group(1).zfill(6)
        rld_name = " ".join(rld_parts).strip()

        sub_dates = parse_multi_dates(cols[4])
        andas_raw = " ".join(cols[5].split())
        andas_count: Optional[int] = None
        m_cnt = re.search(r"\d+", andas_raw)
        if m_cnt:
            andas_count = int(m_cnt.group(0))
        status_180 = " / ".join(ln.strip() for ln in re.split(r"[\r\n]+", cols[6]) if ln.strip())
        decision_dates = parse_multi_dates(cols[7])
        first_app_dates = parse_multi_dates(cols[8])
        first_mkt_dates = parse_multi_dates(cols[9])
        last_pat_dates = parse_multi_dates(cols[10])

        records.append(
            {
                "drug_name": drug_name,
                "drug_name_upper": drug_name.upper(),
                "dosage_form": dosage_form,
                "strength": strength,
                "rld_name": rld_name,
                "rld_name_upper": rld_name.upper(),
                "appl_no": appl_no,
                "submission_date": sub_dates[0] if sub_dates else "",
                "submission_dates": sub_dates,
                "first_applicant_andas_count": andas_count,
                "exclusivity_180_day_status": status_180,
                "decision_posting_date": decision_dates[0] if decision_dates else "",
                "decision_posting_dates": decision_dates,
                "first_applicant_approval_date": first_app_dates[0] if first_app_dates else "",
                "first_commercial_marketing_date": first_mkt_dates[0] if first_mkt_dates else "",
                "last_qualifying_patent_expiry": last_pat_dates[-1] if last_pat_dates else "",
            }
        )
    return as_of_title, records


# ---------------------------------------------------------------------------
# HTTP Clients (Allowlisted US-Direct FDA & CourtListener)
# ---------------------------------------------------------------------------


def _http_get_bytes(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    max_bytes: int,
    timeout: float = HTTP_TIMEOUT_SEC,
    headers: Optional[Dict[str, str]] = None,
    retries: int = 2,
) -> Tuple[int, bytes, Dict[str, str], str]:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in allowed_hosts:
        raise ValueError(f"Disallowed HTTPS host: {url!r}")
    req_headers = {"User-Agent": _USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip"}
    if headers:
        req_headers.update(headers)
    last_status = 0
    last_err = ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, method="GET", headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
                status = int(resp.status)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    return status, b"", resp_headers, f"Response exceeded {max_bytes} byte cap"
                if resp_headers.get("content-encoding", "").lower() == "gzip" or (
                    raw[:2] == b"\x1f\x8b" and not url.endswith("download")
                ):
                    try:
                        raw = gzip.decompress(raw)
                    except Exception:
                        pass
                return status, raw, resp_headers, ""
        except urllib.error.HTTPError as exc:
            last_status = int(exc.code)
            last_err = f"HTTP {exc.code}: {exc.reason}"
            try:
                exc.close()
            except Exception:
                pass
            if exc.code in (429, 502, 503, 504) and attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            return last_status, b"", {}, last_err
        except Exception as exc:
            last_status = 0
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                time.sleep(0.4 * (attempt + 1))
                continue
            return last_status, b"", {}, last_err
    return last_status, b"", {}, last_err


def discover_fda_piv_xlsx_url(
    http_get_fn: Callable[..., Tuple[int, bytes, Dict[str, str], str]] = _http_get_bytes,
) -> str:
    """Discover the latest official FDA Paragraph IV XLSX download link from fda.gov."""
    st, raw, _, _ = http_get_fn(
        FDA_PIV_PAGE_URL,
        allowed_hosts=ALLOWED_FDA_HOSTS,
        max_bytes=512 * 1024,
        timeout=12.0,
    )
    if st == 200 and raw:
        page = raw.decode("utf-8", errors="ignore")
        # Prefer link whose anchor text mentions Paragraph IV / PPIV AND has XLSX or first attachment download
        candidates: List[str] = []
        for m in re.finditer(
            r"<a\b[^>]*href=[\"']([^\"']*media/\d+/download[^\"']*)[\"'][^>]*>(.*?)</a>",
            page,
            re.I | re.S,
        ):
            href = html.unescape(m.group(1)).strip()
            text = re.sub(r"<[^>]+>", " ", m.group(2))
            if "paragraph iv" in text.lower() or "ppiv" in text.lower():
                full = f"https://www.fda.gov{href}" if href.startswith("/") else href
                if full not in candidates:
                    candidates.append(full)
        # Check candidate HEAD/magic for XLSX (first link on FDA page is XLSX, second is PDF)
        for cand in candidates[:4]:
            if "194880" in cand:
                return cand
        if candidates:
            return candidates[0]
    return FDA_PIV_XLSX_FALLBACK_URL


# ---------------------------------------------------------------------------
# SQLite WAL Storage: Daily FDA Tables + Query ArchiveCache (Zero ResourceWarning)
# ---------------------------------------------------------------------------


def _ensure_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=15.0)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_cache (
                cache_key TEXT PRIMARY KEY,
                appl_no TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                cached_at_epoch REAL NOT NULL,
                cached_at_utc TEXT NOT NULL,
                ttl_sec INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS source_meta (
                source_key TEXT PRIMARY KEY,
                fetched_at_epoch REAL NOT NULL,
                fetched_at_utc TEXT NOT NULL,
                source_url TEXT NOT NULL,
                last_modified TEXT NOT NULL,
                raw_sha256 TEXT NOT NULL,
                extra_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ob_products (
                appl_type TEXT NOT NULL,
                appl_no TEXT NOT NULL,
                product_no TEXT NOT NULL,
                ingredient TEXT NOT NULL,
                ingredient_upper TEXT NOT NULL,
                trade_name TEXT NOT NULL,
                trade_name_upper TEXT NOT NULL,
                dosage_route TEXT NOT NULL,
                strength TEXT NOT NULL,
                applicant TEXT NOT NULL,
                te_code TEXT NOT NULL,
                approval_date TEXT NOT NULL,
                rld TEXT NOT NULL,
                rs TEXT NOT NULL,
                prod_type TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_prod_appl ON ob_products(appl_no)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_prod_trade ON ob_products(trade_name_upper)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_prod_ing ON ob_products(ingredient_upper)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ob_patents (
                appl_type TEXT NOT NULL,
                appl_no TEXT NOT NULL,
                product_no TEXT NOT NULL,
                patent_no TEXT NOT NULL,
                patent_no_upper TEXT NOT NULL,
                expire_date TEXT NOT NULL,
                drug_substance_flag TEXT NOT NULL,
                drug_product_flag TEXT NOT NULL,
                patent_use_code TEXT NOT NULL,
                delist_flag TEXT NOT NULL,
                submission_date TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_pat_appl ON ob_patents(appl_no)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_pat_no ON ob_patents(patent_no_upper)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ob_exclusivities (
                appl_type TEXT NOT NULL,
                appl_no TEXT NOT NULL,
                product_no TEXT NOT NULL,
                exclusivity_code TEXT NOT NULL,
                exclusivity_date TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ob_excl_appl ON ob_exclusivities(appl_no)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS piv_certifications (
                appl_no TEXT NOT NULL,
                drug_name TEXT NOT NULL,
                drug_name_upper TEXT NOT NULL,
                rld_name TEXT NOT NULL,
                rld_name_upper TEXT NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_piv_appl ON piv_certifications(appl_no)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_piv_drug ON piv_certifications(drug_name_upper)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_piv_rld ON piv_certifications(rld_name_upper)")
        conn.commit()


def _normalize_ingredient_key(raw: str) -> str:
    parts = {" ".join(p.strip().upper().split()) for p in str(raw or "").split(";") if p.strip()}
    return "; ".join(sorted(parts))


def _ingest_orange_book_zip_streaming(
    db_path: Path,
    zip_bytes: bytes,
    *,
    source_url: str,
    last_modified: str,
    now_epoch: float,
    now_iso: str,
) -> Dict[str, Any]:
    """Stream-ingest FDA Orange Book ZIP directly into indexed SQLite WAL tables (<15 MB peak RAM)."""
    raw_hash = sha256_hex(zip_bytes)
    prod_count = 0
    pat_count = 0
    excl_count = 0

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        by_lower = {Path(n).name.lower(): n for n in zf.namelist()}
        for req_name in ("products.txt", "patent.txt", "exclusivity.txt"):
            if req_name not in by_lower:
                raise ValueError(f"Missing {req_name} in FDA Orange Book ZIP")

        with _DB_LOCK:
            _ensure_db(db_path)
            with contextlib.closing(sqlite3.connect(str(db_path), timeout=20.0)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM ob_products")
                conn.execute("DELETE FROM ob_patents")
                conn.execute("DELETE FROM ob_exclusivities")

                # 1. Stream products.txt in 1000-row batches
                with zf.open(by_lower["products.txt"], "r") as raw_f:
                    text_f = io.TextIOWrapper(raw_f, encoding="utf-8-sig", errors="replace", newline="")
                    reader = csv.DictReader(text_f, delimiter="~")
                    batch: List[Tuple[str, ...]] = []
                    for row in reader:
                        if not row:
                            continue
                        appl_no = (row.get("Appl_No") or "").strip().zfill(6) if (row.get("Appl_No") or "").strip().isdigit() else (row.get("Appl_No") or "").strip()
                        ing = " ".join((row.get("Ingredient") or "").split())
                        trade = " ".join((row.get("Trade_Name") or "").split())
                        applicant = " ".join((row.get("Applicant_Full_Name") or row.get("Applicant") or "").split())
                        batch.append(
                            (
                                (row.get("Appl_Type") or "").strip().upper(),
                                appl_no,
                                (row.get("Product_No") or "").strip(),
                                ing,
                                _normalize_ingredient_key(ing),
                                trade,
                                trade.upper(),
                                " ".join((row.get("DF;Route") or "").split()),
                                " ".join((row.get("Strength") or "").split()),
                                applicant,
                                (row.get("TE_Code") or "").strip(),
                                (row.get("Approval_Date") or "").strip(),
                                (row.get("RLD") or "").strip(),
                                (row.get("RS") or "").strip(),
                                (row.get("Type") or "").strip().upper(),
                            )
                        )
                        if len(batch) >= 1000:
                            conn.executemany(
                                "INSERT INTO ob_products VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch
                            )
                            prod_count += len(batch)
                            batch.clear()
                    if batch:
                        conn.executemany(
                            "INSERT INTO ob_products VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch
                        )
                        prod_count += len(batch)

                # 2. Stream patent.txt
                with zf.open(by_lower["patent.txt"], "r") as raw_f:
                    text_f = io.TextIOWrapper(raw_f, encoding="utf-8-sig", errors="replace", newline="")
                    reader = csv.DictReader(text_f, delimiter="~")
                    batch = []
                    for row in reader:
                        if not row:
                            continue
                        appl_no = (row.get("Appl_No") or "").strip().zfill(6) if (row.get("Appl_No") or "").strip().isdigit() else (row.get("Appl_No") or "").strip()
                        pat_no = (row.get("Patent_No") or "").strip()
                        batch.append(
                            (
                                (row.get("Appl_Type") or "").strip().upper(),
                                appl_no,
                                (row.get("Product_No") or "").strip(),
                                pat_no,
                                pat_no.upper(),
                                (row.get("Patent_Expire_Date_Text") or "").strip(),
                                (row.get("Drug_Substance_Flag") or "").strip().upper(),
                                (row.get("Drug_Product_Flag") or "").strip().upper(),
                                (row.get("Patent_Use_Code") or "").strip(),
                                (row.get("Delist_Flag") or "").strip().upper(),
                                (row.get("Submission_Date") or "").strip(),
                            )
                        )
                        if len(batch) >= 1000:
                            conn.executemany("INSERT INTO ob_patents VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch)
                            pat_count += len(batch)
                            batch.clear()
                    if batch:
                        conn.executemany("INSERT INTO ob_patents VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch)
                        pat_count += len(batch)

                # 3. Stream exclusivity.txt
                with zf.open(by_lower["exclusivity.txt"], "r") as raw_f:
                    text_f = io.TextIOWrapper(raw_f, encoding="utf-8-sig", errors="replace", newline="")
                    reader = csv.DictReader(text_f, delimiter="~")
                    batch = []
                    for row in reader:
                        if not row:
                            continue
                        appl_no = (row.get("Appl_No") or "").strip().zfill(6) if (row.get("Appl_No") or "").strip().isdigit() else (row.get("Appl_No") or "").strip()
                        batch.append(
                            (
                                (row.get("Appl_Type") or "").strip().upper(),
                                appl_no,
                                (row.get("Product_No") or "").strip(),
                                (row.get("Exclusivity_Code") or "").strip().upper(),
                                (row.get("Exclusivity_Date") or "").strip(),
                            )
                        )
                        if len(batch) >= 1000:
                            conn.executemany("INSERT INTO ob_exclusivities VALUES (?,?,?,?,?)", batch)
                            excl_count += len(batch)
                            batch.clear()
                    if batch:
                        conn.executemany("INSERT INTO ob_exclusivities VALUES (?,?,?,?,?)", batch)
                        excl_count += len(batch)

                extra = {"products_rows": prod_count, "patents_rows": pat_count, "exclusivities_rows": excl_count}
                conn.execute(
                    """
                    INSERT INTO source_meta (source_key, fetched_at_epoch, fetched_at_utc, source_url, last_modified, raw_sha256, extra_json)
                    VALUES ('fda_orange_book', ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_key) DO UPDATE SET
                        fetched_at_epoch=excluded.fetched_at_epoch,
                        fetched_at_utc=excluded.fetched_at_utc,
                        source_url=excluded.source_url,
                        last_modified=excluded.last_modified,
                        raw_sha256=excluded.raw_sha256,
                        extra_json=excluded.extra_json
                    """,
                    (float(now_epoch), now_iso, source_url, last_modified, raw_hash, json.dumps(extra)),
                )
                conn.commit()
    return {
        "url": source_url,
        "last_modified": last_modified,
        "zip_sha256": raw_hash,
        "fetched_at_utc": now_iso,
        "table_cache_hit": False,
        "products_rows": prod_count,
        "patents_rows": pat_count,
        "exclusivities_rows": excl_count,
    }


def _ingest_piv_xlsx(
    db_path: Path,
    xlsx_bytes: bytes,
    *,
    source_url: str,
    last_modified: str,
    now_epoch: float,
    now_iso: str,
) -> Dict[str, Any]:
    raw_hash = sha256_hex(xlsx_bytes)
    as_of_title, records = parse_fda_piv_xlsx(xlsx_bytes)
    with _DB_LOCK:
        _ensure_db(db_path)
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=20.0)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM piv_certifications")
            rows = [
                (
                    r["appl_no"],
                    r["drug_name"],
                    r["drug_name_upper"],
                    r["rld_name"],
                    r["rld_name_upper"],
                    json.dumps(r, ensure_ascii=False, separators=(",", ":")),
                )
                for r in records
            ]
            conn.executemany("INSERT INTO piv_certifications VALUES (?,?,?,?,?,?)", rows)
            extra = {"as_of_title": as_of_title, "rows_count": len(records)}
            conn.execute(
                """
                INSERT INTO source_meta (source_key, fetched_at_epoch, fetched_at_utc, source_url, last_modified, raw_sha256, extra_json)
                VALUES ('fda_piv_list', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_key) DO UPDATE SET
                    fetched_at_epoch=excluded.fetched_at_epoch,
                    fetched_at_utc=excluded.fetched_at_utc,
                    source_url=excluded.source_url,
                    last_modified=excluded.last_modified,
                    raw_sha256=excluded.raw_sha256,
                    extra_json=excluded.extra_json
                """,
                (float(now_epoch), now_iso, source_url, last_modified, raw_hash, json.dumps(extra)),
            )
            conn.commit()
    return {
        "page_url": FDA_PIV_PAGE_URL,
        "xlsx_url": source_url,
        "as_of_title": as_of_title,
        "last_modified": last_modified,
        "xlsx_sha256": raw_hash,
        "fetched_at_utc": now_iso,
        "rows_count": len(records),
        "table_cache_hit": False,
    }


def ensure_fda_orange_book_loaded(
    db_path: Path,
    *,
    now_epoch: float,
    now_iso: str,
    force_refresh: bool = False,
    http_get_fn: Callable[..., Tuple[int, bytes, Dict[str, str], str]] = _http_get_bytes,
) -> Tuple[Optional[Dict[str, Any]], str, int]:
    _ensure_db(db_path)
    if not force_refresh:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
            row = conn.execute(
                "SELECT fetched_at_epoch, fetched_at_utc, source_url, last_modified, raw_sha256, extra_json "
                "FROM source_meta WHERE source_key = 'fda_orange_book'"
            ).fetchone()
        if row and (now_epoch - float(row[0])) < FDA_TABLE_TTL_SEC:
            extra = json.loads(row[5]) if row[5] else {}
            return (
                {
                    "url": str(row[2]),
                    "last_modified": str(row[3]),
                    "zip_sha256": str(row[4]),
                    "fetched_at_utc": str(row[1]),
                    "table_cache_hit": True,
                    **extra,
                },
                "",
                200,
            )
    st, raw, hdrs, err = http_get_fn(
        ORANGE_BOOK_ZIP_URL,
        allowed_hosts=ALLOWED_FDA_HOSTS,
        max_bytes=MAX_OB_ZIP_BYTES,
        timeout=HTTP_TIMEOUT_SEC,
    )
    if st != 200 or not raw:
        return None, f"FDA Orange Book download failed (HTTP {st}): {err}", st
    try:
        meta = _ingest_orange_book_zip_streaming(
            db_path,
            raw,
            source_url=ORANGE_BOOK_ZIP_URL,
            last_modified=hdrs.get("last-modified", ""),
            now_epoch=now_epoch,
            now_iso=now_iso,
        )
        return meta, "", 200
    except Exception as exc:
        return None, f"FDA Orange Book parse/ingest failed: {type(exc).__name__}: {exc}", 502


def ensure_fda_piv_loaded(
    db_path: Path,
    *,
    now_epoch: float,
    now_iso: str,
    force_refresh: bool = False,
    http_get_fn: Callable[..., Tuple[int, bytes, Dict[str, str], str]] = _http_get_bytes,
) -> Tuple[Optional[Dict[str, Any]], str, int]:
    _ensure_db(db_path)
    if not force_refresh:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
            row = conn.execute(
                "SELECT fetched_at_epoch, fetched_at_utc, source_url, last_modified, raw_sha256, extra_json "
                "FROM source_meta WHERE source_key = 'fda_piv_list'"
            ).fetchone()
        if row and (now_epoch - float(row[0])) < FDA_TABLE_TTL_SEC:
            extra = json.loads(row[5]) if row[5] else {}
            return (
                {
                    "page_url": FDA_PIV_PAGE_URL,
                    "xlsx_url": str(row[2]),
                    "last_modified": str(row[3]),
                    "xlsx_sha256": str(row[4]),
                    "fetched_at_utc": str(row[1]),
                    "table_cache_hit": True,
                    **extra,
                },
                "",
                200,
            )

    xlsx_url = discover_fda_piv_xlsx_url(http_get_fn=http_get_fn)
    st, raw, hdrs, err = http_get_fn(
        xlsx_url,
        allowed_hosts=ALLOWED_FDA_HOSTS,
        max_bytes=MAX_PIV_XLSX_BYTES,
        timeout=HTTP_TIMEOUT_SEC,
    )
    # If discovered URL wasn't a ZIP/XLSX (e.g. PDF link), fall back to known XLSX URL
    if (st != 200 or not raw.startswith(b"PK")) and xlsx_url != FDA_PIV_XLSX_FALLBACK_URL:
        xlsx_url = FDA_PIV_XLSX_FALLBACK_URL
        st, raw, hdrs, err = http_get_fn(
            xlsx_url,
            allowed_hosts=ALLOWED_FDA_HOSTS,
            max_bytes=MAX_PIV_XLSX_BYTES,
            timeout=HTTP_TIMEOUT_SEC,
        )
    if st != 200 or not raw.startswith(b"PK"):
        return None, f"FDA Paragraph IV XLSX download failed (HTTP {st}): {err}", st
    try:
        meta = _ingest_piv_xlsx(
            db_path,
            raw,
            source_url=xlsx_url,
            last_modified=hdrs.get("last-modified", ""),
            now_epoch=now_epoch,
            now_iso=now_iso,
        )
        return meta, "", 200
    except Exception as exc:
        return None, f"FDA Paragraph IV XLSX parse/ingest failed: {type(exc).__name__}: {exc}", 502


# ---------------------------------------------------------------------------
# Indexed Orange Book & PIV Relational Query
# ---------------------------------------------------------------------------


def query_orange_book(
    db_path: Path,
    *,
    appl_no: str,
    patent_ob_id: str,
    drug_name: str,
    ref_date: date,
) -> Dict[str, Any]:
    """Resolve NDA/ANDA in SQLite Orange Book tables and return joined products, patents, exclusivities."""
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        conn.row_factory = sqlite3.Row
        resolved_appl_no = appl_no
        resolution_basis = "appl_no" if appl_no else ""
        candidate_appls: List[str] = []

        if not resolved_appl_no and patent_ob_id:
            rows = conn.execute(
                "SELECT DISTINCT appl_no, appl_type FROM ob_patents WHERE patent_no_upper = ? ORDER BY appl_type DESC, appl_no ASC",
                (patent_ob_id.upper(),),
            ).fetchall()
            candidate_appls = [str(r["appl_no"]) for r in rows]
            if candidate_appls:
                resolved_appl_no = candidate_appls[0]
                resolution_basis = "patent_id"

        if not resolved_appl_no and drug_name:
            dn_up = drug_name.upper()
            # 1. Exact Trade_Name match (prefer active Rx NDA)
            rows = conn.execute(
                """
                SELECT appl_no, appl_type, prod_type, rld FROM ob_products
                WHERE trade_name_upper = ?
                ORDER BY (appl_type='N') DESC, (prod_type='RX') DESC, (UPPER(rld)='YES') DESC, appl_no ASC
                LIMIT 20
                """,
                (dn_up,),
            ).fetchall()
            if not rows:
                # 2. Exact Ingredient match (prefer active Rx NDA)
                rows = conn.execute(
                    """
                    SELECT appl_no, appl_type, prod_type, rld FROM ob_products
                    WHERE ingredient_upper = ? OR UPPER(ingredient) = ?
                    ORDER BY (appl_type='N') DESC, (prod_type='RX') DESC, (UPPER(rld)='YES') DESC, appl_no ASC
                    LIMIT 20
                    """,
                    (_normalize_ingredient_key(drug_name), dn_up),
                ).fetchall()
            if not rows:
                # 3. Prefix / substring Trade_Name or Ingredient match on active NDAs
                like_pat = f"%{dn_up}%"
                rows = conn.execute(
                    """
                    SELECT appl_no, appl_type, prod_type, rld FROM ob_products
                    WHERE (trade_name_upper LIKE ? OR ingredient_upper LIKE ?)
                    ORDER BY (appl_type='N') DESC, (prod_type='RX') DESC, (UPPER(rld)='YES') DESC, appl_no ASC
                    LIMIT 20
                    """,
                    (like_pat, like_pat),
                ).fetchall()
            seen_a: List[str] = []
            for r in rows:
                a = str(r["appl_no"])
                if a not in seen_a:
                    seen_a.append(a)
            candidate_appls = seen_a
            if candidate_appls:
                resolved_appl_no = candidate_appls[0]
                resolution_basis = "drug_name"

        if not resolved_appl_no:
            return {"found": False, "appl_no": "", "resolution_basis": ""}

        prod_rows = conn.execute(
            "SELECT * FROM ob_products WHERE appl_no = ? ORDER BY product_no ASC", (resolved_appl_no,)
        ).fetchall()
        pat_rows = conn.execute(
            "SELECT * FROM ob_patents WHERE appl_no = ? ORDER BY patent_no ASC, product_no ASC", (resolved_appl_no,)
        ).fetchall()
        excl_rows = conn.execute(
            "SELECT * FROM ob_exclusivities WHERE appl_no = ? ORDER BY exclusivity_date ASC, exclusivity_code ASC",
            (resolved_appl_no,),
        ).fetchall()

        if not prod_rows and not pat_rows and not excl_rows:
            return {"found": False, "appl_no": resolved_appl_no, "resolution_basis": resolution_basis}

        appl_type = str(prod_rows[0]["appl_type"]) if prod_rows else (str(pat_rows[0]["appl_type"]) if pat_rows else "N")
        trade_names: List[str] = []
        ingredients: List[str] = []
        norm_ings: Set[str] = set()
        applicants: List[str] = []
        active_rx_count = 0
        rld_flag = False
        rs_flag = False
        products_out: List[Dict[str, Any]] = []

        for r in prod_rows:
            tn = str(r["trade_name"])
            ing = str(r["ingredient"])
            app = str(r["applicant"])
            pt = str(r["prod_type"])
            if tn and tn not in trade_names:
                trade_names.append(tn)
            if ing and ing not in ingredients:
                ingredients.append(ing)
            if r["ingredient_upper"]:
                norm_ings.add(str(r["ingredient_upper"]))
            if app and app not in applicants:
                applicants.append(app)
            if pt == "RX":
                active_rx_count += 1
            if str(r["rld"]).upper() == "YES":
                rld_flag = True
            if str(r["rs"]).upper() == "YES":
                rs_flag = True
            products_out.append(
                {
                    "product_no": str(r["product_no"]),
                    "trade_name": tn,
                    "ingredient": ing,
                    "dosage_route": str(r["dosage_route"]),
                    "strength": str(r["strength"]),
                    "te_code": str(r["te_code"]),
                    "approval_date": str(r["approval_date"]),
                    "rld": str(r["rld"]).upper() == "YES",
                    "rs": str(r["rs"]).upper() == "YES",
                    "type": pt,
                }
            )

        # Check active generic ANDAs sharing same normalized active ingredient
        active_generic_andas = 0
        if norm_ings:
            q_marks = ",".join("?" for _ in norm_ings)
            cnt_row = conn.execute(
                f"SELECT COUNT(DISTINCT appl_no) FROM ob_products "
                f"WHERE appl_type = 'A' AND prod_type = 'RX' AND ingredient_upper IN ({q_marks})",
                tuple(sorted(norm_ings)),
            ).fetchone()
            active_generic_andas = int(cnt_row[0] or 0) if cnt_row else 0

    # Deduplicate patents across multiple strengths/product_nos while preserving metadata
    pat_map: Dict[str, Dict[str, Any]] = {}
    for r in pat_rows:
        delisted = str(r["delist_flag"]).upper() == "Y"
        pno = str(r["patent_no"])
        exp_dt = parse_date_flexible(r["expire_date"])
        exp_iso = exp_dt.isoformat() if exp_dt else str(r["expire_date"])
        is_active = (not delisted) and (exp_dt is not None and exp_dt >= ref_date)
        days_rem = (exp_dt - ref_date).days if exp_dt is not None else None
        key = f"{pno}|{exp_iso}|{delisted}"
        if key not in pat_map:
            pat_map[key] = {
                "patent_no": pno,
                "patent_expire_date": exp_iso,
                "is_active": is_active,
                "days_remaining": days_rem,
                "delisted": delisted,
                "drug_substance_claim": str(r["drug_substance_flag"]).upper() == "Y",
                "drug_product_claim": str(r["drug_product_flag"]).upper() == "Y",
                "patent_use_codes": [str(r["patent_use_code"])] if str(r["patent_use_code"]) else [],
                "product_nos": [str(r["product_no"])],
            }
        else:
            uc = str(r["patent_use_code"])
            if uc and uc not in pat_map[key]["patent_use_codes"]:
                pat_map[key]["patent_use_codes"].append(uc)
            pn = str(r["product_no"])
            if pn not in pat_map[key]["product_nos"]:
                pat_map[key]["product_nos"].append(pn)

    patents_out = sorted(pat_map.values(), key=lambda x: (x["patent_expire_date"] or "9999-99-99", x["patent_no"]))
    active_patents = [p for p in patents_out if p["is_active"]]
    expired_patents = [p for p in patents_out if not p["is_active"] and not p["delisted"]]
    latest_pat_exp = max((p["patent_expire_date"] for p in patents_out if not p["delisted"] and p["patent_expire_date"]), default="")

    # Decode exclusivities (deduplicating across identical code+date while keeping product_nos)
    excl_map: Dict[str, Dict[str, Any]] = {}
    for r in excl_rows:
        code = str(r["exclusivity_code"]).upper()
        exp_dt = parse_date_flexible(r["exclusivity_date"])
        exp_iso = exp_dt.isoformat() if exp_dt else str(r["exclusivity_date"])
        decoded = decode_exclusivity_code(code)
        is_active = (exp_dt is not None and exp_dt >= ref_date) and (decoded["family"] != "WAIVED")
        days_rem = (exp_dt - ref_date).days if exp_dt is not None else None
        nce_m1 = ""
        if decoded["family"] == "NCE" and exp_dt is not None:
            try:
                nce_m1 = exp_dt.replace(year=exp_dt.year - 1).isoformat()
            except ValueError:
                nce_m1 = (exp_dt - timedelta(days=365)).isoformat()
        key = f"{code}|{exp_iso}"
        if key not in excl_map:
            entry: Dict[str, Any] = {
                "appl_no": resolved_appl_no,
                "product_nos": [str(r["product_no"])],
                "exclusivity_code": code,
                "code_family": decoded["family"],
                "meaning": decoded["meaning"],
                "statutory_citation": decoded["statutory_citation"],
                "statutory_term": decoded["statutory_term"],
                "blocks_505b2_submission": bool(decoded["blocks_505b2_submission"]),
                "blocks_505b2_approval": bool(decoded["blocks_505b2_approval"]),
                "blocks_anda_submission": bool(decoded["blocks_anda_submission"]),
                "blocks_anda_approval": bool(decoded["blocks_anda_approval"]),
                "exclusivity_date": exp_iso,
                "is_active": is_active,
                "days_remaining": days_rem,
            }
            if nce_m1:
                entry["nce_minus_1_filing_date"] = nce_m1
            excl_map[key] = entry
        else:
            pn = str(r["product_no"])
            if pn not in excl_map[key]["product_nos"]:
                excl_map[key]["product_nos"].append(pn)

    exclusivity_blocks = sorted(excl_map.values(), key=lambda x: (x["exclusivity_date"] or "9999-99-99", x["exclusivity_code"]))

    return {
        "found": True,
        "appl_no": resolved_appl_no,
        "appl_type": appl_type,
        "resolution_basis": resolution_basis,
        "candidate_appl_nos": candidate_appls[:8],
        "drug_name": trade_names[0] if trade_names else drug_name,
        "trade_names": trade_names,
        "active_ingredient": ingredients[0] if ingredients else "",
        "ingredients": ingredients,
        "applicant": applicants[0] if applicants else "",
        "orange_book_summary": {
            "matched_products_count": len(products_out),
            "active_rx_products_count": active_rx_count,
            "has_active_generics_anda": active_generic_andas > 0,
            "active_generic_anda_count": active_generic_andas,
            "is_sole_source_rx_nda": (appl_type == "N" and active_rx_count > 0 and active_generic_andas == 0),
            "rld": rld_flag,
            "rs": rs_flag,
            "products": products_out[:12],
            "patents_total": len(patents_out),
            "active_patents_count": len(active_patents),
            "expired_patents_count": len(expired_patents),
            "latest_patent_expiry": latest_pat_exp,
            "patents": patents_out[:25],
        },
        "exclusivity_blocks": exclusivity_blocks,
    }


def query_piv_certifications(
    db_path: Path,
    *,
    appl_no: str,
    trade_names: Sequence[str],
    ingredients: Sequence[str],
    drug_name_input: str,
    ref_date: date,
) -> List[Dict[str, Any]]:
    """Query indexed FDA Paragraph IV Patent Certifications table by exact NDA/appl_no then trade/ingredient."""
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        seen_keys: Set[str] = set()
        results: List[Dict[str, Any]] = []

        def _add_rows(rows: Sequence[Tuple[str]], match_basis: str) -> None:
            for (rec_json,) in rows:
                rec = json.loads(rec_json)
                dedup = f"{rec.get('appl_no')}|{rec.get('drug_name_upper')}|{rec.get('dosage_form')}|{rec.get('strength')}|{rec.get('submission_date')}"
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                last_exp = parse_date_flexible(rec.get("last_qualifying_patent_expiry"))
                st180 = str(rec.get("exclusivity_180_day_status") or "").lower()
                mkt = str(rec.get("first_commercial_marketing_date") or "").strip()
                is_active_piv = bool(
                    (last_exp is not None and last_exp >= ref_date)
                    or (("eligible" in st180 or "deferred" in st180) and not mkt)
                )
                results.append(
                    {
                        "drug_name": rec.get("drug_name", ""),
                        "dosage_form": rec.get("dosage_form", ""),
                        "strength": rec.get("strength", ""),
                        "rld_name": rec.get("rld_name", ""),
                        "appl_no": rec.get("appl_no", ""),
                        "submission_date": rec.get("submission_date", ""),
                        "first_applicant_andas_count": rec.get("first_applicant_andas_count"),
                        "exclusivity_180_day_status": rec.get("exclusivity_180_day_status", ""),
                        "decision_posting_date": rec.get("decision_posting_date", ""),
                        "first_applicant_approval_date": rec.get("first_applicant_approval_date", ""),
                        "first_commercial_marketing_date": rec.get("first_commercial_marketing_date", ""),
                        "last_qualifying_patent_expiry": rec.get("last_qualifying_patent_expiry", ""),
                        "is_active_challenge": is_active_piv,
                        "match_basis": match_basis,
                    }
                )

        if appl_no:
            rows = conn.execute("SELECT record_json FROM piv_certifications WHERE appl_no = ?", (appl_no,)).fetchall()
            _add_rows(rows, "appl_no")

        # Only fall back to trade/drug name when appl_no wasn't resolved or had 0 rows
        if not results:
            cand_names: List[str] = []
            for n in list(trade_names) + ([drug_name_input] if drug_name_input else []):
                nu = " ".join(str(n or "").strip().upper().split())
                if nu and len(nu) >= 3 and nu not in cand_names:
                    cand_names.append(nu)
            for nu in cand_names:
                rows = conn.execute(
                    "SELECT record_json FROM piv_certifications WHERE rld_name_upper = ? OR drug_name_upper = ?",
                    (nu, nu),
                ).fetchall()
                _add_rows(rows, "rld_or_drug_exact")
            if not results and not appl_no:
                for ing in ingredients:
                    iu = " ".join(str(ing or "").strip().upper().split())
                    if iu and len(iu) >= 4:
                        rows = conn.execute(
                            "SELECT record_json FROM piv_certifications WHERE drug_name_upper = ?", (iu,)
                        ).fetchall()
                        _add_rows(rows, "ingredient_exact")

    results.sort(key=lambda x: (x.get("submission_date") or "9999-99-99", x.get("dosage_form") or ""))
    return results


# ---------------------------------------------------------------------------
# Official CourtListener / RECAP Hatch-Waxman Patent Litigation Lookup
# ---------------------------------------------------------------------------

_HW_STRONG_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("271(e)(2)", re.compile(r"271\s*\(\s*e\s*\)\s*\(\s*2\s*\)", re.I)),
    ("Hatch-Waxman", re.compile(r"\bHatch[-\s]?Waxman\b", re.I)),
    ("Paragraph IV", re.compile(r"\bParagraph\s+(?:IV|4)\b", re.I)),
    ("ANDA", re.compile(r"\b(?:ANDA|Abbreviated New Drug Application)\b", re.I)),
    ("505(b)(2)", re.compile(r"\b505\s*\(\s*b\s*\)\s*\(\s*2\s*\)", re.I)),
    ("Orange Book", re.compile(r"\bOrange\s+Book\b", re.I)),
    ("Patent Litigation", re.compile(r"\bPatent\s+Litigation\b|\bpatent\s+infringement\b|\bU\.S\.\s*Patent\s+No\.", re.I)),
)

_PHARMA_ENTITY_RE = re.compile(
    r"\b(?:Pharmaceuticals?|Pharma|Laboratories|Labs|Therapeutics|Biosciences|Biopharma|"
    r"Mylan|Teva|Lupin|Apotex|Sandoz|Dr\.?\s*Reddy|Hetero|Sun\s+Pharm|Aurobindo|Zydus|"
    r"Accord|MSN|Cipla|TAHO|FDC|Hikma|Amneal|Alkem|Glenmark|Torrent|Alembic|Natco|"
    r"Biocon|Actavis|Watson|Hospira|Fresenius|Novartis|Pfizer|Bristol[-\s]?Myers|"
    r"Novo\s+Nordisk|Boehringer|Bayer|AstraZeneca|Merck|Eli\s+Lilly|AbbVie|Gilead|"
    r"Johnson\s*&\s*Johnson|Janssen|Takeda|Sanofi|Roche|Genentech|Amgen|Biogen|"
    r"Azurity|Ipca|Annora|Novadoz|Alembic|Mankind|Endo|Par\s+Pharm)\b",
    re.I,
)

_EXCLUDE_NON_HW_RE = re.compile(
    r"\b(?:NAION|vision\s+loss|wrongful\s+death|personal\s+injury|products?\s+liability|"
    r"medical\s+malpractice|Department\s+of\s+Corrections|State\s+of\s+[A-Z]{2}|"
    r"County\s+of\s+|Dignity\s+Health|Hospital\s+Association|Securities\s+Litigation|"
    r"Pension\s+Plan|Chapter\s+11|Debtor|Juul\s+Labs|vape|e-cigarette|vaporizer|"
    r"Federal\s+Trade\s+Commission|antitrust|class\s+action)\b",
    re.I,
)

_CASE_NUM_RE = re.compile(r"\bCase\s+(\d+:\d{2}-(?:cv|mc|md)-\d+(?:-[A-Z0-9]+)?)\b", re.I)
_COURT_RE = re.compile(
    r"(?:UNITED STATES DISTRICT COURT\s+(?:FOR THE\s+)?([A-Z\s.,]+?)(?:\s{2,}|CASE|C\.A\.|BRISTOL|NOVO|NOVARTIS|PFIZER|BAYER|BOEHRINGER|PLAINTIFF|\)|\n)|"
    r"(District of Delaware|District of New Jersey|Southern District of New York|Northern District of West Virginia|"
    r"District of Massachusetts|Northern District of California|Federal Circuit))",
    re.I,
)
_DOCKET_ID_RE = re.compile(r"/docket/(\d+)/")


def _strip_html(raw: str) -> str:
    txt = re.sub(r"<[^>]+>", " ", html.unescape(str(raw or "")))
    return " ".join(txt.split())


def _extract_court_name(text: str) -> str:
    m = _COURT_RE.search(text)
    if not m:
        return ""
    raw = (m.group(2) or m.group(1) or "").strip(" ,.)")
    if len(raw) > 80:
        raw = raw[:80].strip()
    return raw.title() if raw.isupper() else raw


def _parse_courtlistener_atom(xml_bytes: bytes) -> List[Dict[str, Any]]:
    root = ET.fromstring(xml_bytes)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    out: List[Dict[str, Any]] = []
    for entry in root.findall("a:entry", ns):
        title = " ".join((entry.findtext("a:title", "", ns) or "").split())
        link_el = entry.find("a:link", ns)
        href = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
        eid = (entry.findtext("a:id", "", ns) or "").strip()
        pub = (entry.findtext("a:published", "", ns) or entry.findtext("a:updated", "", ns) or "").strip()
        summary = _strip_html(entry.findtext("a:summary", "", ns) or "")
        url = href or eid
        if url.startswith("/"):
            url = "https://www.courtlistener.com" + url
        m_did = _DOCKET_ID_RE.search(url)
        docket_id = m_did.group(1) if m_did else hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
        out.append(
            {
                "docket_id": docket_id,
                "case_name": title,
                "docket_url": url,
                "filed_or_updated_date": pub[:10] if len(pub) >= 10 else pub,
                "summary": summary,
            }
        )
    return out


def _parse_courtlistener_v4_json(json_bytes: bytes) -> List[Dict[str, Any]]:
    doc = json.loads(json_bytes.decode("utf-8", errors="replace"))
    out: List[Dict[str, Any]] = []
    for item in doc.get("results") or []:
        if not isinstance(item, dict):
            continue
        did = str(item.get("docket_id") or item.get("id") or "")
        abs_url = str(item.get("docket_absolute_url") or item.get("absolute_url") or "")
        if abs_url.startswith("/"):
            abs_url = "https://www.courtlistener.com" + abs_url
        out.append(
            {
                "docket_id": did,
                "case_name": str(item.get("caseName") or item.get("case_name") or "").strip(),
                "case_number": str(item.get("docketNumber") or "").strip(),
                "court": str(item.get("court") or item.get("court_id") or "").strip(),
                "docket_url": abs_url,
                "filed_or_updated_date": str(item.get("dateFiled") or item.get("dateArgued") or "")[:10],
                "summary": _strip_html(str(item.get("snippet") or item.get("suitNature") or "")),
            }
        )
    return out


def _build_target_tokens(
    *,
    trade_names: Sequence[str],
    ingredients: Sequence[str],
    applicant: str,
    patent_ids: Sequence[str],
    drug_name_input: str,
) -> Tuple[List[str], List[str], List[str]]:
    drug_tokens: List[str] = []
    for raw in list(trade_names) + ([drug_name_input] if drug_name_input else []):
        cleaned = " ".join(str(raw or "").strip().split())
        if len(cleaned) >= 4 and cleaned.lower() not in [x.lower() for x in drug_tokens]:
            drug_tokens.append(cleaned)
    for ing in ingredients:
        for seg in str(ing or "").split(";"):
            first_word = seg.strip().split()[0] if seg.strip() else ""
            if len(first_word) >= 5 and first_word.lower() not in [x.lower() for x in drug_tokens]:
                drug_tokens.append(first_word)
    pat_tokens: List[str] = []
    for p in patent_ids[:4]:
        p_clean = str(p or "").strip().upper()
        if not p_clean:
            continue
        if p_clean not in pat_tokens:
            pat_tokens.append(p_clean)
        if p_clean.isdigit():
            comma = f"{int(p_clean):,}"
            if comma not in pat_tokens:
                pat_tokens.append(comma)
    app_tokens: List[str] = []
    if applicant:
        # Extract primary brand/holder stem (e.g. "BRISTOL-MYERS SQUIBB" -> "BRISTOL-MYERS")
        stem = re.sub(r"\b(INC|LLC|LTD|CORP|CORPORATION|COMPANY|CO|PHARMACEUTICALS|PHARMA|USA|LP|AG|GMBH|SA|NV|PLC)\.?\b", "", applicant, flags=re.I)
        stem = " ".join(stem.split()).strip(" ,.-")
        if len(stem) >= 4:
            app_tokens.append(stem)
    return drug_tokens[:6], pat_tokens[:8], app_tokens[:2]


def _score_hatch_waxman_entry(
    entry: Dict[str, Any],
    *,
    drug_tokens: Sequence[str],
    pat_tokens: Sequence[str],
    app_tokens: Sequence[str],
    query_origin: str,
) -> Optional[Dict[str, Any]]:
    """Deterministic Hatch-Waxman relevance scorer rejecting non-patent/tort/criminal/unrelated noise."""
    title = str(entry.get("case_name") or "").strip()
    summary = str(entry.get("summary") or "").strip()
    combined = f"{title} {summary}"
    if not title:
        return None
    if title.lower().startswith("united states v."):
        return None
    if _EXCLUDE_NON_HW_RE.search(combined):
        return None

    matched_terms: List[str] = []
    drug_hit = False
    pat_hit = False
    app_hit = False

    for dt in drug_tokens:
        if re.search(rf"\b{re.escape(dt)}\b", combined, re.I):
            drug_hit = True
            matched_terms.append(dt)
    for pt in pat_tokens:
        if pt in combined:
            pat_hit = True
            matched_terms.append(pt)
    for ap in app_tokens:
        if re.search(re.escape(ap), combined, re.I):
            app_hit = True
            matched_terms.append(ap)

    # Strict target-match guard: if neither drug, patent, nor applicant appears in title/summary,
    # ONLY accept if the query itself was a strict "271(e)(2)" search AND caption is pharma-vs-pharma!
    pharma_matches = _PHARMA_ENTITY_RE.findall(title)
    is_vs_pharma = (" v. " in title.lower() or "in re:" in title.lower()) and len(pharma_matches) >= 1
    hw_signals: List[str] = []
    for label, rx in _HW_STRONG_PATTERNS:
        if rx.search(combined):
            hw_signals.append(label)

    # Must match the target drug/patent/applicant OR be an In-Re Patent Litigation on the drug
    if not (drug_hit or pat_hit or (app_hit and (hw_signals or "271" in query_origin))):
        return None

    # Must have genuine Hatch-Waxman / pharma patent litigation indicator
    if query_origin == "patent_exact":
        if not (is_vs_pharma and (hw_signals or drug_hit or app_hit or "delaware" in combined.lower() or "new jersey" in combined.lower())):
            return None
    else:
        if not (hw_signals or (is_vs_pharma and ("patent" in title.lower() or "271" in query_origin))):
            return None

    matched_terms.extend(s for s in hw_signals if s not in matched_terms)
    confidence = "HIGH" if (
        ("271(e)(2)" in hw_signals or "Hatch-Waxman" in hw_signals or "Paragraph IV" in hw_signals or "Patent Litigation" in hw_signals)
        or (is_vs_pharma and (drug_hit or pat_hit) and (app_hit or "271" in query_origin))
    ) else "MEDIUM"

    case_num = str(entry.get("case_number") or "")
    if not case_num:
        m_cn = _CASE_NUM_RE.search(summary)
        if m_cn:
            case_num = m_cn.group(1)
    court = str(entry.get("court") or "") or _extract_court_name(summary)

    return {
        "docket_id": str(entry.get("docket_id") or ""),
        "case_name": title,
        "case_number": case_num,
        "court": court,
        "filed_or_updated_date": str(entry.get("filed_or_updated_date") or ""),
        "docket_url": str(entry.get("docket_url") or ""),
        "matched_terms": matched_terms[:10],
        "hatch_waxman_confidence": confidence,
        "snippet": summary[:260],
    }


def query_courtlistener_hatch_waxman(
    *,
    trade_names: Sequence[str],
    ingredients: Sequence[str],
    applicant: str,
    patent_ids: Sequence[str],
    drug_name_input: str,
    include_opinions: bool = False,
    api_token: str = "",
    http_get_fn: Callable[..., Tuple[int, bytes, Dict[str, str], str]] = _http_get_bytes,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Live query against official CourtListener RECAP Atom feed (or REST v4 if BYOK token provided)."""
    drug_tokens, pat_tokens, app_tokens = _build_target_tokens(
        trade_names=trade_names,
        ingredients=ingredients,
        applicant=applicant,
        patent_ids=patent_ids,
        drug_name_input=drug_name_input,
    )

    queries: List[Tuple[str, str, str]] = []  # (origin, search_type, query_str)
    # 1. Primary Hatch-Waxman statutory search on active ingredient (highest precision/recall)
    primary_ing = ""
    if ingredients:
        primary_ing = ingredients[0].split(";")[0].strip().split()[0].lower()
    primary_trade = trade_names[0].strip() if trade_names else drug_name_input.strip()

    if primary_ing and len(primary_ing) >= 4:
        queries.append(("ingredient_271e2", "r", f'"{primary_ing}" "271(e)(2)"'))
    if primary_trade and len(primary_trade) >= 4 and primary_trade.lower() != primary_ing:
        queries.append(("trade_patent", "r", f'"{primary_trade}" "Patent Litigation"'))
    # 2. Targeted patent-number query (first unexpired or requested patent)
    comma_pats = [p for p in pat_tokens if "," in p]
    if comma_pats:
        queries.append(("patent_exact", "r", f'"{comma_pats[0]}" patent'))
    elif pat_tokens:
        queries.append(("patent_exact", "r", f'"{pat_tokens[0]}" patent'))
    if include_opinions and primary_ing:
        queries.append(("opinions_271e2", "o", f'"{primary_ing}" "271(e)(2)"'))

    # Keep query count bounded (<=3 concurrent workers) for speed & 96 MB RLIMIT_AS
    queries = queries[:3]
    use_v4 = bool(api_token.strip())
    channel = "courtlistener_rest_v4" if use_v4 else "courtlistener_recap_atom"

    def _run_one(item: Tuple[str, str, str]) -> Tuple[str, str, int, List[Dict[str, Any]], str]:
        origin, stype, q_str = item
        if use_v4:
            url = COURTLISTENER_V4_SEARCH + "?" + urllib.parse.urlencode({"q": q_str, "type": stype})
            st, raw, _, err = http_get_fn(
                url,
                allowed_hosts=ALLOWED_CL_HOSTS,
                max_bytes=MAX_CL_BODY_BYTES,
                timeout=CL_TIMEOUT_SEC,
                headers={"Authorization": f"Token {api_token.strip()}", "Accept": "application/json"},
                retries=1,
            )
            if st == 200 and raw:
                try:
                    return origin, q_str, st, _parse_courtlistener_v4_json(raw), ""
                except Exception as exc:
                    return origin, q_str, st, [], f"JSON_PARSE:{exc}"
            return origin, q_str, st, [], err

        url = COURTLISTENER_ATOM_BASE + "?" + urllib.parse.urlencode({"q": q_str, "type": stype})
        st, raw, _, err = http_get_fn(
            url,
            allowed_hosts=ALLOWED_CL_HOSTS,
            max_bytes=MAX_CL_BODY_BYTES,
            timeout=CL_TIMEOUT_SEC,
            headers={"Accept": "application/atom+xml,application/xml,*/*"},
            retries=0,
        )
        if st == 200 and raw:
            try:
                return origin, q_str, st, _parse_courtlistener_atom(raw), ""
            except Exception as exc:
                return origin, q_str, st, [], f"ATOM_PARSE:{exc}"
        return origin, q_str, st, [], err

    _set_compact_thread_stack()
    raw_results: List[Tuple[str, str, int, List[Dict[str, Any]], str]] = []
    if len(queries) <= 1:
        for q in queries:
            raw_results.append(_run_one(q))
    else:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="pd010-cl") as pool:
            futs = [pool.submit(_run_one, q) for q in queries]
            for fut in futs:
                raw_results.append(fut.result())

    any_http_ok = False
    http_errors: List[Dict[str, Any]] = []
    raw_scanned = 0
    dockets_by_id: Dict[str, Dict[str, Any]] = {}

    for origin, q_str, st, entries, err in raw_results:
        if st == 200 and not err:
            any_http_ok = True
        else:
            http_errors.append({"origin": origin, "http_status": st, "error": err[:120]})
        raw_scanned += len(entries)
        for entry in entries:
            scored = _score_hatch_waxman_entry(
                entry,
                drug_tokens=drug_tokens,
                pat_tokens=pat_tokens,
                app_tokens=app_tokens,
                query_origin=origin,
            )
            if not scored:
                continue
            did = scored["docket_id"]
            if did not in dockets_by_id:
                scored["filings_matched"] = 1
                scored["source_channel"] = channel
                dockets_by_id[did] = scored
            else:
                existing = dockets_by_id[did]
                existing["filings_matched"] = int(existing.get("filings_matched") or 1) + 1
                for term in scored["matched_terms"]:
                    if term not in existing["matched_terms"]:
                        existing["matched_terms"].append(term)
                if scored["hatch_waxman_confidence"] == "HIGH":
                    existing["hatch_waxman_confidence"] = "HIGH"
                if scored["filed_or_updated_date"] > existing.get("filed_or_updated_date", ""):
                    existing["filed_or_updated_date"] = scored["filed_or_updated_date"]
                if not existing.get("case_number") and scored.get("case_number"):
                    existing["case_number"] = scored["case_number"]
                if not existing.get("court") and scored.get("court"):
                    existing["court"] = scored["court"]

    dockets = sorted(
        dockets_by_id.values(),
        key=lambda d: (
            0 if d["hatch_waxman_confidence"] == "HIGH" else 1,
            d.get("filed_or_updated_date") or "",
        ),
        reverse=False,
    )
    # Sort HIGH confidence first, then newest filing date descending
    dockets.sort(
        key=lambda d: (
            0 if d["hatch_waxman_confidence"] == "HIGH" else 1,
            -(int(d["filed_or_updated_date"].replace("-", "")) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.get("filed_or_updated_date") or "") else 0),
        )
    )
    dockets = dockets[:MAX_DOCKETS_RETURNED]

    meta = {
        "channel": channel,
        "queries_executed": [q[2] for q in queries],
        "raw_entries_scanned": raw_scanned,
        "verified_dockets_count": len(dockets),
        "http_ok": any_http_ok or not queries,
        "errors": http_errors,
    }
    return dockets, meta


# ---------------------------------------------------------------------------
# Deterministic Entry-Clearance Verdict Engine (CLEAR | GATED | LITIGATED)
# ---------------------------------------------------------------------------


def compute_entry_clearance_verdict(
    *,
    ob_data: Dict[str, Any],
    piv_certifications: Sequence[Dict[str, Any]],
    exclusivity_blocks: Sequence[Dict[str, Any]],
    hatch_waxman_dockets: Sequence[Dict[str, Any]],
    ref_date: date,
) -> Tuple[str, Dict[str, Any]]:
    active_exclusivities = [e for e in exclusivity_blocks if e.get("is_active")]
    active_505b2_sub_blocks = [e for e in active_exclusivities if e.get("blocks_505b2_submission")]
    active_505b2_app_blocks = [e for e in active_exclusivities if e.get("blocks_505b2_approval")]
    ob_sum = ob_data.get("orange_book_summary") or {}
    active_patents_count = int(ob_sum.get("active_patents_count") or 0)
    active_piv = [p for p in piv_certifications if p.get("is_active_challenge")]

    blocking_factors: List[str] = []
    if hatch_waxman_dockets:
        blocking_factors.append(f"{len(hatch_waxman_dockets)} verified Hatch-Waxman federal litigation docket(s)")
    if active_piv:
        blocking_factors.append(f"{len(active_piv)} active FDA Paragraph IV certification challenge(s)")
    if active_exclusivities:
        codes = sorted({str(e.get("exclusivity_code")) for e in active_exclusivities})
        blocking_factors.append(f"{len(active_exclusivities)} active Orange Book exclusivity block(s): {', '.join(codes[:6])}")
    if active_patents_count > 0:
        blocking_factors.append(
            f"{active_patents_count} unexpired Orange Book patent(s) (latest expiry {ob_sum.get('latest_patent_expiry') or 'unknown'})"
        )

    if hatch_waxman_dockets or active_piv:
        verdict = "LITIGATED"
        pathway_notes = (
            "Active Hatch-Waxman litigation and/or active Paragraph IV patent challenge detected; "
            "505(b)(2) or ANDA entry requires Paragraph IV certification / design-around FTO and "
            "30-month statutory stay / 180-day exclusivity clearance analysis."
        )
    elif active_exclusivities or active_patents_count > 0:
        verdict = "GATED"
        pathway_notes = (
            "No active Hatch-Waxman litigation detected, but entry is gated by unexpired FDA Orange Book "
            "exclusivity and/or listed patents (evaluate NCE-1 filing window, section viii carve-out, or 505(b)(2) design-around)."
        )
    else:
        verdict = "CLEAR"
        pathway_notes = (
            "Zero active Orange Book exclusivities, zero unexpired listed patents, zero active Paragraph IV challenges, "
            "and zero verified Hatch-Waxman litigation dockets as of reference_date."
        )

    # Earliest unblocked 505(b)(2) submission date (NCE / GAIN block submission; NCE-1 allows PIV filing)
    sub_dates: List[str] = [ref_date.isoformat()]
    for e in active_505b2_sub_blocks:
        d_str = str(e.get("nce_minus_1_filing_date") or e.get("exclusivity_date") or "")
        if d_str and d_str > ref_date.isoformat():
            sub_dates.append(d_str)
    earliest_sub = max(sub_dates)

    # Earliest unblocked 505(b)(2) approval date (exclusivities + unexpired patents)
    app_dates: List[str] = [earliest_sub]
    for e in active_505b2_app_blocks:
        d_str = str(e.get("exclusivity_date") or "")
        if d_str and d_str > ref_date.isoformat():
            app_dates.append(d_str)
    latest_pat = str(ob_sum.get("latest_patent_expiry") or "")
    if active_patents_count > 0 and latest_pat > ref_date.isoformat():
        app_dates.append(latest_pat)
    earliest_app = max(app_dates)

    rationale = {
        "verdict": verdict,
        "active_hatch_waxman_dockets_count": len(hatch_waxman_dockets),
        "active_piv_challenges_count": len(active_piv),
        "historical_piv_records_count": len(piv_certifications),
        "active_exclusivity_blocks_count": len(active_exclusivities),
        "active_unexpired_patents_count": active_patents_count,
        "earliest_unblocked_505b2_submission_date": earliest_sub,
        "earliest_unblocked_505b2_approval_date": earliest_app,
        "blocking_factors": blocking_factors,
        "pathway_notes": pathway_notes,
    }
    return verdict, rationale


# ---------------------------------------------------------------------------
# ArchiveCache (100% Live / 10% Repeat Discount)
# ---------------------------------------------------------------------------


def _cache_get(db_path: Path, cache_key: str, now_epoch: float) -> Optional[Dict[str, Any]]:
    _ensure_db(db_path)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        row = conn.execute(
            "SELECT payload_json, payload_sha256, cached_at_epoch, cached_at_utc, ttl_sec "
            "FROM archive_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
    if not row:
        return None
    payload_json, orig_sha, cached_at_epoch, cached_at_utc, ttl_sec = row
    age = max(0.0, now_epoch - float(cached_at_epoch))
    if age > float(ttl_sec):
        return None
    payload = json.loads(payload_json)
    if not isinstance(payload, dict) or not payload.get("ok"):
        return None
    return {
        "payload": payload,
        "original_payload_sha256": str(orig_sha),
        "cached_at_utc": str(cached_at_utc),
        "age_sec": int(round(age)),
        "ttl_sec": int(ttl_sec),
    }


def _cache_put(
    db_path: Path,
    cache_key: str,
    appl_no: str,
    payload: Dict[str, Any],
    payload_sha256: str,
    now_epoch: float,
    now_iso: str,
    ttl_sec: int,
) -> None:
    if not payload.get("ok"):
        return
    _ensure_db(db_path)
    encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    with _DB_LOCK:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
            conn.execute(
                """
                INSERT INTO archive_cache
                    (cache_key, appl_no, payload_json, payload_sha256, cached_at_epoch, cached_at_utc, ttl_sec)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    appl_no=excluded.appl_no,
                    payload_json=excluded.payload_json,
                    payload_sha256=excluded.payload_sha256,
                    cached_at_epoch=excluded.cached_at_epoch,
                    cached_at_utc=excluded.cached_at_utc,
                    ttl_sec=excluded.ttl_sec
                """,
                (cache_key, appl_no, encoded, payload_sha256, float(now_epoch), now_iso, int(ttl_sec)),
            )
            conn.commit()


# ---------------------------------------------------------------------------
# Main Stateless Causal Hand Entrypoint (`handle(inputs, ctx=None) -> dict`)
# ---------------------------------------------------------------------------


def handle(inputs: Any, ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Execute PD-010 FDA 505(b)(2) Exclusivity, Paragraph IV & Hatch-Waxman Witness."""
    _set_compact_thread_stack()
    ctx = ctx if isinstance(ctx, dict) else {}

    if not isinstance(inputs, Mapping):
        return _fail("INVALID_INPUT_TYPE", f"Expected JSON object, got {type(inputs).__name__}.")

    unknown = sorted(set(inputs.keys()) - _ALLOWED_INPUT_KEYS - _FRAMEWORK_RESERVED_KEYS)
    if unknown:
        return _fail("UNKNOWN_INPUT_KEYS", f"Disallowed input key(s): {', '.join(unknown[:8])}")

    try:
        appl_no = normalize_appl_no(inputs.get("appl_no"))
        patent_ob_id, patent_comma = normalize_patent_id(inputs.get("patent_id"))
        drug_name_in = normalize_drug_name(inputs.get("drug_name"))
    except ValueError as exc:
        return _fail("INVALID_IDENTIFIER", str(exc))

    if not (appl_no or patent_ob_id or drug_name_in):
        return _fail(
            "MISSING_TARGET_IDENTIFIER",
            "Provide at least one of appl_no (e.g. '022549'), patent_id (e.g. 'US8387612B2'), or drug_name (e.g. 'ADASUVE').",
        )

    raw_ref = inputs.get("reference_date")
    if raw_ref is not None and str(raw_ref).strip():
        ref_date = parse_date_flexible(raw_ref)
        if ref_date is None:
            return _fail("INVALID_REFERENCE_DATE", f"Could not parse reference_date: {raw_ref!r}", appl_no=appl_no, drug_name=drug_name_in)
    else:
        ref_date = datetime.now(timezone.utc).date()

    include_opinions = bool(inputs.get("include_opinions", False))
    include_tsa = bool(inputs.get("include_tsa", True))
    include_tsr_base64 = bool(inputs.get("include_tsr_base64", True))
    force_live = bool(inputs.get("force_live", False))
    force_refresh_fda = bool(inputs.get("force_refresh_fda", False))
    use_runner_tsa = bool(inputs.get("use_runner_tsa", True))
    cl_api_token = str(inputs.get("courtlistener_api_token") or os.environ.get("COURTLISTENER_API_TOKEN") or "").strip()

    try:
        ttl_sec = int(inputs.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC))
    except (TypeError, ValueError):
        return _fail("INVALID_CACHE_TTL", "cache_ttl_sec must be an integer.", appl_no=appl_no, drug_name=drug_name_in)
    ttl_sec = max(MIN_CACHE_TTL_SEC, min(MAX_CACHE_TTL_SEC, ttl_sec))

    db_path = Path(ctx["cache_db_path"]) if ctx.get("cache_db_path") else _resolve_default_cache_path()
    seed_path = Path(ctx["ed25519_seed_path"]) if ctx.get("ed25519_seed_path") else None
    http_get_fn = ctx.get("http_get_fn") or _http_get_bytes
    tsa_post_fn = ctx.get("tsa_post_fn")
    sibling_tsa_fn = ctx.get("sibling_tsa_fn")

    now_epoch = time.time()
    now_iso = utc_now_iso()

    # Check SQLite WAL ArchiveCache (10% repeat pricing)
    cache_key = canonical_sha256(
        {
            "v": SCHEMA_VERSION,
            "appl_no": appl_no,
            "patent_ob_id": patent_ob_id,
            "drug_name": drug_name_in.upper(),
            "reference_date": ref_date.isoformat(),
            "include_opinions": include_opinions,
            "include_tsa": include_tsa,
        }
    )
    if not force_live and not force_refresh_fda:
        cached = _cache_get(db_path, cache_key, now_epoch)
        if cached is not None:
            out = json.loads(json.dumps(cached["payload"]))
            if not include_tsr_base64 and isinstance(out.get("witness", {}).get("tsa"), dict):
                out["witness"]["tsa"].pop("tsr_base64", None)
            out["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "sqlite_wal_archive_cache",
                "discount_pct": 90,
                "ttl_sec": cached["ttl_sec"],
                "age_sec": cached["age_sec"],
                "cached_at_utc": cached["cached_at_utc"],
                "original_payload_sha256": cached["original_payload_sha256"],
            }
            out["billing"] = {
                "verified_only": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "pricing_tier": "archive_cache_10pct",
                "discount_pct": 90,
                "currency": "USD_MICROS",
                "x402_network": X402_NETWORK,
            }
            return out

    # Step 1: Ensure both daily FDA authoritative tables (Orange Book ZIP + PIV XLSX) are loaded
    ob_meta, ob_err, ob_st = ensure_fda_orange_book_loaded(
        db_path, now_epoch=now_epoch, now_iso=now_iso, force_refresh=force_refresh_fda, http_get_fn=http_get_fn
    )
    if ob_meta is None:
        return _fail("FDA_ORANGE_BOOK_UNAVAILABLE", ob_err, appl_no=appl_no, drug_name=drug_name_in, http_status=ob_st)

    piv_meta, piv_err, piv_st = ensure_fda_piv_loaded(
        db_path, now_epoch=now_epoch, now_iso=now_iso, force_refresh=force_refresh_fda, http_get_fn=http_get_fn
    )
    if piv_meta is None:
        return _fail("FDA_PIV_LIST_UNAVAILABLE", piv_err, appl_no=appl_no, drug_name=drug_name_in, http_status=piv_st)

    # Step 2: Indexed relational join on Orange Book + PIV List
    ob_data = query_orange_book(
        db_path, appl_no=appl_no, patent_ob_id=patent_ob_id, drug_name=drug_name_in, ref_date=ref_date
    )

    resolved_appl_no = ob_data.get("appl_no") or appl_no
    trade_names = list(ob_data.get("trade_names") or ([] if not drug_name_in else [drug_name_in]))
    ingredients = list(ob_data.get("ingredients") or [])
    applicant = str(ob_data.get("applicant") or "")
    exclusivity_blocks = list(ob_data.get("exclusivity_blocks") or [])

    piv_certs = query_piv_certifications(
        db_path,
        appl_no=resolved_appl_no,
        trade_names=trade_names,
        ingredients=ingredients,
        drug_name_input=drug_name_in,
        ref_date=ref_date,
    )

    # If Orange Book missed by drug_name/appl_no, check whether PIV matched an appl_no we can back-join!
    if not ob_data.get("found") and piv_certs:
        piv_appl = str(piv_certs[0].get("appl_no") or "")
        if piv_appl:
            ob_retry = query_orange_book(
                db_path, appl_no=piv_appl, patent_ob_id=patent_ob_id, drug_name=drug_name_in, ref_date=ref_date
            )
            if ob_retry.get("found"):
                ob_data = ob_retry
                resolved_appl_no = ob_data["appl_no"]
                trade_names = list(ob_data.get("trade_names") or trade_names)
                ingredients = list(ob_data.get("ingredients") or ingredients)
                applicant = str(ob_data.get("applicant") or "")
                exclusivity_blocks = list(ob_data.get("exclusivity_blocks") or [])

    # Collect target patent numbers (requested patent + Orange Book listed patents)
    target_patents: List[str] = []
    if patent_ob_id:
        target_patents.append(patent_ob_id)
    ob_patents = (ob_data.get("orange_book_summary") or {}).get("patents") or []
    # Prioritize unexpired patents first, then expired
    for p in sorted(ob_patents, key=lambda x: (0 if x.get("is_active") else 1, x.get("patent_no") or "")):
        pno = str(p.get("patent_no") or "")
        if pno and pno not in target_patents:
            target_patents.append(pno)

    # Step 3: Fail-closed early if caller's identifier does not exist in FDA Orange Book OR PIV
    # (prevents wasting CourtListener queries on bogus appl_no/drug_name; if patent_id only, still probe CourtListener!)
    if not ob_data.get("found") and not piv_certs and not patent_ob_id:
        return _fail(
            "NO_MATCH_IN_FDA_ORANGE_BOOK_OR_PIV",
            f"No FDA Orange Book or Paragraph IV record matched appl_no={appl_no!r}, drug_name={drug_name_in!r}.",
            appl_no=appl_no,
            drug_name=drug_name_in,
        )

    # Step 4: Live CourtListener / RECAP Hatch-Waxman Federal Patent Litigation Lookup
    dockets, cl_meta = query_courtlistener_hatch_waxman(
        trade_names=trade_names,
        ingredients=ingredients,
        applicant=applicant,
        patent_ids=target_patents,
        drug_name_input=drug_name_in,
        include_opinions=include_opinions,
        api_token=cl_api_token,
        http_get_fn=http_get_fn,
    )
    if not cl_meta.get("http_ok"):
        err_detail = str(cl_meta.get("errors") or "CourtListener unreachable")
        return _fail(
            "COURTLISTENER_UPSTREAM_UNAVAILABLE",
            f"CourtListener / RECAP upstream failed: {err_detail}",
            appl_no=resolved_appl_no,
            drug_name=trade_names[0] if trade_names else drug_name_in,
            http_status=503,
        )

    # Verified-Only gate: if ALL THREE authoritative sources returned zero matches -> fail-closed $0
    if not ob_data.get("found") and not piv_certs and not dockets:
        return _fail(
            "NO_MATCH_ACROSS_AUTHORITATIVE_SOURCES",
            f"Zero matches across FDA Orange Book, FDA Paragraph IV List, and CourtListener RECAP for "
            f"appl_no={appl_no!r}, patent_id={patent_ob_id!r}, drug_name={drug_name_in!r}.",
            appl_no=appl_no,
            drug_name=drug_name_in,
        )

    # Step 5: Deterministic Clearance Verdict
    verdict, rationale = compute_entry_clearance_verdict(
        ob_data=ob_data,
        piv_certifications=piv_certs,
        exclusivity_blocks=exclusivity_blocks,
        hatch_waxman_dockets=dockets,
        ref_date=ref_date,
    )

    resolved_drug_name = (
        ob_data.get("drug_name")
        or (piv_certs[0].get("rld_name") or piv_certs[0].get("drug_name") if piv_certs else "")
        or drug_name_in
    )

    substantive_payload = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "appl_no": resolved_appl_no,
        "appl_type": ob_data.get("appl_type", ""),
        "drug_name": resolved_drug_name,
        "active_ingredient": ob_data.get("active_ingredient", ""),
        "applicant": applicant,
        "reference_date": ref_date.isoformat(),
        "query": {
            "appl_no": appl_no,
            "patent_id": patent_ob_id,
            "patent_comma": patent_comma,
            "drug_name": drug_name_in,
        },
        "orange_book_summary": ob_data.get("orange_book_summary") or {},
        "piv_certifications": piv_certs,
        "exclusivity_blocks": exclusivity_blocks,
        "hatch_waxman_dockets": dockets,
        "entry_clearance_verdict": verdict,
        "verdict_rationale": rationale,
        "sources": {
            "fda_orange_book": ob_meta,
            "fda_piv_list": piv_meta,
            "courtlistener_recap": cl_meta,
        },
    }

    # Step 6: Dual Cryptographic Witness (Canonical SHA-256 + RFC 8032 Ed25519 + Sibling/Multi-TSA RFC 3161)
    payload_sha256 = canonical_sha256(substantive_payload)
    ed_sig = sign_witness_ed25519(payload_sha256, seed_path=seed_path)
    if not ed_sig.get("signed"):
        return _fail(
            "ED25519_SIGNING_FAILED",
            str(ed_sig.get("error") or "Ed25519 witness failed"),
            appl_no=resolved_appl_no,
            drug_name=resolved_drug_name,
        )

    composed_nodes: List[Dict[str, Any]] = []
    if include_tsa:
        tsa_res = issue_rfc3161_timestamp(
            payload_sha256,
            include_tsr_base64=include_tsr_base64,
            use_runner_tsa=use_runner_tsa,
            tsa_post_fn=tsa_post_fn,
            sibling_tsa_fn=sibling_tsa_fn,
        )
        if not tsa_res.get("ok"):
            return _fail(
                "RFC3161_TSA_FAILED",
                f"Multi-TSA RFC 3161 witness failed: {tsa_res.get('error')}",
                appl_no=resolved_appl_no,
                drug_name=resolved_drug_name,
                http_status=503,
            )
        used_sib = str(tsa_res.get("source") or "").startswith("sibling_card:")
        composed_nodes.append(
            {
                "card_id": SIBLING_TSA_CARD_ID,
                "used": used_sib,
                "source": tsa_res.get("source", ""),
                "tsa_provider": tsa_res.get("tsa_provider", ""),
            }
        )
    else:
        tsa_res = {"ok": False, "skipped": True, "reason": "include_tsa=false"}

    result: Dict[str, Any] = {
        "ok": True,
        **substantive_payload,
        "composed_nodes": composed_nodes,
        "archive_cache": {
            "enabled": True,
            "cache_hit": False,
            "hit_source": "live",
            "discount_pct": 0,
            "ttl_sec": ttl_sec,
            "cached_at_utc": now_iso,
            "original_payload_sha256": payload_sha256,
        },
        "billing": {
            "verified_only": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "paid_micros": LIST_PRICE_MICROS,
            "pricing_tier": "live_100pct",
            "discount_pct": 0,
            "currency": "USD_MICROS",
            "x402_network": X402_NETWORK,
        },
        "witness": {
            "sha256": payload_sha256,
            "ed25519": ed_sig,
            "tsa": tsa_res,
        },
    }

    _cache_put(db_path, cache_key, resolved_appl_no, result, payload_sha256, now_epoch, now_iso, ttl_sec)
    return result
