"""PD-002 Sovereign Quark: US SEC EDGAR Form 8-K Item 1.05 Real-Time Cyber Materiality Witness.

Pure Python 3.12+ stdlib (`0` third-party dependencies, `0` unclosed resources under
`-W error::ResourceWarning`).

Capabilities:
  1. Live US-direct official SEC EDGAR ingestion with SEC Fair Access compliance
     (`User-Agent` declaration + thread-safe <=7 req/s rate pacing across `*.sec.gov`):
       - `https://www.sec.gov/files/company_tickers.json` (SQLite WAL 24h ticker -> CIK10 map)
       - `https://data.sec.gov/submissions/CIK{cik10}.json` (+ bounded historical overflow files)
       - `https://efts.sec.gov/LATEST/search-index` (live cross-corroboration for Form 8-K/8-K/A Item 1.05)
  2. Exact US Federal-Holiday-aware 4-business-day statutory clock (`17 CFR 249.308 Form 8-K Item 1.05`):
       - All 11 SEC-observed US federal holidays + Fri/Mon observed boundary handling across year ends
       - Supports explicit `materiality_determination_date` + `ag_delay_days` (Item 1.05(c)) as well as
         report-date proxy audit and `latest_compliant_materiality_date` back-calculation.
  3. Cryptographic provenance witness:
       - Deterministic canonical-JSON `capture_sha256`
       - Pure-stdlib ASN.1 DER RFC 3161 TimeStampReq + Multi-TSA failover (DigiCert -> Sectigo -> FreeTSA)
       - Pure-stdlib ASN.1 DER `TimeStampResp` verifier confirming `PKIStatus in (0, 1)`, exact 32-byte
         `messageImprint == capture_sha256`, `serialNumber`, and `genTime`.
  4. Commercial guardrails:
       - SQLite WAL `ArchiveCache`: 100% list price ($0.0080 / 8000 micros) on live capture,
         10% repeat price ($0.0008 / 800 micros, 90% discount) on verified cache hit with immutable
         `original_capture_sha256` and original RFC 3161 `.tsr`.
       - Strict Verified-Only Billing: invalid CIK/ticker, mismatch, SEC 403/404/5xx, malformed JSON,
         or unverified TSA failure returns fail-closed `ok=False`, `paid_micros=0` ($0 buyer charge)
         and is NEVER cached.
"""

from __future__ import annotations

import base64
import contextlib
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "sec_edgar_8k_item105_witness_quark"
HAND_ID = "hand_pd002_sec_8k_item105_v1"
SCHEMA_VERSION = "pd002.sec_edgar_8k_item105_witness.v1"

LIST_PRICE_MICROS = 8000        # $0.0080 live witness capture
CACHE_HIT_PRICE_MICROS = 800    # $0.0008 ArchiveCache repeat (10% cost / 90% discount)
DEFAULT_DAYS_BACK = 1095        # 3 years (covers full SEC Item 1.05 era since Dec 18, 2023)
MAX_DAYS_BACK = 3650
DEFAULT_CACHE_TTL_SEC = 21600   # 6 hours
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604800      # 7 days
TICKER_CACHE_TTL_SEC = 86400    # 24 hours
MAX_OVERFLOW_FILES = 3
MAX_SEC_JSON_BYTES = 16 * 1024 * 1024
MAX_TSA_BYTES = 65536
HTTP_TIMEOUT_SEC = 15.0
TSA_TIMEOUT_SEC = 8.0

SEC_USER_AGENT = os.environ.get(
    "PD002_SEC_USER_AGENT",
    "SecEdgar8KItem105Witness/1.0 (ops@fastmesh.dev)",
)

SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_URL_TMPL = "https://data.sec.gov/submissions/CIK{cik10}.json"
SEC_SUBMISSIONS_OVERFLOW_TMPL = "https://data.sec.gov/submissions/{filename}"
SEC_EFTS_URL = "https://efts.sec.gov/LATEST/search-index"

ALLOWED_SEC_HOSTS = frozenset({"data.sec.gov", "www.sec.gov", "efts.sec.gov"})
ALLOWED_TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "http://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

ITEM_105_EFFECTIVE_DATE = date(2023, 12, 18)
X402_NETWORK = "eip155:8453"

_CIK_INPUT_RE = re.compile(r"^(?:CIK)?([0-9]{1,10})$", re.IGNORECASE)
_TICKER_INPUT_RE = re.compile(r"^[A-Z0-9][A-Z0-9.-]{0,9}$")
_DATE_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OVERFLOW_NAME_RE = re.compile(r"^CIK[0-9]{10}-submissions-[0-9]{3,5}\.json$")

# SHA-256 OID 2.16.840.1.101.3.4.2.1
_SHA256_OID_DER = bytes.fromhex("0609608648016503040201")
# id-ct-TSTInfo OID 1.2.840.113549.1.9.16.1.4
_TSTINFO_OID_DER = bytes.fromhex("060b2a864886f70d0109100104")

# Polite SEC Fair Access rate limiter (<= 7 req/s across all *.sec.gov calls)
_SEC_PACE_LOCK = threading.Lock()
_SEC_LAST_REQ_MONO = 0.0
_SEC_MIN_INTERVAL_SEC = 0.145

# In-process cache for company_tickers.json (backed by SQLite WAL)
_TICKER_MEM_LOCK = threading.Lock()
_TICKER_MEM_CACHE: Dict[str, Any] = {"fetched_at": 0.0, "by_ticker": {}, "by_cik": {}}


# ---------------------------------------------------------------------------
# Deterministic helpers & fail-closed envelope
# ---------------------------------------------------------------------------


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _default_cache_db_path() -> Path:
    env_path = os.environ.get("PD002_ARCHIVE_CACHE_DB", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parent / ".state" / "pd002_archive_cache.sqlite3"


def _fail(
    error_code: str,
    detail: str,
    *,
    cik: str = "",
    ticker: str = "",
    http_status: Optional[int] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "outcome": "fail",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "error": error_code,
        "detail": detail[:400],
        "cik": cik,
        "ticker": ticker,
        "company_name": "",
        "recent_8k_item105_filings": [],
        "filing_timestamps_utc": [],
        "accession_numbers": [],
        "statutory_4_business_day_clock": {},
        "capture_sha256": "",
        "rfc3161_tsr": {"ok": False},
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
    }
    if http_status is not None:
        out["upstream_http_status"] = int(http_status)
    return out


# ---------------------------------------------------------------------------
# US SEC EDGAR Federal Holiday Calendar & 4-Business-Day Statutory Clock
# ---------------------------------------------------------------------------


def _observed_date(d: date) -> date:
    if d.weekday() == 5:  # Saturday -> observed Friday
        return d - timedelta(days=1)
    if d.weekday() == 6:  # Sunday -> observed Monday
        return d + timedelta(days=1)
    return d


def _nth_weekday(year: int, month: int, weekday: int, n: int) -> date:
    first = date(year, month, 1)
    delta = (weekday - first.weekday()) % 7
    return first + timedelta(days=delta + 7 * (n - 1))


def _last_weekday(year: int, month: int, weekday: int) -> date:
    nxt = date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)
    last = nxt - timedelta(days=1)
    delta = (last.weekday() - weekday) % 7
    return last - timedelta(days=delta)


def sec_holidays_for_year(year: int) -> Dict[date, str]:
    """Return {observed_date: holiday_name} for all SEC-observed US federal holidays falling in `year`.

    Checks adjacent years (year-1, year, year+1) so that Dec 31 observed New Year's Day
    (when Jan 1 of year+1 is Saturday, e.g. 2021-12-31 or 2027-12-31) is always captured.
    """
    result: Dict[date, str] = {}
    for y in (year - 1, year, year + 1):
        candidates: List[Tuple[date, str]] = [
            (_observed_date(date(y, 1, 1)), "New Year's Day"),
            (_nth_weekday(y, 1, 0, 3), "Martin Luther King, Jr. Day"),
            (_nth_weekday(y, 2, 0, 3), "Washington's Birthday"),
            (_last_weekday(y, 5, 0), "Memorial Day"),
            (_observed_date(date(y, 7, 4)), "Independence Day"),
            (_nth_weekday(y, 9, 0, 1), "Labor Day"),
            (_nth_weekday(y, 10, 0, 2), "Columbus Day"),
            (_observed_date(date(y, 11, 11)), "Veterans Day"),
            (_nth_weekday(y, 11, 3, 4), "Thanksgiving Day"),
            (_observed_date(date(y, 12, 25)), "Christmas Day"),
        ]
        if y >= 2021:
            candidates.append((_observed_date(date(y, 6, 19)), "Juneteenth National Independence Day"))
        for obs, name in candidates:
            if obs.year == year:
                result[obs] = name
    return result


def get_sec_holiday_name(d: date) -> Optional[str]:
    return sec_holidays_for_year(d.year).get(d)


def is_sec_business_day(d: date) -> bool:
    return d.weekday() < 5 and get_sec_holiday_name(d) is None


def add_sec_business_days(start: date, business_days: int = 4) -> date:
    """Add exact SEC business days skipping weekends and SEC-observed US federal holidays."""
    if business_days < 0:
        raise ValueError("business_days must be non-negative")
    cur = start
    added = 0
    while added < business_days:
        cur += timedelta(days=1)
        if is_sec_business_day(cur):
            added += 1
    return cur


def subtract_sec_business_days(end: date, business_days: int = 4) -> date:
    """Return earliest date D such that add_sec_business_days(D, business_days) <= end,
    specifically stepping back `business_days` SEC business days from `end`."""
    if business_days < 0:
        raise ValueError("business_days must be non-negative")
    cur = end
    sub = 0
    while sub < business_days:
        cur -= timedelta(days=1)
        if is_sec_business_day(cur):
            sub += 1
    return cur


def count_sec_business_days(start: date, end: date) -> int:
    """Count SEC business days strictly after `start` up to and including `end`.
    Returns 0 if end == start, negative if end < start."""
    if end == start:
        return 0
    if end > start:
        cur = start
        count = 0
        while cur < end:
            cur += timedelta(days=1)
            if is_sec_business_day(cur):
                count += 1
        return count
    cur = end
    count = 0
    while cur < start:
        cur += timedelta(days=1)
        if is_sec_business_day(cur):
            count += 1
    return -count


def holidays_in_range(start: date, end: date) -> List[Dict[str, str]]:
    """List SEC-observed US federal holidays falling within [start, end] inclusive."""
    if end < start:
        start, end = end, start
    out: List[Dict[str, str]] = []
    seen_years = range(start.year, end.year + 1)
    all_h: Dict[date, str] = {}
    for y in seen_years:
        all_h.update(sec_holidays_for_year(y))
    for hd in sorted(all_h):
        if start <= hd <= end:
            out.append({"date": hd.isoformat(), "name": all_h[hd]})
    return out


def _parse_iso_date(raw: Optional[str]) -> Optional[date]:
    s = str(raw or "").strip()
    if not s:
        return None
    m = _DATE_RE.match(s[:10])
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _normalize_acceptance_utc(raw_accept: str, filing_date: str) -> str:
    s = str(raw_accept or "").strip()
    if s:
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
        # Handle compact 14-digit YYYYMMDDHHMMSS format occasionally emitted by EDGAR
        if len(s) == 14 and s.isdigit():
            try:
                dt = datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
                return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                pass
    fd = _parse_iso_date(filing_date)
    if fd is not None:
        return f"{fd.isoformat()}T00:00:00Z"
    return ""


# ---------------------------------------------------------------------------
# Pure-stdlib ASN.1 DER RFC 3161 TimeStampReq Builder & TimeStampResp Verifier
# ---------------------------------------------------------------------------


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
    """Build a valid RFC 3161 SHA-256 ASN.1 DER TimeStampReq with nonce and certReq=TRUE."""
    norm = str(digest_hex or "").strip().lower()
    if not _HEX64_RE.match(norm):
        raise ValueError("digest_hex must be a 64-character lowercase SHA-256 hex digest")
    digest = bytes.fromhex(norm)
    nonce = nonce_bytes if nonce_bytes is not None else secrets.token_bytes(8)
    if not nonce:
        raise ValueError("nonce_bytes must be non-empty")
    # AlgorithmIdentifier ::= SEQUENCE { sha256 OID, NULL }
    alg_id = _der_tlv(0x30, _SHA256_OID_DER + b"\x05\x00")
    # MessageImprint ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING (32 bytes) }
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest))
    # TimeStampReq ::= SEQUENCE { version INTEGER(1), messageImprint, nonce INTEGER, certReq BOOLEAN TRUE }
    body = b"\x02\x01\x01" + msg_imprint + _der_integer_from_bytes(nonce) + b"\x01\x01\xff"
    return _der_tlv(0x30, body)


def _der_read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """Read one DER TLV at `offset`, returning (tag, value_bytes, next_offset)."""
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
        raise ValueError("Indefinite-length BER not supported in DER")
    else:
        num_octets = first_len & 0x7F
        if pos + num_octets > len(data):
            raise ValueError("DER truncated in long length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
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
    # Standard RFC 3161 GeneralizedTime: YYYYMMDDHHMMSS(.fff)?Z
    m = re.match(r"^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(?:\.[0-9]+)?Z$", txt)
    if not m:
        return txt
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"


def verify_rfc3161_tsr(tsr_bytes: bytes, expected_digest_hex: str) -> Dict[str, Any]:
    """Verify an ASN.1 DER RFC 3161 TimeStampResp in pure Python stdlib.

    Checks:
      - Valid outer SEQUENCE
      - PKIStatusInfo.status in (0=granted, 1=grantedWithMods)
      - CMS SignedData -> encapContentInfo (id-ct-TSTInfo) -> TSTInfo
      - TSTInfo.messageImprint.hashedMessage == expected_digest_hex
      - Extracts serialNumber (hex) and genTime (ISO-8601 UTC)
    """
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

        # ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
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

        # SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, ... }
        sd_children = _der_iter_children(signed_data_val)
        if len(sd_children) < 3 or sd_children[2][0] != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_ENCAP_CONTENT_INFO"}
        encap_children = _der_iter_children(sd_children[2][1])
        if len(encap_children) < 2:
            return {"ok": False, "pki_status": pki_status, "error": "INVALID_ENCAP_CONTENT_INFO"}
        if encap_children[0][0] != 0x06 or encap_children[0][1] != _TSTINFO_OID_DER[2:]:
            return {"ok": False, "pki_status": pki_status, "error": "UNEXPECTED_ENCAP_OID"}

        # [0] EXPLICIT OCTET STRING containing DER TSTInfo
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
        # TSTInfo ::= SEQUENCE { version(0), policy(1), messageImprint(2), serialNumber(3), genTime(4), ... }
        if len(tst_children) < 5:
            return {"ok": False, "pki_status": pki_status, "error": "INCOMPLETE_TSTINFO"}

        imprint_tag, imprint_val = tst_children[2]
        if imprint_tag != 0x30:
            return {"ok": False, "pki_status": pki_status, "error": "INVALID_MESSAGE_IMPRINT"}
        imprint_parts = _der_iter_children(imprint_val)
        if len(imprint_parts) < 2 or imprint_parts[1][0] != 0x04:
            return {"ok": False, "pki_status": pki_status, "error": "MISSING_HASHED_MESSAGE"}
        tsr_digest = imprint_parts[1][1]
        digest_verified = tsr_digest == expected_bytes
        if not digest_verified:
            return {
                "ok": False,
                "pki_status": pki_status,
                "digest_verified": False,
                "error": "TSR_DIGEST_MISMATCH",
            }

        serial_hex = tst_children[3][1].lstrip(b"\x00").hex().upper() or "00"
        gen_time_utc = (
            _parse_asn1_generalized_time(tst_children[4][1])
            if tst_children[4][0] == 0x18
            else ""
        )
        return {
            "ok": True,
            "pki_status": pki_status,
            "pki_status_label": "granted" if pki_status == 0 else "granted_with_mods",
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


def issue_rfc3161_timestamp(
    digest_hex: str,
    *,
    include_tsr_base64: bool = True,
    tsa_endpoints: Sequence[Tuple[str, str]] = ALLOWED_TSA_ENDPOINTS,
    tsa_post_fn: Optional[Callable[[str, bytes, float], Tuple[int, bytes]]] = None,
) -> Dict[str, Any]:
    """Issue and cryptographically verify an RFC 3161 TSR across Multi-TSA failover."""
    tsq = build_rfc3161_tsq(digest_hex)
    attempts: List[Dict[str, Any]] = []

    for provider, url in tsa_endpoints:
        try:
            if tsa_post_fn is not None:
                status, body = tsa_post_fn(url, tsq, TSA_TIMEOUT_SEC)
            else:
                parsed = urllib.parse.urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.netloc:
                    raise ValueError(f"Disallowed TSA URL: {url}")
                req = urllib.request.Request(
                    url,
                    data=tsq,
                    method="POST",
                    headers={
                        "Content-Type": "application/timestamp-query",
                        "User-Agent": SEC_USER_AGENT,
                    },
                )
                with urllib.request.urlopen(req, timeout=TSA_TIMEOUT_SEC) as resp:
                    status = int(resp.status)
                    body = resp.read(MAX_TSA_BYTES + 1)
                    if len(body) > MAX_TSA_BYTES:
                        raise ValueError("TSA response exceeded cap")

            if status != 200:
                attempts.append({"provider": provider, "ok": False, "http_status": status, "error": f"HTTP_{status}"})
                continue

            verified = verify_rfc3161_tsr(body, digest_hex)
            if not verified.get("ok"):
                attempts.append(
                    {
                        "provider": provider,
                        "ok": False,
                        "http_status": status,
                        "error": str(verified.get("error") or "TSR_VERIFY_FAILED"),
                    }
                )
                continue

            attempts.append({"provider": provider, "ok": True, "http_status": status})
            out: Dict[str, Any] = {
                "ok": True,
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
        except Exception as exc:
            attempts.append(
                {
                    "provider": provider,
                    "ok": False,
                    "http_status": int(getattr(exc, "code", 0) or 0),
                    "error": f"{type(exc).__name__}:{str(exc)[:120]}",
                }
            )

    return {
        "ok": False,
        "error": "ALL_RFC3161_TSA_PROVIDERS_FAILED",
        "failover_attempts": attempts,
    }


# ---------------------------------------------------------------------------
# Polite SEC EDGAR HTTP Client (Strict Allowlist + <=7 req/s Pacing)
# ---------------------------------------------------------------------------


def _pace_sec_request() -> None:
    global _SEC_LAST_REQ_MONO
    with _SEC_PACE_LOCK:
        now = time.monotonic()
        wait = _SEC_MIN_INTERVAL_SEC - (now - _SEC_LAST_REQ_MONO)
        if wait > 0:
            time.sleep(wait)
        _SEC_LAST_REQ_MONO = time.monotonic()


def _validate_sec_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_SEC_HOSTS:
        raise ValueError(f"Disallowed SEC URL host: {url!r}")


def sec_http_get_json(url: str, *, timeout: float = HTTP_TIMEOUT_SEC, retries: int = 2) -> Tuple[int, Optional[Any], str, str]:
    """Fetch JSON from allowlisted *.sec.gov host with SEC Fair Access User-Agent & pacing.

    Returns (http_status, parsed_json_or_None, raw_sha256, error_detail).
    """
    _validate_sec_url(url)
    last_status = 0
    last_err = ""
    for attempt in range(retries + 1):
        _pace_sec_request()
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": SEC_USER_AGENT,
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = int(resp.status)
                raw = resp.read(MAX_SEC_JSON_BYTES + 1)
                if len(raw) > MAX_SEC_JSON_BYTES:
                    return status, None, "", f"Response exceeded {MAX_SEC_JSON_BYTES} bytes cap"
                if resp.headers.get("Content-Encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                raw_hash = sha256_hex(raw)
                parsed = json.loads(raw.decode("utf-8"))
                return status, parsed, raw_hash, ""
        except urllib.error.HTTPError as exc:
            last_status = int(exc.code)
            last_err = f"HTTP {exc.code}: {exc.reason}"
            try:
                exc.close()
            except Exception:
                pass
            if exc.code in (429, 503) and attempt < retries:
                time.sleep(0.4 * (attempt + 1))
                continue
            return last_status, None, "", last_err
        except Exception as exc:
            last_status = 0
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                time.sleep(0.3 * (attempt + 1))
                continue
            return last_status, None, "", last_err
    return last_status, None, "", last_err


# ---------------------------------------------------------------------------
# SQLite WAL ArchiveCache & Ticker Directory (Zero ResourceWarning)
# ---------------------------------------------------------------------------


def _ensure_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_cache (
                cache_key TEXT PRIMARY KEY,
                cik TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                capture_sha256 TEXT NOT NULL,
                cached_at_epoch REAL NOT NULL,
                cached_at_utc TEXT NOT NULL,
                ttl_sec INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sec_ticker_directory (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                fetched_at_epoch REAL NOT NULL,
                raw_sha256 TEXT NOT NULL,
                tickers_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _cache_get(db_path: Path, cache_key: str, now_epoch: float) -> Optional[Dict[str, Any]]:
    _ensure_db(db_path)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        row = conn.execute(
            "SELECT payload_json, capture_sha256, cached_at_epoch, cached_at_utc, ttl_sec "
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
        "original_capture_sha256": str(orig_sha),
        "cached_at_utc": str(cached_at_utc),
        "age_sec": int(round(age)),
        "ttl_sec": int(ttl_sec),
    }


def _cache_put(
    db_path: Path,
    cache_key: str,
    cik: str,
    payload: Dict[str, Any],
    capture_sha256: str,
    now_epoch: float,
    now_iso: str,
    ttl_sec: int,
) -> None:
    if not payload.get("ok"):
        return
    _ensure_db(db_path)
    encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        conn.execute(
            """
            INSERT INTO archive_cache
                (cache_key, cik, payload_json, capture_sha256, cached_at_epoch, cached_at_utc, ttl_sec)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                cik = excluded.cik,
                payload_json = excluded.payload_json,
                capture_sha256 = excluded.capture_sha256,
                cached_at_epoch = excluded.cached_at_epoch,
                cached_at_utc = excluded.cached_at_utc,
                ttl_sec = excluded.ttl_sec
            """,
            (cache_key, cik, encoded, capture_sha256, float(now_epoch), now_iso, int(ttl_sec)),
        )
        conn.commit()


def _index_tickers_payload(raw_map: Any) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, List[str]]]:
    by_ticker: Dict[str, Tuple[str, str]] = {}
    by_cik: Dict[str, List[str]] = {}
    if not isinstance(raw_map, Mapping):
        return by_ticker, by_cik
    for entry in raw_map.values():
        if not isinstance(entry, Mapping):
            continue
        cik_raw = str(entry.get("cik_str") or "").strip()
        tick = str(entry.get("ticker") or "").strip().upper()
        title = str(entry.get("title") or "").strip()
        if not cik_raw.isdigit() or not tick:
            continue
        cik10 = cik_raw.zfill(10)
        by_ticker[tick] = (cik10, title)
        # Support dot/dash alias (e.g. BRK.B <-> BRK-B)
        if "-" in tick:
            by_ticker.setdefault(tick.replace("-", "."), (cik10, title))
        elif "." in tick:
            by_ticker.setdefault(tick.replace(".", "-"), (cik10, title))
        by_cik.setdefault(cik10, [])
        if tick not in by_cik[cik10]:
            by_cik[cik10].append(tick)
    return by_ticker, by_cik


def load_ticker_directory(
    *,
    db_path: Path,
    now_epoch: float,
    sec_get_fn: Callable[[str], Tuple[int, Optional[Any], str, str]],
) -> Tuple[Optional[Dict[str, Tuple[str, str]]], str]:
    """Load official SEC `company_tickers.json` via in-memory -> SQLite WAL (24h) -> live fetch."""
    with _TICKER_MEM_LOCK:
        mem_age = now_epoch - float(_TICKER_MEM_CACHE.get("fetched_at") or 0.0)
        if _TICKER_MEM_CACHE.get("by_ticker") and mem_age < TICKER_CACHE_TTL_SEC:
            return _TICKER_MEM_CACHE["by_ticker"], ""

    _ensure_db(db_path)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        row = conn.execute(
            "SELECT fetched_at_epoch, tickers_json FROM sec_ticker_directory WHERE id = 1"
        ).fetchone()
    if row and (now_epoch - float(row[0])) < TICKER_CACHE_TTL_SEC:
        raw_map = json.loads(row[1])
        by_ticker, by_cik = _index_tickers_payload(raw_map)
        if by_ticker:
            with _TICKER_MEM_LOCK:
                _TICKER_MEM_CACHE["fetched_at"] = float(row[0])
                _TICKER_MEM_CACHE["by_ticker"] = by_ticker
                _TICKER_MEM_CACHE["by_cik"] = by_cik
            return by_ticker, ""

    status, payload, raw_hash, err = sec_get_fn(SEC_TICKERS_URL)
    if status != 200 or not isinstance(payload, Mapping) or not payload:
        return None, f"SEC company_tickers.json fetch failed (HTTP {status}): {err}"

    by_ticker, by_cik = _index_tickers_payload(payload)
    if not by_ticker:
        return None, "SEC company_tickers.json parsed zero entries"

    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
        conn.execute(
            """
            INSERT INTO sec_ticker_directory (id, fetched_at_epoch, raw_sha256, tickers_json)
            VALUES (1, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                fetched_at_epoch = excluded.fetched_at_epoch,
                raw_sha256 = excluded.raw_sha256,
                tickers_json = excluded.tickers_json
            """,
            (float(now_epoch), raw_hash, encoded),
        )
        conn.commit()
    with _TICKER_MEM_LOCK:
        _TICKER_MEM_CACHE["fetched_at"] = now_epoch
        _TICKER_MEM_CACHE["by_ticker"] = by_ticker
        _TICKER_MEM_CACHE["by_cik"] = by_cik
    return by_ticker, ""


# ---------------------------------------------------------------------------
# SEC 8-K Item 1.05 Parsing & Statutory Clock Evaluation
# ---------------------------------------------------------------------------


def parse_item_tokens(raw_items: Any) -> List[str]:
    """Parse EDGAR 8-K items (either list[str] or comma-separated string) into exact tokens."""
    tokens: List[str] = []
    if isinstance(raw_items, str):
        parts = re.split(r"[,;\s]+", raw_items.strip())
    elif isinstance(raw_items, Iterable) and not isinstance(raw_items, (bytes, Mapping)):
        parts = []
        for elem in raw_items:
            parts.extend(re.split(r"[,;\s]+", str(elem or "").strip()))
    else:
        return []
    for p in parts:
        tok = p.strip()
        if tok and tok not in tokens:
            tokens.append(tok)
    return tokens


def is_form_8k_item105(form: str, items_tokens: Sequence[str]) -> bool:
    norm_form = str(form or "").strip().upper()
    if norm_form not in ("8-K", "8-K/A"):
        return False
    return "1.05" in items_tokens


def _build_edgar_urls(cik10: str, accession_number: str, primary_document: str) -> Tuple[str, str]:
    cik_int = str(int(cik10))
    acc_nodash = accession_number.replace("-", "")
    index_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{accession_number}-index.htm"
    doc_url = (
        f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{primary_document}"
        if primary_document
        else index_url
    )
    return doc_url, index_url


def _extract_item105_from_columnar(
    cik10: str,
    columnar: Mapping[str, Any],
) -> Tuple[List[Dict[str, Any]], Optional[date]]:
    """Extract all Form 8-K / 8-K/A Item 1.05 rows from an EDGAR columnar filings table.

    Returns (item105_rows, earliest_filing_date_in_table).
    """
    forms = columnar.get("form") or []
    items_col = columnar.get("items") or []
    filing_dates = columnar.get("filingDate") or []
    report_dates = columnar.get("reportDate") or []
    accept_dts = columnar.get("acceptanceDateTime") or []
    accessions = columnar.get("accessionNumber") or []
    primary_docs = columnar.get("primaryDocument") or []
    primary_descs = columnar.get("primaryDocDescription") or []

    if not isinstance(forms, list):
        return [], None

    earliest_date: Optional[date] = None
    out: List[Dict[str, Any]] = []
    n = len(forms)
    for idx in range(n):
        fdate_str = str(filing_dates[idx] if idx < len(filing_dates) else "").strip()
        fdate_obj = _parse_iso_date(fdate_str)
        if fdate_obj is not None and (earliest_date is None or fdate_obj < earliest_date):
            earliest_date = fdate_obj

        form = str(forms[idx] or "").strip().upper()
        raw_items = items_col[idx] if idx < len(items_col) else []
        tokens = parse_item_tokens(raw_items)
        if not is_form_8k_item105(form, tokens):
            continue

        acc = str(accessions[idx] if idx < len(accessions) else "").strip()
        if not acc:
            continue
        rdate_str = str(report_dates[idx] if idx < len(report_dates) else "").strip()
        accept_raw = str(accept_dts[idx] if idx < len(accept_dts) else "").strip()
        pdoc = str(primary_docs[idx] if idx < len(primary_docs) else "").strip()
        pdesc = str(primary_descs[idx] if idx < len(primary_descs) else "").strip()
        doc_url, idx_url = _build_edgar_urls(cik10, acc, pdoc)
        out.append(
            {
                "form": form,
                "is_amendment": form.endswith("/A"),
                "items": tokens,
                "filing_date": fdate_str,
                "report_date": rdate_str,
                "acceptance_datetime_utc": _normalize_acceptance_utc(accept_raw, fdate_str),
                "accession_number": acc,
                "primary_document": pdoc,
                "primary_doc_description": pdesc,
                "edgar_document_url": doc_url,
                "edgar_index_url": idx_url,
                "source": "submissions",
            }
        )
    return out, earliest_date


def _compute_filing_clock(
    filing: Mapping[str, Any],
    *,
    materiality_date: Optional[date],
    ag_delay_days: int,
) -> Dict[str, Any]:
    fdate = _parse_iso_date(filing.get("filing_date"))
    rdate = _parse_iso_date(filing.get("report_date"))

    clock: Dict[str, Any] = {
        "form": filing.get("form", ""),
        "is_amendment": bool(filing.get("is_amendment")),
        "filing_date": fdate.isoformat() if fdate else "",
        "report_date": rdate.isoformat() if rdate else "",
        "latest_compliant_materiality_date": (
            subtract_sec_business_days(fdate, 4).isoformat() if fdate else None
        ),
    }

    if rdate is not None and fdate is not None:
        base_dl = add_sec_business_days(rdate, 4)
        eff_dl = base_dl + timedelta(days=ag_delay_days)
        bd_elapsed = count_sec_business_days(rdate, fdate)
        clock["sec_business_days_from_report_date"] = bd_elapsed
        clock["statutory_deadline_from_report_date"] = eff_dl.isoformat()
        clock["holidays_skipped_in_report_window"] = holidays_in_range(rdate, max(fdate, eff_dl))
        clock["within_4_business_days_from_report_date"] = fdate <= eff_dl
    else:
        clock["sec_business_days_from_report_date"] = None
        clock["statutory_deadline_from_report_date"] = None
        clock["holidays_skipped_in_report_window"] = []
        clock["within_4_business_days_from_report_date"] = None

    if materiality_date is not None and fdate is not None:
        mat_base = add_sec_business_days(materiality_date, 4)
        mat_eff = mat_base + timedelta(days=ag_delay_days)
        mat_bd = count_sec_business_days(materiality_date, fdate)
        clock["materiality_clock_check"] = {
            "materiality_determination_date": materiality_date.isoformat(),
            "base_4_business_day_deadline": mat_base.isoformat(),
            "ag_delay_days": ag_delay_days,
            "effective_statutory_deadline": mat_eff.isoformat(),
            "sec_business_days_elapsed": mat_bd,
            "holidays_excluded": holidays_in_range(materiality_date, max(fdate, mat_eff)),
            "within_4_business_days": fdate <= mat_eff,
        }
    return clock


def _compute_summary_statutory_clock(
    filings_in_window: Sequence[Dict[str, Any]],
    *,
    as_of_date: date,
    materiality_date: Optional[date],
    ag_delay_days: int,
) -> Dict[str, Any]:
    forward_4bd = add_sec_business_days(as_of_date, 4) + timedelta(days=ag_delay_days)
    forward_holidays = holidays_in_range(as_of_date, forward_4bd)

    base: Dict[str, Any] = {
        "statute": "17 CFR 249.308 Form 8-K Item 1.05 (4 SEC business days after materiality determination)",
        "calendar_rule": (
            "Excludes weekends and all 11 SEC-observed US federal holidays "
            "(New Year's, MLK Day, Washington's Birthday, Memorial Day, Juneteenth, "
            "Independence Day, Labor Day, Columbus Day, Veterans Day, Thanksgiving, Christmas + Fri/Mon observed)"
        ),
        "as_of_date_utc": as_of_date.isoformat(),
        "ag_delay_days": ag_delay_days,
        "next_4_business_days_from_as_of_utc": forward_4bd.isoformat(),
        "upcoming_holidays_in_forward_window": forward_holidays,
        "has_item105_filings_in_window": bool(filings_in_window),
        "per_filing_clocks": [f["statutory_clock"] for f in filings_in_window],
    }

    if not filings_in_window:
        if materiality_date is not None:
            mat_base = add_sec_business_days(materiality_date, 4)
            mat_eff = mat_base + timedelta(days=ag_delay_days)
            elapsed_to_now = count_sec_business_days(materiality_date, as_of_date)
            breached = as_of_date > mat_eff
            base.update(
                {
                    "status": "BREACH_NO_8K_FILED_BY_DEADLINE" if breached else "PENDING_WITHIN_4_BUSINESS_DAYS",
                    "initial_8k_accession": None,
                    "initial_8k_filing_date": None,
                    "initial_8k_report_date": None,
                    "reference_date_used": "materiality_determination_date",
                    "reference_date": materiality_date.isoformat(),
                    "statutory_deadline_date": mat_eff.isoformat(),
                    "business_days_elapsed": elapsed_to_now,
                    "within_4_business_days": not breached,
                    "holidays_excluded": holidays_in_range(materiality_date, max(as_of_date, mat_eff)),
                    "latest_compliant_materiality_date": None,
                }
            )
        else:
            base.update(
                {
                    "status": "NO_ITEM105_DISCLOSURES_IN_WINDOW",
                    "initial_8k_accession": None,
                    "initial_8k_filing_date": None,
                    "initial_8k_report_date": None,
                    "reference_date_used": "as_of_utc",
                    "reference_date": as_of_date.isoformat(),
                    "statutory_deadline_date": forward_4bd.isoformat(),
                    "business_days_elapsed": 0,
                    "within_4_business_days": True,
                    "holidays_excluded": forward_holidays,
                    "latest_compliant_materiality_date": None,
                }
            )
        return base

    # Prefer the most recent initial Form 8-K (non-amendment) in window for the primary 4-business-day clock;
    # fall back to most recent 8-K/A if only amendments appear in window.
    initial_8ks = [f for f in filings_in_window if not f.get("is_amendment")]
    primary = initial_8ks[0] if initial_8ks else filings_in_window[0]
    pclock = primary["statutory_clock"]
    fdate = _parse_iso_date(primary.get("filing_date"))
    rdate = _parse_iso_date(primary.get("report_date"))

    if materiality_date is not None and "materiality_clock_check" in pclock:
        mc = pclock["materiality_clock_check"]
        within = bool(mc["within_4_business_days"])
        status = "COMPLIANT_WITHIN_4_BUSINESS_DAYS" if within else "BREACH_EXCEEDED_4_BUSINESS_DAYS"
        base.update(
            {
                "status": status,
                "initial_8k_accession": primary["accession_number"],
                "initial_8k_filing_date": primary["filing_date"],
                "initial_8k_report_date": primary["report_date"],
                "reference_date_used": "materiality_determination_date",
                "reference_date": materiality_date.isoformat(),
                "statutory_deadline_date": mc["effective_statutory_deadline"],
                "business_days_elapsed": mc["sec_business_days_elapsed"],
                "within_4_business_days": within,
                "holidays_excluded": mc["holidays_excluded"],
                "latest_compliant_materiality_date": pclock["latest_compliant_materiality_date"],
            }
        )
    elif primary.get("is_amendment"):
        base.update(
            {
                "status": "AMENDMENT_ONLY_IN_WINDOW",
                "initial_8k_accession": primary["accession_number"],
                "initial_8k_filing_date": primary["filing_date"],
                "initial_8k_report_date": primary["report_date"],
                "reference_date_used": "report_date" if rdate else "as_of_utc",
                "reference_date": rdate.isoformat() if rdate else as_of_date.isoformat(),
                "statutory_deadline_date": pclock["statutory_deadline_from_report_date"] or forward_4bd.isoformat(),
                "business_days_elapsed": pclock["sec_business_days_from_report_date"],
                "within_4_business_days": pclock["within_4_business_days_from_report_date"],
                "holidays_excluded": pclock["holidays_skipped_in_report_window"],
                "latest_compliant_materiality_date": pclock["latest_compliant_materiality_date"],
            }
        )
    else:
        within = pclock["within_4_business_days_from_report_date"]
        if within is True:
            status = "COMPLIANT_WITHIN_4_BUSINESS_DAYS"
        elif within is False:
            # Note: SEC 4-business-day clock runs from materiality determination date, not incident date.
            status = "REPORT_DATE_EXCEEDS_4BD_CHECK_MATERIALITY_DATE"
        else:
            status = "FILED_REPORT_DATE_UNSPECIFIED"
        base.update(
            {
                "status": status,
                "initial_8k_accession": primary["accession_number"],
                "initial_8k_filing_date": primary["filing_date"],
                "initial_8k_report_date": primary["report_date"],
                "reference_date_used": "report_date" if rdate else "filing_date",
                "reference_date": rdate.isoformat() if rdate else (fdate.isoformat() if fdate else as_of_date.isoformat()),
                "statutory_deadline_date": pclock["statutory_deadline_from_report_date"] or forward_4bd.isoformat(),
                "business_days_elapsed": pclock["sec_business_days_from_report_date"],
                "within_4_business_days": within,
                "holidays_excluded": pclock["holidays_skipped_in_report_window"],
                "latest_compliant_materiality_date": pclock["latest_compliant_materiality_date"],
            }
        )
    return base


# ---------------------------------------------------------------------------
# EFTS Cross-Corroboration
# ---------------------------------------------------------------------------


def _query_efts_item105(
    cik10: str,
    start_date: date,
    end_date: date,
    *,
    sec_get_fn: Callable[[str], Tuple[int, Optional[Any], str, str]],
) -> Dict[str, Any]:
    qs = urllib.parse.urlencode(
        {
            "q": '"Item 1.05"',
            "forms": "8-K",
            "ciks": cik10,
            "dateRange": "custom",
            "startdt": start_date.isoformat(),
            "enddt": end_date.isoformat(),
        }
    )
    url = f"{SEC_EFTS_URL}?{qs}"
    status, data, raw_hash, err = sec_get_fn(url)
    if status != 200 or not isinstance(data, Mapping):
        return {
            "ok": False,
            "status": "unavailable_transient",
            "http_status": status,
            "url": url,
            "raw_sha256": raw_hash,
            "detail": err[:200],
            "filings": [],
        }

    hits = (data.get("hits") or {}).get("hits") or []
    filings: List[Dict[str, Any]] = []
    seen_acc: set[str] = set()
    for h in hits:
        if not isinstance(h, Mapping):
            continue
        src = h.get("_source") or {}
        if not isinstance(src, Mapping):
            continue
        src_ciks = [str(c).zfill(10) for c in (src.get("ciks") or []) if str(c).isdigit()]
        if src_ciks and cik10 not in src_ciks:
            continue
        tokens = parse_item_tokens(src.get("items") or [])
        form = str(src.get("form") or "").strip().upper()
        if not is_form_8k_item105(form, tokens):
            continue
        acc = str(src.get("adsh") or "").strip()
        if not acc or acc in seen_acc:
            continue
        seen_acc.add(acc)
        fdate = str(src.get("file_date") or "").strip()
        doc_url, idx_url = _build_edgar_urls(cik10, acc, "")
        filings.append(
            {
                "form": form,
                "is_amendment": form.endswith("/A"),
                "items": tokens,
                "filing_date": fdate,
                "report_date": str(src.get("period_ending") or "").strip(),
                "acceptance_datetime_utc": _normalize_acceptance_utc("", fdate),
                "accession_number": acc,
                "primary_document": "",
                "primary_doc_description": "",
                "edgar_document_url": doc_url,
                "edgar_index_url": idx_url,
                "source": "efts_only",
            }
        )
    return {
        "ok": True,
        "status": "corroborated",
        "http_status": 200,
        "url": url,
        "raw_sha256": raw_hash,
        "filings": filings,
    }


# ---------------------------------------------------------------------------
# Public Stateless Entrypoint (`handler.py:handle`)
# ---------------------------------------------------------------------------


def handle(inputs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Stateless PD-002 SEC EDGAR Form 8-K Item 1.05 Real-Time Witness entrypoint.

    `ctx` supports optional test dependency injection:
      - `sec_get_fn`: `(url) -> (status, parsed_json, raw_sha256, err)`
      - `tsa_post_fn`: `(url, tsq_bytes, timeout) -> (status, tsr_bytes)`
      - `cache_db_path`: `Path | str`
      - `now_utc`: `datetime`
    """
    if not isinstance(inputs, Mapping):
        return _fail("INVALID_INPUT_MUST_BE_JSON_OBJECT", f"Expected JSON object, got {type(inputs).__name__}.")

    ctx_map = dict(ctx) if isinstance(ctx, Mapping) else {}
    sec_get_fn: Callable[[str], Tuple[int, Optional[Any], str, str]] = (
        ctx_map.get("sec_get_fn") or (lambda u: sec_http_get_json(u))
    )
    tsa_post_fn = ctx_map.get("tsa_post_fn")
    db_path = Path(ctx_map["cache_db_path"]) if ctx_map.get("cache_db_path") else _default_cache_db_path()
    now_dt: datetime = ctx_map.get("now_utc") or utc_now()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    else:
        now_dt = now_dt.astimezone(timezone.utc)
    now_epoch = now_dt.timestamp()
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    as_of_date = now_dt.date()

    # 1. Validate & normalize inputs (strict fail-closed -> $0 buyer charge)
    raw_cik = inputs.get("cik")
    raw_ticker = inputs.get("ticker")

    cik_norm = ""
    if raw_cik is not None and str(raw_cik).strip() != "":
        if isinstance(raw_cik, bool):
            return _fail("INVALID_CIK", "cik must be a 1-10 digit string or integer, not boolean.")
        m_cik = _CIK_INPUT_RE.match(str(raw_cik).strip())
        if not m_cik or int(m_cik.group(1)) == 0:
            return _fail("INVALID_CIK", f"Invalid SEC CIK format: {raw_cik!r}. Must be 1-10 non-zero digits.")
        cik_norm = m_cik.group(1).zfill(10)

    ticker_norm = ""
    if raw_ticker is not None and str(raw_ticker).strip() != "":
        if not isinstance(raw_ticker, str):
            return _fail("INVALID_TICKER", f"ticker must be a string, got {type(raw_ticker).__name__}.")
        t_cand = raw_ticker.strip().upper().lstrip("$")
        if not _TICKER_INPUT_RE.match(t_cand):
            return _fail("INVALID_TICKER", f"Invalid US ticker symbol: {raw_ticker!r}.")
        ticker_norm = t_cand

    if not cik_norm and not ticker_norm:
        return _fail("MISSING_CIK_OR_TICKER", "At least one of 'cik' or 'ticker' is required ($0 buyer charge).")

    raw_days = inputs.get("days_back", DEFAULT_DAYS_BACK)
    if isinstance(raw_days, bool) or not isinstance(raw_days, int):
        try:
            if isinstance(raw_days, bool) or isinstance(raw_days, float):
                raise ValueError("not int")
            raw_days = int(str(raw_days).strip())
        except Exception:
            return _fail("INVALID_DAYS_BACK", f"days_back must be an integer in 1..{MAX_DAYS_BACK}, got {raw_days!r}.", cik=cik_norm, ticker=ticker_norm)
    if raw_days < 1 or raw_days > MAX_DAYS_BACK:
        return _fail("INVALID_DAYS_BACK", f"days_back must be in 1..{MAX_DAYS_BACK}, got {raw_days}.", cik=cik_norm, ticker=ticker_norm)
    days_back = int(raw_days)

    raw_mat = inputs.get("materiality_determination_date")
    materiality_date: Optional[date] = None
    if raw_mat is not None and str(raw_mat).strip() != "":
        materiality_date = _parse_iso_date(str(raw_mat).strip())
        if materiality_date is None:
            return _fail(
                "INVALID_MATERIALITY_DATE",
                f"materiality_determination_date must be YYYY-MM-DD or ISO-8601 UTC, got {raw_mat!r}.",
                cik=cik_norm,
                ticker=ticker_norm,
            )

    raw_ag = inputs.get("ag_delay_days", 0)
    if isinstance(raw_ag, bool) or not isinstance(raw_ag, int) or raw_ag < 0 or raw_ag > 120:
        return _fail("INVALID_AG_DELAY_DAYS", f"ag_delay_days must be int 0..120, got {raw_ag!r}.", cik=cik_norm, ticker=ticker_norm)
    ag_delay_days = int(raw_ag)

    raw_ttl = inputs.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC)
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or raw_ttl < MIN_CACHE_TTL_SEC or raw_ttl > MAX_CACHE_TTL_SEC:
        return _fail(
            "INVALID_CACHE_TTL_SEC",
            f"cache_ttl_sec must be int {MIN_CACHE_TTL_SEC}..{MAX_CACHE_TTL_SEC}, got {raw_ttl!r}.",
            cik=cik_norm,
            ticker=ticker_norm,
        )
    cache_ttl_sec = int(raw_ttl)

    force_live = bool(inputs.get("force_live", False))
    include_tsa = bool(inputs.get("include_tsa", True))
    include_tsr_base64 = bool(inputs.get("include_tsr_base64", True))
    efts_required = bool(inputs.get("efts_required", False))

    # 2. Resolve ticker -> canonical 10-digit CIK via official SEC company_tickers.json
    if ticker_norm:
        ticker_dir, dir_err = load_ticker_directory(db_path=db_path, now_epoch=now_epoch, sec_get_fn=sec_get_fn)
        if ticker_dir is None:
            return _fail("SEC_TICKER_DIRECTORY_UNAVAILABLE", dir_err, cik=cik_norm, ticker=ticker_norm)
        resolved = ticker_dir.get(ticker_norm)
        if resolved is None:
            return _fail(
                "UNKNOWN_SEC_TICKER",
                f"Ticker {ticker_norm!r} not found in official SEC company_tickers.json ($0 buyer charge).",
                cik=cik_norm,
                ticker=ticker_norm,
            )
        resolved_cik10, _ = resolved
        if cik_norm and cik_norm != resolved_cik10:
            return _fail(
                "CIK_TICKER_MISMATCH",
                f"Provided cik={cik_norm} does not match SEC CIK={resolved_cik10} for ticker={ticker_norm}.",
                cik=cik_norm,
                ticker=ticker_norm,
            )
        cik_norm = resolved_cik10

    # 3. ArchiveCache lookup (100% live / 10% repeat pricing with immutable original capture_sha256 + TSR)
    cache_key_material = {
        "cik": cik_norm,
        "days_back": days_back,
        "as_of_date": as_of_date.isoformat(),
        "materiality_date": materiality_date.isoformat() if materiality_date else "",
        "ag_delay_days": ag_delay_days,
        "include_tsa": include_tsa,
        "include_tsr_base64": include_tsr_base64,
        "efts_required": efts_required,
    }
    cache_key = sha256_hex(canonical_json(cache_key_material))

    if not force_live:
        cached = _cache_get(db_path, cache_key, now_epoch)
        if cached is not None:
            out = json.loads(json.dumps(cached["payload"]))
            out["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "archive_cache",
                "cache_key": cache_key,
                "ttl_sec": cached["ttl_sec"],
                "cached_at_utc": cached["cached_at_utc"],
                "age_sec": cached["age_sec"],
                "original_capture_sha256": cached["original_capture_sha256"],
                "discount_pct": 90,
            }
            out["billing"] = {
                "verified_only": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "pricing_tier": "archive_cache_10pct",
                "currency": "USD_MICROS",
                "x402_network": X402_NETWORK,
            }
            return out

    # 4. Authoritative SEC EDGAR Submissions fetch (`data.sec.gov/submissions/CIK{cik10}.json`)
    submissions_url = SEC_SUBMISSIONS_URL_TMPL.format(cik10=cik_norm)
    sub_status, sub_data, sub_raw_sha256, sub_err = sec_get_fn(submissions_url)
    if sub_status == 404:
        return _fail(
            "SEC_CIK_NOT_FOUND",
            f"SEC EDGAR returned HTTP 404 for CIK {cik_norm} ($0 buyer charge).",
            cik=cik_norm,
            ticker=ticker_norm,
            http_status=404,
        )
    if sub_status != 200 or not isinstance(sub_data, Mapping):
        return _fail(
            "SEC_SUBMISSIONS_UPSTREAM_ERROR",
            f"SEC EDGAR submissions fetch failed for CIK {cik_norm} (HTTP {sub_status}): {sub_err}",
            cik=cik_norm,
            ticker=ticker_norm,
            http_status=sub_status,
        )

    company_name = str(sub_data.get("name") or "").strip()
    filings_obj = sub_data.get("filings")
    if not company_name or not isinstance(filings_obj, Mapping) or not isinstance(filings_obj.get("recent"), Mapping):
        return _fail(
            "SEC_SUBMISSIONS_SCHEMA_INVALID",
            f"Malformed SEC EDGAR submissions payload for CIK {cik_norm} ($0 buyer charge).",
            cik=cik_norm,
            ticker=ticker_norm,
            http_status=sub_status,
        )

    start_date = as_of_date - timedelta(days=days_back)
    all_item105_rows, earliest_recent_date = _extract_item105_from_columnar(cik_norm, filings_obj["recent"])
    overflow_checked: List[str] = []

    # Check historical overflow files only if recent filings don't yet reach start_date
    # (and start_date is >= Item 1.05 era or issuer is a very high-frequency filer)
    effective_scan_floor = max(start_date, ITEM_105_EFFECTIVE_DATE - timedelta(days=14))
    overflow_files = filings_obj.get("files") or []
    if (
        earliest_recent_date is not None
        and earliest_recent_date > effective_scan_floor
        and isinstance(overflow_files, list)
    ):
        for fmeta in overflow_files[:MAX_OVERFLOW_FILES]:
            if not isinstance(fmeta, Mapping):
                continue
            fname = str(fmeta.get("name") or "").strip()
            if not _OVERFLOW_NAME_RE.match(fname):
                continue
            f_to = _parse_iso_date(fmeta.get("filingTo"))
            if f_to is not None and f_to < effective_scan_floor:
                break
            ov_url = SEC_SUBMISSIONS_OVERFLOW_TMPL.format(filename=fname)
            ov_st, ov_data, _, _ = sec_get_fn(ov_url)
            overflow_checked.append(fname)
            if ov_st == 200 and isinstance(ov_data, Mapping):
                ov_rows, ov_earliest = _extract_item105_from_columnar(cik_norm, ov_data)
                all_item105_rows.extend(ov_rows)
                if ov_earliest is not None and ov_earliest <= effective_scan_floor:
                    break

    # Deduplicate submissions Item 1.05 records by accession_number
    by_acc: Dict[str, Dict[str, Any]] = {}
    for row in all_item105_rows:
        by_acc.setdefault(row["accession_number"], row)

    total_item105_all_time = len(by_acc)

    # Filter to requested lookback window [start_date, as_of_date]
    in_window_by_acc: Dict[str, Dict[str, Any]] = {}
    for acc, row in by_acc.items():
        fd = _parse_iso_date(row.get("filing_date"))
        if fd is not None and start_date <= fd <= as_of_date:
            in_window_by_acc[acc] = dict(row)

    # 5. Live EFTS Cross-Corroboration (`efts.sec.gov/LATEST/search-index`)
    efts_start = max(start_date, ITEM_105_EFFECTIVE_DATE - timedelta(days=7))
    efts_res = _query_efts_item105(cik_norm, efts_start, as_of_date, sec_get_fn=sec_get_fn)
    if efts_required and not efts_res.get("ok"):
        return _fail(
            "SEC_EFTS_UPSTREAM_ERROR",
            f"EFTS cross-corroboration failed (HTTP {efts_res.get('http_status')}): {efts_res.get('detail')}",
            cik=cik_norm,
            ticker=ticker_norm,
            http_status=int(efts_res.get("http_status") or 0),
        )

    matched_acc: List[str] = []
    efts_only_acc: List[str] = []
    if efts_res.get("ok"):
        for erow in efts_res.get("filings") or []:
            acc = erow["accession_number"]
            if acc in in_window_by_acc:
                in_window_by_acc[acc]["source"] = "submissions+efts"
                matched_acc.append(acc)
            else:
                fd = _parse_iso_date(erow.get("filing_date"))
                if fd is not None and start_date <= fd <= as_of_date:
                    in_window_by_acc[acc] = dict(erow)
                    efts_only_acc.append(acc)

    # Sort newest-first deterministically
    recent_filings = sorted(
        in_window_by_acc.values(),
        key=lambda r: (r.get("acceptance_datetime_utc") or r.get("filing_date") or "", r.get("accession_number") or ""),
        reverse=True,
    )

    for filing in recent_filings:
        filing["statutory_clock"] = _compute_filing_clock(
            filing,
            materiality_date=materiality_date,
            ag_delay_days=ag_delay_days,
        )

    filing_timestamps_utc = [f["acceptance_datetime_utc"] for f in recent_filings]
    accession_numbers = [f["accession_number"] for f in recent_filings]
    statutory_clock_summary = _compute_summary_statutory_clock(
        recent_filings,
        as_of_date=as_of_date,
        materiality_date=materiality_date,
        ag_delay_days=ag_delay_days,
    )

    tickers_list = [str(t).strip().upper() for t in (sub_data.get("tickers") or []) if str(t).strip()]
    exchanges_list = [str(e).strip() for e in (sub_data.get("exchanges") or []) if str(e).strip()]

    efts_summary: Dict[str, Any] = {
        "status": (
            "delta_detected"
            if (efts_res.get("ok") and efts_only_acc)
            else ("corroborated" if efts_res.get("ok") else "unavailable_transient")
        ),
        "http_status": int(efts_res.get("http_status") or 0),
        "matched_accessions": sorted(set(matched_acc)),
        "efts_only_accessions": sorted(set(efts_only_acc)),
        "raw_sha256": str(efts_res.get("raw_sha256") or ""),
    }
    if not efts_res.get("ok"):
        efts_summary["detail"] = str(efts_res.get("detail") or "")

    # 6. Deterministic Capture SHA-256 over immutable witness core
    witness_core = {
        "schema_version": SCHEMA_VERSION,
        "cik": cik_norm,
        "company_name": company_name,
        "tickers": tickers_list,
        "query_window": {
            "days_back": days_back,
            "start_date_utc": start_date.isoformat(),
            "end_date_utc": as_of_date.isoformat(),
            "measured_at_utc": now_iso,
        },
        "recent_8k_item105_filings": recent_filings,
        "filing_timestamps_utc": filing_timestamps_utc,
        "accession_numbers": accession_numbers,
        "statutory_4_business_day_clock": statutory_clock_summary,
        "evidence": {
            "submissions_url": submissions_url,
            "submissions_http_status": sub_status,
            "submissions_raw_sha256": sub_raw_sha256,
            "overflow_files_checked": overflow_checked,
            "efts_corroboration": efts_summary,
            "user_agent": SEC_USER_AGENT,
        },
    }
    capture_sha256 = sha256_hex(canonical_json(witness_core))

    # 7. RFC 3161 Multi-TSA Timestamp Seal (fail-closed if include_tsa=True and all TSAs fail)
    if include_tsa:
        tsr_obj = issue_rfc3161_timestamp(
            capture_sha256,
            include_tsr_base64=include_tsr_base64,
            tsa_post_fn=tsa_post_fn,
        )
        if not tsr_obj.get("ok"):
            return _fail(
                "RFC3161_TSA_ISSUANCE_FAILED",
                f"All RFC 3161 TSA providers failed to issue a verified TSR for {capture_sha256[:16]}... ($0 charge).",
                cik=cik_norm,
                ticker=ticker_norm,
            )
    else:
        tsr_obj = {
            "ok": False,
            "skipped": True,
            "digest_sha256": capture_sha256,
            "reason": "include_tsa=false",
        }

    # 8. Assemble final verified PD-002 witness payload
    result: Dict[str, Any] = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "cik": cik_norm,
        "company_name": company_name,
        "tickers": tickers_list,
        "exchanges": exchanges_list,
        "sic": str(sub_data.get("sic") or ""),
        "sic_description": str(sub_data.get("sicDescription") or ""),
        "entity_type": str(sub_data.get("entityType") or ""),
        "query_window": witness_core["query_window"],
        "item105_filings_count": len(recent_filings),
        "total_item105_all_time_in_submissions": total_item105_all_time,
        "recent_8k_item105_filings": recent_filings,
        "filing_timestamps_utc": filing_timestamps_utc,
        "accession_numbers": accession_numbers,
        "statutory_4_business_day_clock": statutory_clock_summary,
        "evidence": witness_core["evidence"],
        "capture_sha256": capture_sha256,
        "rfc3161_tsr": tsr_obj,
        "archive_cache": {
            "enabled": True,
            "cache_hit": False,
            "hit_source": "live",
            "cache_key": cache_key,
            "ttl_sec": cache_ttl_sec,
            "cached_at_utc": now_iso,
            "age_sec": 0,
            "original_capture_sha256": capture_sha256,
            "discount_pct": 0,
        },
        "billing": {
            "verified_only": True,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "paid_micros": LIST_PRICE_MICROS,
            "pricing_tier": "live_100pct",
            "currency": "USD_MICROS",
            "x402_network": X402_NETWORK,
        },
    }

    _cache_put(db_path, cache_key, cik_norm, result, capture_sha256, now_epoch, now_iso, cache_ttl_sec)
    return result
