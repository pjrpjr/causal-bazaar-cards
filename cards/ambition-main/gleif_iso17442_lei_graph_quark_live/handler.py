"""PD-001 Sovereign Quark Causal Hand: GLEIF ISO 17442 LEI & Corporate Ownership Graph Oracle.

Card ID: gleif_iso17442_lei_graph_quark_live
Hand ID: h_pd001_gleif_lei_graph_live_v1
Layer:   L1_meta_routed (curated) | Scale: quark | Mother: ambition-main
Demand:  PD-001 (reverse-ordered by sovereign-proof-clearinghouse)

Pure Python 3.12+ standard library. Zero third-party dependencies.
Features:
  1. Pure mathematical ISO 17442 / ISO 7064 Mod 97-10 checksum verification
     (invalid LEI fails closed immediately at $0 with zero upstream calls).
  2. Live official GLEIF JSON:API v1 client (`https://api.gleif.org/api/v1/`):
     - Exact LEI lookup (`/lei-records/{lei}`) with optional `company_name` cross-check.
     - Company name search (`/lei-records?filter[entity.names]=...` + `filter[fulltext]=...`)
       with deterministic legal-name & standing ranking.
     - Extracts `entity_status` (ISSUED/LAPSED/RETIRED/MERGED/...), `legal_name`,
       `jurisdiction`, `bic`, registration/renewal dates, `managing_lou`, `evidence_url`.
     - Concurrent direct & ultimate parent resolution (`include_parents=true` default),
       including transparent `reporting-exception` lookup when no corporate parent exists.
  3. Recursive Causal Bazaar Hypergraph composition (`used_cards`):
     - Invokes live graduated sibling `multi_tsa_rfc3161_failover_molecule` to stamp
       `gleif_sha256` with an independently ASN.1 DER verified RFC-3161 timestamp (`rfc3161_tsr`).
  4. Persistent SQLite WAL ArchiveCache (7d default TTL, 100% cold $0.01 / 10% hot $0.001)
     and strict Verified-Only Billing ($0 fail-closed, never cached on error).
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = "pd001.gleif_iso17442_lei_graph.v1"
CARD_ID = "gleif_iso17442_lei_graph_quark_live"
HAND_ID = "h_pd001_gleif_lei_graph_live_v1"
SIBLING_TSA_CARD_ID = "multi_tsa_rfc3161_failover_molecule"

LIST_PRICE_MICROS = 10_000        # $0.0100 cold live lookup
CACHE_HIT_PRICE_MICROS = 1_000    # $0.0010 10% ArchiveCache repeat (90% off)
CACHE_HIT_DISCOUNT_PCT = 90

DEFAULT_CACHE_TTL_SEC = 7 * 86_400       # 7 days (604,800s)
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 30 * 86_400          # 30 days

GLEIF_API_BASE = "https://api.gleif.org/api/v1"
GLEIF_PORTAL_BASE = "https://search.gleif.org/#/record"
ALLOWED_GLEIF_HOSTS = frozenset({"api.gleif.org"})
USER_AGENT = "CausalBazaar-GLEIF-LEI-Quark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"

HTTP_TIMEOUT_SEC = 10.0
TSA_TIMEOUT_SEC = 18.0
MAX_GLEIF_BYTES = 2 * 1024 * 1024
MAX_COMPANY_NAME_LEN = 200
MAX_SEARCH_PAGE_SIZE = 5

_LEI_SHAPE_RE = re.compile(r"^[0-9A-Z]{18}[0-9]{2}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_CLEAN_RE = re.compile(r"[^a-z0-9]+")
_LEGAL_SUFFIX_TOKENS = frozenset(
    {
        "inc",
        "incorporated",
        "corp",
        "corporation",
        "co",
        "company",
        "ltd",
        "limited",
        "llc",
        "plc",
        "lp",
        "llp",
        "gmbh",
        "ag",
        "sa",
        "sas",
        "bv",
        "nv",
        "ab",
        "as",
        "spa",
        "srl",
        "pte",
        "pty",
        "the",
    }
)

_ALLOWED_INPUT_KEYS = frozenset(
    {
        "lei",
        "company_name",
        "include_parents",
        "include_children",
        "include_tsr_base64",
        "country",
        "bypass_cache",
        "force_live",
        "cache_ttl_sec",
        "cache_ttl_days",
        "tsa_via",
        "_max_price_micros",
        "_run_id",
        "_trace_id",
        "_idem_key",
        "_card_id",
        "_hand_id",
        "_buyer_id",
        "_caller_id",
    }
)

_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_STORE_URL_DEFAULT = os.environ.get("BAZAAR_STORE_URL", "https://store-v2.206.189.67.53.sslip.io").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)
_BUYER_KEY_CANDIDATES = (
    os.environ.get("PD001_BUYER_KEY_FILE", ""),
    os.environ.get("BAZAAR_BUYER_KEY_FILE", ""),
    "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
)
_RACKNERD_STATE_DIR = Path("/root/ainaive-work/bazaar-hand-runner/state")

HttpGetterFn = Callable[[str, float], Tuple[int, Dict[str, Any]]]
TsaInvokerFn = Callable[[str, bool, float], Dict[str, Any]]

_SHARED_SSL_CONTEXT = ssl.create_default_context()
_DIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=_SHARED_SSL_CONTEXT),
)
_CACHE_INIT_LOCK = threading.Lock()


def utc_now_iso(epoch: Optional[float] = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
        default=str,
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# Pure Mathematical ISO 17442 / ISO 7064 Mod 97-10 LEI Validation
# ---------------------------------------------------------------------------

def _expand_lei_alnum(s: str) -> str:
    out: List[str] = []
    for ch in s:
        if "0" <= ch <= "9":
            out.append(ch)
        elif "A" <= ch <= "Z":
            out.append(str(ord(ch) - 55))
        else:
            raise ValueError(f"Invalid LEI character: {ch!r}")
    return "".join(out)


def _mod97_str(digits: str) -> int:
    acc = 0
    for ch in digits:
        acc = (acc * 10 + (ord(ch) - 48)) % 97
    return acc


def validate_lei_mod97(raw_lei: Any) -> Dict[str, Any]:
    """Validate an ISO 17442 Legal Entity Identifier via ISO 7064 Mod 97-10.

    Returns {valid, lei_normalized, format_ok, mod97_remainder, expected_check_digits, reason}.
    """
    if not isinstance(raw_lei, str):
        return {
            "valid": False,
            "lei_normalized": "",
            "format_ok": False,
            "mod97_remainder": None,
            "expected_check_digits": None,
            "reason": "LEI must be a string",
        }
    norm = raw_lei.strip().upper()
    if len(norm) != 20 or not _LEI_SHAPE_RE.match(norm):
        return {
            "valid": False,
            "lei_normalized": norm,
            "format_ok": False,
            "mod97_remainder": None,
            "expected_check_digits": None,
            "reason": "LEI must match 20-char ISO 17442 shape ^[0-9A-Z]{18}[0-9]{2}$",
        }
    if norm[:18] == "0" * 18:
        return {
            "valid": False,
            "lei_normalized": norm,
            "format_ok": False,
            "mod97_remainder": None,
            "expected_check_digits": None,
            "reason": "All-zero 18-char LEI body is reserved/invalid",
        }

    expanded_full = _expand_lei_alnum(norm)
    rem = _mod97_str(expanded_full)
    expanded_base = _expand_lei_alnum(norm[:18]) + "00"
    expected_cd = f"{98 - _mod97_str(expanded_base):02d}"
    ok = rem == 1
    return {
        "valid": ok,
        "lei_normalized": norm,
        "format_ok": True,
        "mod97_remainder": rem,
        "expected_check_digits": expected_cd,
        "reason": "" if ok else f"ISO 7064 Mod 97-10 failed (remainder={rem}, expected check digits={expected_cd})",
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib ASN.1 DER RFC 3161 TimeStampResp Verifier
# ---------------------------------------------------------------------------

def _der_read_tlv(data: bytes, pos: int) -> Tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("Truncated DER element")
    tag = data[pos]
    pos += 1
    if (tag & 0x1F) == 0x1F:
        raise ValueError("Unsupported high-tag-number DER element")
    if pos >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[pos]
    pos += 1
    if first_len & 0x80:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or num_bytes > 4 or pos + num_bytes > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[pos : pos + num_bytes], "big")
        pos += num_bytes
    else:
        length = first_len
    if pos + length > len(data):
        raise ValueError("DER element overflows buffer")
    return tag, data[pos : pos + length], pos + length


def _der_children(content: bytes) -> List[Tuple[int, bytes]]:
    items: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, val, pos = _der_read_tlv(content, pos)
        items.append((tag, val))
    return items


def _der_decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty OID")
    first = val[0]
    arcs = [first // 40, first % 40]
    cur = 0
    for b in val[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(cur)
            cur = 0
    return ".".join(str(x) for x in arcs)


def verify_tsr_der_against_sha256(tsr_bytes: bytes, expected_sha256_hex: str) -> Tuple[bool, Dict[str, Any]]:
    """Verify RFC 3161 TimeStampResp ASN.1 DER PKIStatus & TSTInfo.messageImprint == expected digest."""
    try:
        if not tsr_bytes or len(tsr_bytes) > 131_072:
            return False, {"error": "EMPTY_OR_OVERSIZED_TSR"}
        expected_digest = bytes.fromhex(expected_sha256_hex.lower())
        if len(expected_digest) != 32:
            return False, {"error": "EXPECTED_SHA256_NOT_32_BYTES"}

        root_tag, root_body, root_end = _der_read_tlv(tsr_bytes, 0)
        if root_tag != 0x30 or root_end != len(tsr_bytes):
            return False, {"error": "INVALID_TSR_SEQUENCE"}
        top_items = _der_children(root_body)
        if len(top_items) < 2 or top_items[0][0] != 0x30 or top_items[1][0] != 0x30:
            return False, {"error": "TSR_MISSING_STATUS_OR_TOKEN"}

        status_items = _der_children(top_items[0][1])
        if not status_items or status_items[0][0] != 0x02:
            return False, {"error": "TSR_MISSING_PKI_STATUS"}
        pki_code = int.from_bytes(status_items[0][1], "big", signed=True)
        if pki_code not in (0, 1):
            return False, {"error": f"TSR_REJECTED_PKI_STATUS_{pki_code}", "pki_status_code": pki_code}

        ci_items = _der_children(top_items[1][1])
        if len(ci_items) < 2 or ci_items[0][0] != 0x06:
            return False, {"error": "TSR_INVALID_CONTENT_INFO"}
        if _der_decode_oid(ci_items[0][1]) != "1.2.840.113549.1.7.2":
            return False, {"error": "TSR_NOT_SIGNED_DATA"}
        if ci_items[1][0] != 0xA0:
            return False, {"error": "TSR_MISSING_SIGNED_DATA_WRAPPER"}

        sd_tag, sd_body, _ = _der_read_tlv(ci_items[1][1], 0)
        if sd_tag != 0x30:
            return False, {"error": "TSR_INVALID_SIGNED_DATA"}
        sd_items = _der_children(sd_body)
        if len(sd_items) < 3 or sd_items[2][0] != 0x30:
            return False, {"error": "TSR_MISSING_ENCAP_CONTENT_INFO"}

        eci_items = _der_children(sd_items[2][1])
        if len(eci_items) < 2 or eci_items[0][0] != 0x06 or eci_items[1][0] != 0xA0:
            return False, {"error": "TSR_INVALID_ENCAP_CONTENT"}
        if _der_decode_oid(eci_items[0][1]) != "1.2.840.113549.1.9.16.1.4":
            return False, {"error": "TSR_NOT_TST_INFO"}

        oct_tag, tst_der, _ = _der_read_tlv(eci_items[1][1], 0)
        if oct_tag != 0x04:
            return False, {"error": "TSR_TST_INFO_NOT_OCTET_STRING"}
        tst_tag, tst_body, _ = _der_read_tlv(tst_der, 0)
        if tst_tag != 0x30:
            return False, {"error": "TSR_INVALID_TST_INFO_SEQ"}
        tst_items = _der_children(tst_body)
        if len(tst_items) < 5:
            return False, {"error": "TSR_SHORT_TST_INFO"}

        policy_oid = _der_decode_oid(tst_items[1][1]) if tst_items[1][0] == 0x06 else ""
        if tst_items[2][0] != 0x30:
            return False, {"error": "TSR_MISSING_MESSAGE_IMPRINT"}
        mi_items = _der_children(tst_items[2][1])
        if len(mi_items) < 2 or mi_items[1][0] != 0x04:
            return False, {"error": "TSR_INVALID_MESSAGE_IMPRINT"}
        imprint_bytes = mi_items[1][1]
        if imprint_bytes != expected_digest:
            return False, {
                "error": "TSR_DIGEST_MISMATCH",
                "found_imprint_hex": imprint_bytes.hex(),
                "expected_imprint_hex": expected_sha256_hex.lower(),
            }

        serial_hex = format(int.from_bytes(tst_items[3][1], "big"), "x") if tst_items[3][0] == 0x02 else ""
        gen_time = ""
        if tst_items[4][0] in (0x18, 0x17):
            gen_time = tst_items[4][1].decode("ascii", errors="replace")

        return True, {
            "pki_status_code": pki_code,
            "policy_oid": policy_oid,
            "serial_number_hex": serial_hex,
            "gen_time_raw": gen_time,
            "message_imprint_sha256": imprint_bytes.hex(),
        }
    except Exception as exc:
        return False, {"error": f"TSR_DER_PARSE_ERROR:{type(exc).__name__}:{exc}"}


# ---------------------------------------------------------------------------
# Fail-Closed Envelope Helper
# ---------------------------------------------------------------------------

def _fail(
    error: str,
    detail: str,
    *,
    lei: str = "",
    mod97_valid: bool = False,
    company_name: str = "",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "outcome": "fail",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "error": error,
        "detail": detail[:500],
        "lei": lei,
        "mod97_valid": bool(mod97_valid),
        "entity_status": "",
        "legal_entity_status": "",
        "legal_name": company_name,
        "jurisdiction": "",
        "bic": [],
        "direct_parent_lei": None,
        "direct_parent_legal_name": None,
        "ultimate_parent_lei": None,
        "ultimate_parent_legal_name": None,
        "parent_graph": {},
        "gleif_sha256": "",
        "rfc3161_tsr": {"ok": False},
        "used_cards": [SIBLING_TSA_CARD_ID],
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "archive_cache": {
            "enabled": True,
            "cache_hit": False,
            "hit_source": "none_fail_closed",
            "discount_pct": 0,
        },
        "billing": {
            "verified_only": True,
            "billable": False,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "paid_micros": 0,
            "discount_pct": 0,
            "tier": "fail_closed_zero_charge",
        },
        "billable": False,
        "charged_micros": 0,
        "paid_micros": 0,
        "verified_at_utc": utc_now_iso(),
    }
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------
# SQLite WAL ArchiveCache (7d-30d TTL, 100% Cold / 10% Repeat)
# ---------------------------------------------------------------------------

def _resolve_default_cache_path() -> Path:
    env_p = os.environ.get("PD001_ARCHIVE_CACHE_DB", "").strip()
    if env_p:
        return Path(env_p).expanduser()
    if _RACKNERD_STATE_DIR.is_dir():
        return _RACKNERD_STATE_DIR / "gleif_lei_archive_cache.sqlite3"
    local_state = Path(__file__).resolve().parent / ".state"
    try:
        local_state.mkdir(parents=True, exist_ok=True)
        return local_state / "gleif_lei_archive_cache.sqlite3"
    except OSError:
        return Path(tempfile.gettempdir()) / "pd001_gleif_lei_archive_cache.sqlite3"


def _open_cache_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    with _CACHE_INIT_LOCK:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS gleif_archive_cache (
                cache_key TEXT PRIMARY KEY,
                lei TEXT NOT NULL,
                query_mode TEXT NOT NULL,
                gleif_sha256 TEXT NOT NULL,
                created_at_epoch REAL NOT NULL,
                expires_at_epoch REAL NOT NULL,
                payload_json TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()
    return conn


def _make_cache_key(
    *,
    query_mode: str,
    lei: str,
    company_name_norm: str,
    country: str,
    include_parents: bool,
    include_children: bool,
) -> str:
    return canonical_sha256(
        {
            "v": SCHEMA_VERSION,
            "query_mode": query_mode,
            "lei": lei,
            "company_name_norm": company_name_norm,
            "country": country,
            "include_parents": bool(include_parents),
            "include_children": bool(include_children),
        }
    )


def _cache_get(db_path: Path, cache_key: str) -> Optional[Dict[str, Any]]:
    if not db_path.is_file():
        return None
    now = time.time()
    try:
        with contextlib.closing(_open_cache_conn(db_path)) as conn:
            row = conn.execute(
                """
                SELECT lei, gleif_sha256, created_at_epoch, expires_at_epoch, payload_json, hits
                FROM gleif_archive_cache
                WHERE cache_key = ?
                """,
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            lei, gleif_sha256, created_epoch, expires_epoch, payload_json, hits = row
            if float(expires_epoch) <= now:
                conn.execute("DELETE FROM gleif_archive_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            payload = json.loads(payload_json)
            if not isinstance(payload, dict) or not payload.get("ok"):
                return None
            new_hits = int(hits or 0) + 1
            conn.execute(
                "UPDATE gleif_archive_cache SET hits = ? WHERE cache_key = ?",
                (new_hits, cache_key),
            )
            conn.commit()
            return {
                "lei": str(lei),
                "gleif_sha256": str(gleif_sha256),
                "created_at_epoch": float(created_epoch),
                "expires_at_epoch": float(expires_epoch),
                "hits": new_hits,
                "payload": payload,
            }
    except Exception:
        return None


def _cache_put(
    db_path: Path,
    *,
    cache_key: str,
    lei: str,
    query_mode: str,
    gleif_sha256: str,
    ttl_sec: int,
    payload: Mapping[str, Any],
) -> None:
    if not payload.get("ok"):
        return
    now = time.time()
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > 512 * 1024:
        return
    try:
        with contextlib.closing(_open_cache_conn(db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO gleif_archive_cache
                    (cache_key, lei, query_mode, gleif_sha256, created_at_epoch, expires_at_epoch, payload_json, hits)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    cache_key,
                    lei,
                    query_mode,
                    gleif_sha256,
                    now,
                    now + float(ttl_sec),
                    raw,
                ),
            )
            conn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Strict Official GLEIF JSON:API v1 Client & Entity Normalization
# ---------------------------------------------------------------------------

def _assert_safe_gleif_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() not in ALLOWED_GLEIF_HOSTS:
        raise ValueError(f"Disallowed GLEIF URL outside api.gleif.org: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL rejected")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, ""))


def _default_gleif_get(url: str, timeout: float = HTTP_TIMEOUT_SEC) -> Tuple[int, Dict[str, Any]]:
    safe_url = _assert_safe_gleif_url(url)
    req = urllib.request.Request(
        safe_url,
        headers={
            "Accept": "application/vnd.api+json, application/json",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_GLEIF_BYTES + 1)
            if len(raw) > MAX_GLEIF_BYTES:
                raise ValueError("GLEIF_RESPONSE_TOO_LARGE")
            doc = json.loads(raw.decode("utf-8", errors="replace"))
            return int(getattr(resp, "status", 200)), doc if isinstance(doc, dict) else {}
    except urllib.error.HTTPError as exc:
        body = exc.read(32_768).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            doc = json.loads(body) if body.strip() else {}
        except Exception:
            doc = {"raw_error": body[:300]}
        return int(exc.code), doc if isinstance(doc, dict) else {}


def _normalize_name_for_match(name: str) -> Tuple[str, List[str]]:
    low = _TOKEN_CLEAN_RE.sub(" ", str(name or "").lower()).strip()
    tokens = [t for t in low.split() if t]
    core_tokens = [t for t in tokens if t not in _LEGAL_SUFFIX_TOKENS]
    return low, (core_tokens or tokens)


def _name_matches_entity(query_name: str, record: Mapping[str, Any]) -> bool:
    q_low, q_core = _normalize_name_for_match(query_name)
    if not q_core:
        return False
    q_set = set(q_core)
    attrs = record.get("attributes") if isinstance(record.get("attributes"), Mapping) else {}
    entity = attrs.get("entity") if isinstance(attrs.get("entity"), Mapping) else {}
    names: List[str] = []
    ln = entity.get("legalName")
    if isinstance(ln, Mapping) and ln.get("name"):
        names.append(str(ln["name"]))
    for alt in entity.get("otherNames") or []:
        if isinstance(alt, Mapping) and alt.get("name"):
            names.append(str(alt["name"]))
    for alt in entity.get("transliteratedOtherNames") or []:
        if isinstance(alt, Mapping) and alt.get("name"):
            names.append(str(alt["name"]))
    for cand in names:
        c_low, c_core = _normalize_name_for_match(cand)
        if q_low == c_low or q_low in c_low or c_low in q_low:
            return True
        if q_set & set(c_core):
            return True
    return False


def _score_search_candidate(query_name: str, record: Mapping[str, Any], country: str = "") -> float:
    q_low, q_core = _normalize_name_for_match(query_name)
    q_set = set(q_core)
    attrs = record.get("attributes") if isinstance(record.get("attributes"), Mapping) else {}
    entity = attrs.get("entity") if isinstance(attrs.get("entity"), Mapping) else {}
    reg = attrs.get("registration") if isinstance(attrs.get("registration"), Mapping) else {}

    legal_name = str(((entity.get("legalName") or {}).get("name")) or "")
    c_low, c_core = _normalize_name_for_match(legal_name)
    c_set = set(c_core)

    score = 0.0
    if q_low and c_low == q_low:
        score += 1000.0
    elif q_core and c_core == q_core:
        score += 850.0
    elif q_low and c_low.startswith(q_low):
        score += 450.0

    if q_set and c_set:
        overlap = len(q_set & c_set) / float(len(q_set | c_set))
        recall = len(q_set & c_set) / float(len(q_set))
        score += 320.0 * overlap + 220.0 * recall

    reg_status = str(reg.get("status") or "").upper()
    if reg_status == "ISSUED":
        score += 180.0
    elif reg_status == "LAPSED":
        score += 40.0
    elif reg_status in ("RETIRED", "MERGED", "ANNULLED", "DUPLICATE"):
        score -= 20.0

    if str(entity.get("status") or "").upper() == "ACTIVE":
        score += 90.0
    if str(attrs.get("conformityFlag") or "").upper() == "CONFORMING":
        score += 40.0
    if attrs.get("bic"):
        score += 25.0
    if country:
        ent_country = str(((entity.get("legalAddress") or {}).get("country")) or "").upper()
        if ent_country == country:
            score += 120.0
    return round(score, 2)


def _extract_address(addr: Any) -> Dict[str, Any]:
    if not isinstance(addr, Mapping):
        return {}
    lines = [str(x) for x in (addr.get("addressLines") or []) if x]
    return {
        "address_lines": lines,
        "city": str(addr.get("city") or ""),
        "region": str(addr.get("region") or ""),
        "country": str(addr.get("country") or ""),
        "postal_code": str(addr.get("postalCode") or ""),
    }


def _extract_entity_summary(record: Mapping[str, Any], meta: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    attrs = record.get("attributes") if isinstance(record.get("attributes"), Mapping) else {}
    entity = attrs.get("entity") if isinstance(attrs.get("entity"), Mapping) else {}
    reg = attrs.get("registration") if isinstance(attrs.get("registration"), Mapping) else {}
    lei = str(attrs.get("lei") or record.get("id") or "").strip().upper()
    legal_name = str(((entity.get("legalName") or {}).get("name")) or "").strip()
    legal_name_lang = str(((entity.get("legalName") or {}).get("language")) or "").strip()

    other_names: List[Dict[str, str]] = []
    for item in (entity.get("otherNames") or [])[:8]:
        if isinstance(item, Mapping) and item.get("name"):
            other_names.append({"name": str(item["name"]), "type": str(item.get("type") or "")})

    raw_bic = attrs.get("bic")
    if isinstance(raw_bic, list):
        bic_list = [str(x).strip() for x in raw_bic if str(x).strip()]
    elif isinstance(raw_bic, str) and raw_bic.strip():
        bic_list = [raw_bic.strip()]
    else:
        bic_list = []

    raw_mic = attrs.get("mic")
    mic_list = [str(x).strip() for x in raw_mic if str(x).strip()] if isinstance(raw_mic, list) else []

    raw_sp = attrs.get("spglobal")
    sp_list = [str(x).strip() for x in raw_sp if str(x).strip()] if isinstance(raw_sp, list) else []

    reg_at = entity.get("registeredAt") if isinstance(entity.get("registeredAt"), Mapping) else {}
    legal_form = entity.get("legalForm") if isinstance(entity.get("legalForm"), Mapping) else {}
    succ = entity.get("successorEntity") if isinstance(entity.get("successorEntity"), Mapping) else {}
    succ_list = [
        {"lei": str(s.get("lei") or ""), "name": str(s.get("name") or "")}
        for s in (entity.get("successorEntities") or [])
        if isinstance(s, Mapping) and (s.get("lei") or s.get("name"))
    ]
    if (succ.get("lei") or succ.get("name")) and not succ_list:
        succ_list = [{"lei": str(succ.get("lei") or ""), "name": str(succ.get("name") or "")}]

    golden_copy_date = ""
    if isinstance(meta, Mapping):
        gc = meta.get("goldenCopy")
        if isinstance(gc, Mapping):
            golden_copy_date = str(gc.get("publishDate") or "")

    return {
        "lei": lei,
        "entity_status": str(reg.get("status") or "").upper(),
        "legal_entity_status": str(entity.get("status") or "").upper(),
        "conformity_flag": str(attrs.get("conformityFlag") or "").upper(),
        "corroboration_level": str(reg.get("corroborationLevel") or "").upper(),
        "legal_name": legal_name,
        "legal_name_language": legal_name_lang,
        "other_names": other_names,
        "jurisdiction": str(entity.get("jurisdiction") or ""),
        "category": str(entity.get("category") or ""),
        "legal_form": {
            "id": str(legal_form.get("id") or ""),
            "other": str(legal_form.get("other") or ""),
        },
        "registered_at_id": str(reg_at.get("id") or ""),
        "registered_as": str(entity.get("registeredAs") or ""),
        "creation_date": str(entity.get("creationDate") or ""),
        "legal_address": _extract_address(entity.get("legalAddress")),
        "headquarters_address": _extract_address(entity.get("headquartersAddress")),
        "bic": bic_list,
        "mic": mic_list,
        "ocid": str(attrs.get("ocid") or ""),
        "permid": str(attrs.get("permid") or ""),
        "spglobal": sp_list,
        "initial_registration_date": str(reg.get("initialRegistrationDate") or ""),
        "last_update_date": str(reg.get("lastUpdateDate") or ""),
        "next_renewal_date": str(reg.get("nextRenewalDate") or ""),
        "managing_lou": str(reg.get("managingLou") or ""),
        "golden_copy_publish_date": golden_copy_date,
        "successor_entities": succ_list,
        "evidence_url": f"{GLEIF_API_BASE}/lei-records/{lei}" if lei else "",
        "gleif_portal_url": f"{GLEIF_PORTAL_BASE}/{lei}" if lei else "",
    }


def _fetch_parent_edge(
    lei: str,
    rel_key: str,
    relationships: Mapping[str, Any],
    http_get: HttpGetterFn,
) -> Dict[str, Any]:
    """Fetch either the parent lei-record (+ relationship-record) or reporting-exception for direct/ultimate parent."""
    rel_obj = relationships.get(rel_key) if isinstance(relationships.get(rel_key), Mapping) else {}
    links = rel_obj.get("links") if isinstance(rel_obj.get("links"), Mapping) else {}

    parent_url = str(links.get("lei-record") or links.get("related") or "").strip()
    rel_rec_url = str(links.get("relationship-record") or "").strip()
    exc_url = str(links.get("reporting-exception") or "").strip()

    if not parent_url and not exc_url:
        parent_url = f"{GLEIF_API_BASE}/lei-records/{lei}/{rel_key}"

    if parent_url:
        st, doc = http_get(parent_url, HTTP_TIMEOUT_SEC)
        if st == 200 and isinstance(doc.get("data"), Mapping):
            summary = _extract_entity_summary(doc["data"], doc.get("meta") if isinstance(doc.get("meta"), Mapping) else None)
            rel_meta: Dict[str, Any] = {}
            if rel_rec_url:
                rst, rdoc = http_get(rel_rec_url, HTTP_TIMEOUT_SEC)
                if rst == 200 and isinstance(rdoc.get("data"), Mapping):
                    rattrs = rdoc["data"].get("attributes") or {}
                    rel_info = rattrs.get("relationship") or {}
                    reg_info = rattrs.get("registration") or {}
                    rel_meta = {
                        "relationship_type": str(rel_info.get("type") or ""),
                        "relationship_status": str(rel_info.get("status") or ""),
                        "accounting_standard": str(rel_info.get("accountingStandard") or ""),
                        "registration_status": str(reg_info.get("status") or ""),
                    }
            return {
                "found": True,
                "lei": summary["lei"],
                "legal_name": summary["legal_name"],
                "entity_status": summary["entity_status"],
                "legal_entity_status": summary["legal_entity_status"],
                "jurisdiction": summary["jurisdiction"],
                "bic": summary["bic"],
                "evidence_url": summary["evidence_url"],
                "relationship": rel_meta,
                "reporting_exception": None,
            }
        if st == 404 and not exc_url:
            exc_url = f"{GLEIF_API_BASE}/lei-records/{lei}/{rel_key}-reporting-exception"

    if exc_url:
        est, edoc = http_get(exc_url, HTTP_TIMEOUT_SEC)
        if est == 200 and isinstance(edoc.get("data"), Mapping):
            eattrs = edoc["data"].get("attributes") or {}
            return {
                "found": False,
                "lei": None,
                "legal_name": None,
                "entity_status": "",
                "legal_entity_status": "",
                "jurisdiction": "",
                "bic": [],
                "evidence_url": exc_url,
                "relationship": {},
                "reporting_exception": {
                    "category": str(eattrs.get("category") or ""),
                    "reason": str(eattrs.get("reason") or ""),
                    "reference": eattrs.get("reference"),
                },
            }

    return {
        "found": False,
        "lei": None,
        "legal_name": None,
        "entity_status": "",
        "legal_entity_status": "",
        "jurisdiction": "",
        "bic": [],
        "evidence_url": parent_url or exc_url,
        "relationship": {},
        "reporting_exception": {"category": "", "reason": "UNAVAILABLE_OR_NOT_REPORTED", "reference": None},
    }


def _fetch_direct_children_preview(lei: str, http_get: HttpGetterFn) -> Dict[str, Any]:
    url = f"{GLEIF_API_BASE}/lei-records/{lei}/direct-children?page[size]=5"
    st, doc = http_get(url, HTTP_TIMEOUT_SEC)
    if st != 200 or not isinstance(doc.get("data"), list):
        return {"ok": st == 404, "http_status": st, "children_sample": [], "total_returned": 0}
    items: List[Dict[str, Any]] = []
    for rec in doc["data"][:5]:
        if isinstance(rec, Mapping):
            s = _extract_entity_summary(rec)
            items.append(
                {
                    "lei": s["lei"],
                    "legal_name": s["legal_name"],
                    "entity_status": s["entity_status"],
                    "jurisdiction": s["jurisdiction"],
                    "bic": s["bic"],
                }
            )
    pag = ((doc.get("meta") or {}).get("pagination") or {}) if isinstance(doc.get("meta"), Mapping) else {}
    return {
        "ok": True,
        "http_status": st,
        "total_count": int(pag.get("total") or len(items)),
        "total_returned": len(items),
        "children_sample": items,
    }


# ---------------------------------------------------------------------------
# Recursive Sibling Invocation: multi_tsa_rfc3161_failover_molecule (PD-003)
# ---------------------------------------------------------------------------

def _read_first_secret(candidates: Sequence[str]) -> str:
    for cand in candidates:
        p = str(cand or "").strip()
        if not p:
            continue
        fp = Path(p)
        if fp.is_file():
            try:
                val = fp.read_text(encoding="utf-8").strip()
                if val:
                    return val
            except Exception:
                pass
    return ""


def _invoke_multi_tsa_via_runner(
    sha256_hex: str,
    *,
    include_tsr_base64: bool,
    timeout: float,
) -> Optional[Dict[str, Any]]:
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret(_RUNNER_TOKEN_CANDIDATES)
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
    body = json.dumps(
        {
            "inputs": {
                "sha256": sha256_hex,
                "mode": "issue",
                "include_tsr_base64": True,
                "tsa_order": ["digicert", "sectigo", "freetsa"],
            }
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    t0 = time.monotonic()
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            env = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
        res = env.get("result") if isinstance(env, Mapping) else None
        if isinstance(res, dict) and res.get("ok"):
            out = dict(res)
            out["_transport"] = "bazaar_hand_runner"
            out["_cache_hit"] = bool(env.get("cache_hit"))
            out["_elapsed_ms"] = int((time.monotonic() - t0) * 1000)
            if not include_tsr_base64:
                out["_tsr_base64_for_verify"] = out.get("tsr_base64", "")
            return out
    except Exception:
        return None
    return None


def _invoke_multi_tsa_via_store_v2(
    sha256_hex: str,
    *,
    include_tsr_base64: bool,
    timeout: float,
) -> Optional[Dict[str, Any]]:
    buyer_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_first_secret(_BUYER_KEY_CANDIDATES)
    if not buyer_tok:
        return None
    idem_key = f"pd001_tsa_{sha256_hex[:20]}_{int(time.time() // 60)}"
    endpoint = f"{_STORE_URL_DEFAULT}/use/{urllib.parse.quote(SIBLING_TSA_CARD_ID, safe='')}"
    body = json.dumps(
        {
            "input": {
                "sha256": sha256_hex,
                "mode": "issue",
                "include_tsr_base64": True,
                "tsa_order": ["digicert", "sectigo", "freetsa"],
            },
            "idem_key": idem_key,
            "max_cost_micros": 15_000,
            "timeout_sec": min(timeout, 15.0),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {buyer_tok}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Idempotency-Key": idem_key,
        },
    )
    t0 = time.monotonic()
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            doc = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
        out = doc.get("output") if isinstance(doc, Mapping) else None
        if isinstance(out, dict) and doc.get("outcome") == "ok" and out.get("ok"):
            res = dict(out)
            res["_transport"] = "store_v2_live"
            res["_run_id"] = str(doc.get("run_id") or "")
            res["_paid_micros"] = int(doc.get("paid_micros") or 0)
            res["_elapsed_ms"] = int((time.monotonic() - t0) * 1000)
            if not include_tsr_base64:
                res["_tsr_base64_for_verify"] = res.get("tsr_base64", "")
            return res
    except Exception:
        return None
    return None


def _default_tsa_invoker(sha256_hex: str, include_tsr_base64: bool, timeout: float) -> Dict[str, Any]:
    res = _invoke_multi_tsa_via_runner(sha256_hex, include_tsr_base64=include_tsr_base64, timeout=timeout)
    if res is not None:
        return res
    res2 = _invoke_multi_tsa_via_store_v2(sha256_hex, include_tsr_base64=include_tsr_base64, timeout=timeout)
    if res2 is not None:
        return res2
    return {
        "ok": False,
        "error": "SIBLING_MULTI_TSA_UNAVAILABLE",
        "detail": (
            f"Sibling node '{SIBLING_TSA_CARD_ID}' could not be reached via bazaar-hand-runner "
            "or Store-v2 buyer key; fail-closed $0."
        ),
    }


def _verify_and_format_tsr(
    raw_tsa: Mapping[str, Any],
    *,
    gleif_sha256: str,
    include_tsr_base64: bool,
) -> Tuple[bool, Dict[str, Any]]:
    if not isinstance(raw_tsa, Mapping) or not raw_tsa.get("ok"):
        return False, {
            "ok": False,
            "error": str((raw_tsa or {}).get("error") or "TSA_FAILED"),
            "detail": str((raw_tsa or {}).get("detail") or "multi_tsa_rfc3161_failover_molecule returned ok=False"),
        }

    reported_imprint = str(raw_tsa.get("message_imprint_sha256") or "").lower()
    if reported_imprint and reported_imprint != gleif_sha256.lower():
        return False, {"ok": False, "error": "TSA_REPORTED_IMPRINT_MISMATCH"}

    tsr_b64 = str(raw_tsa.get("_tsr_base64_for_verify") or raw_tsa.get("tsr_base64") or "").strip()
    if not tsr_b64:
        return False, {"ok": False, "error": "TSA_MISSING_DER_TSR_BASE64"}

    try:
        tsr_bytes = base64.b64decode(tsr_b64, validate=True)
    except Exception:
        return False, {"ok": False, "error": "TSA_INVALID_BASE64"}

    der_ok, der_info = verify_tsr_der_against_sha256(tsr_bytes, gleif_sha256)
    if not der_ok:
        return False, {"ok": False, "error": der_info.get("error", "TSA_DER_VERIFY_FAILED"), "der_info": der_info}

    tsr_sha256 = hashlib.sha256(tsr_bytes).hexdigest()
    rep_tsr_sha = str(raw_tsa.get("tsr_sha256") or "").lower()
    if rep_tsr_sha and rep_tsr_sha != tsr_sha256:
        return False, {"ok": False, "error": "TSA_TSR_SHA256_MISMATCH"}

    formatted: Dict[str, Any] = {
        "ok": True,
        "tsa_source": f"bazaar:{SIBLING_TSA_CARD_ID}",
        "transport": str(raw_tsa.get("_transport") or "bazaar_hand_runner"),
        "tsa_provider": str(raw_tsa.get("tsa_provider") or ""),
        "tsa_url": str(raw_tsa.get("tsa_url") or ""),
        "pki_status": str(raw_tsa.get("pki_status") or "granted"),
        "pki_status_code": int(der_info["pki_status_code"]),
        "gen_time_utc": str(raw_tsa.get("gen_time_utc") or der_info.get("gen_time_raw") or ""),
        "serial_number_hex": str(raw_tsa.get("serial_number_hex") or der_info.get("serial_number_hex") or ""),
        "policy_oid": str(raw_tsa.get("policy_oid") or der_info.get("policy_oid") or ""),
        "message_imprint_sha256": gleif_sha256,
        "digest_verified": True,
        "cms_signature_verified": bool(raw_tsa.get("cms_signature_verified", False)),
        "failover_used": bool(raw_tsa.get("failover_used", False)),
        "tsr_bytes_len": len(tsr_bytes),
        "tsr_sha256": tsr_sha256,
        "tsr_base64": tsr_b64 if include_tsr_base64 else "",
    }
    if raw_tsa.get("_run_id"):
        formatted["sibling_run_id"] = str(raw_tsa["_run_id"])
    return True, formatted


# ---------------------------------------------------------------------------
# Concurrent Helper Execution with Bounded Stack Size (RLIMIT_AS Safe)
# ---------------------------------------------------------------------------

def _run_concurrent_tasks(tasks: Dict[str, Callable[[], Any]]) -> Dict[str, Any]:
    if not tasks:
        return {}
    prev_stack = threading.stack_size()
    try:
        try:
            threading.stack_size(512 * 1024)
        except (ValueError, RuntimeError):
            pass
        results: Dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=min(4, len(tasks))) as pool:
            futs = {pool.submit(fn): name for name, fn in tasks.items()}
            for fut, name in futs.items():
                results[name] = fut.result()
        return results
    finally:
        try:
            threading.stack_size(prev_stack)
        except (ValueError, RuntimeError):
            pass


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------

def _parse_bool(val: Any, field: str, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    raise ValueError(f"Field '{field}' must be a boolean")


def _parse_ttl_sec(inputs: Mapping[str, Any]) -> int:
    if inputs.get("cache_ttl_sec") is not None:
        raw = inputs["cache_ttl_sec"]
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError("cache_ttl_sec must be an integer")
        return max(MIN_CACHE_TTL_SEC, min(int(raw), MAX_CACHE_TTL_SEC))
    if inputs.get("cache_ttl_days") is not None:
        raw_d = inputs["cache_ttl_days"]
        if isinstance(raw_d, bool) or not isinstance(raw_d, (int, float)):
            raise ValueError("cache_ttl_days must be an integer")
        return max(MIN_CACHE_TTL_SEC, min(int(raw_d) * 86_400, MAX_CACHE_TTL_SEC))
    return DEFAULT_CACHE_TTL_SEC


def handle(
    inputs: Dict[str, Any],
    ctx: Optional[Dict[str, Any]] = None,
    *,
    http_getter: Optional[HttpGetterFn] = None,
    tsa_invoker: Optional[TsaInvokerFn] = None,
    cache_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify ISO 17442 LEI + GLEIF v1 corporate ownership graph + RFC-3161 witness."""
    t0 = time.monotonic()
    _ = ctx

    if not isinstance(inputs, dict):
        return _fail("INVALID_INPUT_OBJECT", f"Expected JSON object, got {type(inputs).__name__}")

    unknown_keys = sorted(k for k in inputs.keys() if not str(k).startswith("_") and k not in _ALLOWED_INPUT_KEYS)
    if unknown_keys:
        return _fail("UNKNOWN_INPUT_KEYS", f"Unsupported input keys: {', '.join(unknown_keys)}")

    raw_lei = inputs.get("lei")
    raw_name = inputs.get("company_name")
    lei_str = raw_lei.strip() if isinstance(raw_lei, str) else ""
    name_str = raw_name.strip() if isinstance(raw_name, str) else ""

    if raw_lei is not None and not isinstance(raw_lei, str):
        return _fail("INVALID_LEI_TYPE", "lei must be a string")
    if raw_name is not None and not isinstance(raw_name, str):
        return _fail("INVALID_COMPANY_NAME_TYPE", "company_name must be a string")

    if not lei_str and not name_str:
        return _fail(
            "MISSING_LEI_OR_COMPANY_NAME",
            "At least one of 'lei' or 'company_name' must be provided",
        )

    if name_str and (len(name_str) > MAX_COMPANY_NAME_LEN or _CTRL_CHARS_RE.search(name_str)):
        return _fail(
            "INVALID_COMPANY_NAME",
            "company_name contains forbidden control characters or exceeds max length",
            company_name=name_str[:80],
        )

    raw_country = str(inputs.get("country") or "").strip().upper()
    if raw_country and not _COUNTRY_RE.match(raw_country):
        return _fail("INVALID_COUNTRY_CODE", "country must be a 2-letter ISO-3166 alpha-2 code")

    try:
        include_parents = _parse_bool(inputs.get("include_parents"), "include_parents", True)
        include_children = _parse_bool(inputs.get("include_children"), "include_children", False)
        include_tsr_base64 = _parse_bool(inputs.get("include_tsr_base64"), "include_tsr_base64", True)
        bypass_cache = _parse_bool(inputs.get("bypass_cache"), "bypass_cache", False) or _parse_bool(
            inputs.get("force_live"), "force_live", False
        )
        ttl_sec = _parse_ttl_sec(inputs)
    except ValueError as exc:
        return _fail("INVALID_PARAMETERS", str(exc))

    # 1. Fail-closed ISO 17442 / ISO 7064 Mod 97-10 validation BEFORE any network call or charge
    norm_lei = ""
    if lei_str:
        mod97 = validate_lei_mod97(lei_str)
        if not mod97["valid"]:
            return _fail(
                "INVALID_LEI_MOD97",
                mod97["reason"],
                lei=mod97["lei_normalized"],
                mod97_valid=False,
                company_name=name_str,
                extra={"mod97_check": mod97},
            )
        norm_lei = mod97["lei_normalized"]

    query_mode = "lei" if norm_lei else "company_name"
    name_norm_key = " ".join(_TOKEN_CLEAN_RE.sub(" ", name_str.lower()).split()) if not norm_lei else ""
    db_path = cache_db_path or _resolve_default_cache_path()
    cache_key = _make_cache_key(
        query_mode=query_mode,
        lei=norm_lei,
        company_name_norm=name_norm_key,
        country=raw_country,
        include_parents=include_parents,
        include_children=include_children,
    )

    # 2. Check ArchiveCache (7d-30d TTL -> 10% repeat price = 1,000 micros)
    if not bypass_cache:
        cached = _cache_get(db_path, cache_key)
        if cached is not None:
            out = json.loads(json.dumps(cached["payload"]))
            # Cross-check name if caller supplied lei + company_name against cached record
            if norm_lei and name_str:
                cached_names = [out.get("legal_name", "")] + [
                    x.get("name", "") for x in (out.get("other_names") or []) if isinstance(x, Mapping)
                ]
                q_low, q_core = _normalize_name_for_match(name_str)
                q_set = set(q_core)
                matched_cached = any(
                    (q_low == _normalize_name_for_match(cn)[0])
                    or (q_low in _normalize_name_for_match(cn)[0])
                    or (_normalize_name_for_match(cn)[0] in q_low)
                    or bool(q_set & set(_normalize_name_for_match(cn)[1]))
                    for cn in cached_names
                    if cn
                )
                if not matched_cached:
                    return _fail(
                        "LEI_COMPANY_NAME_MISMATCH",
                        f"LEI {norm_lei} belongs to '{out.get('legal_name')}', which does not match '{name_str}'",
                        lei=norm_lei,
                        mod97_valid=True,
                        company_name=name_str,
                    )

            tsr_obj = out.get("rfc3161_tsr")
            if isinstance(tsr_obj, dict) and not include_tsr_base64:
                tsr_obj["tsr_base64"] = ""
            out["cache_hit"] = True
            out["archive_cache_discount_pct"] = CACHE_HIT_DISCOUNT_PCT
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            out["charged_micros"] = CACHE_HIT_PRICE_MICROS
            out["billable"] = True
            out["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "sqlite_wal_archive_cache",
                "cache_key": cache_key,
                "ttl_sec": ttl_sec,
                "discount_pct": CACHE_HIT_DISCOUNT_PCT,
                "cache_hits_count": cached["hits"],
                "original_captured_at_utc": utc_now_iso(cached["created_at_epoch"]),
                "expires_at_utc": utc_now_iso(cached["expires_at_epoch"]),
            }
            out["billing"] = {
                "verified_only": True,
                "billable": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "discount_pct": CACHE_HIT_DISCOUNT_PCT,
                "tier": "archive_cache_10pct",
            }
            out["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            return out

    # 3. Live Official GLEIF JSON:API v1 Query
    get_fn = http_getter or _default_gleif_get
    primary_record: Optional[Dict[str, Any]] = None
    primary_meta: Dict[str, Any] = {}
    matched_candidates: List[Dict[str, Any]] = []

    if norm_lei:
        try:
            st, doc = get_fn(f"{GLEIF_API_BASE}/lei-records/{norm_lei}", HTTP_TIMEOUT_SEC)
        except Exception as exc:
            return _fail(
                "GLEIF_UPSTREAM_ERROR",
                f"GLEIF request failed: {exc}",
                lei=norm_lei,
                mod97_valid=True,
                company_name=name_str,
            )
        if st == 404:
            return _fail(
                "LEI_NOT_FOUND_IN_GLEIF",
                f"LEI {norm_lei} passed ISO 7064 Mod 97-10 but does not exist in GLEIF",
                lei=norm_lei,
                mod97_valid=True,
                company_name=name_str,
            )
        if st != 200 or not isinstance(doc.get("data"), dict):
            return _fail(
                "GLEIF_UPSTREAM_ERROR",
                f"GLEIF returned HTTP {st}",
                lei=norm_lei,
                mod97_valid=True,
                company_name=name_str,
            )
        primary_record = doc["data"]
        primary_meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
        if name_str and not _name_matches_entity(name_str, primary_record):
            actual_name = str((((primary_record.get("attributes") or {}).get("entity") or {}).get("legalName") or {}).get("name") or "")
            return _fail(
                "LEI_COMPANY_NAME_MISMATCH",
                f"LEI {norm_lei} belongs to '{actual_name}', which does not match '{name_str}'",
                lei=norm_lei,
                mod97_valid=True,
                company_name=name_str,
            )
    else:
        country_qs = f"&filter[entity.legalAddress.country]={raw_country}" if raw_country else ""
        q_enc = urllib.parse.quote(name_str)
        names_url = f"{GLEIF_API_BASE}/lei-records?filter[entity.names]={q_enc}{country_qs}&page[size]={MAX_SEARCH_PAGE_SIZE}"
        fulltext_url = f"{GLEIF_API_BASE}/lei-records?filter[fulltext]={q_enc}{country_qs}&page[size]={MAX_SEARCH_PAGE_SIZE}"
        try:
            search_res = _run_concurrent_tasks(
                {
                    "names": lambda: get_fn(names_url, HTTP_TIMEOUT_SEC),
                    "fulltext": lambda: get_fn(fulltext_url, HTTP_TIMEOUT_SEC),
                }
            )
        except Exception as exc:
            return _fail(
                "GLEIF_UPSTREAM_ERROR",
                f"GLEIF search failed: {exc}",
                company_name=name_str,
            )

        by_lei: Dict[str, Dict[str, Any]] = {}
        ok_http = False
        last_status = 0
        for bucket in ("names", "fulltext"):
            st, doc = search_res[bucket]
            last_status = st
            if st == 200 and isinstance(doc, Mapping):
                ok_http = True
                if not primary_meta and isinstance(doc.get("meta"), dict):
                    primary_meta = doc["meta"]
                for item in doc.get("data") or []:
                    if isinstance(item, dict):
                        cid = str(item.get("id") or ((item.get("attributes") or {}).get("lei")) or "").strip().upper()
                        if cid and cid not in by_lei:
                            by_lei[cid] = item

        if not ok_http:
            return _fail(
                "GLEIF_UPSTREAM_ERROR",
                f"GLEIF search endpoints returned HTTP {last_status}",
                company_name=name_str,
            )
        if not by_lei:
            return _fail(
                "ENTITY_NOT_FOUND_IN_GLEIF",
                f"No GLEIF entity matched company_name={name_str!r}",
                company_name=name_str,
            )

        scored: List[Tuple[float, Dict[str, Any]]] = sorted(
            ((_score_search_candidate(name_str, rec, raw_country), rec) for rec in by_lei.values()),
            key=lambda pair: pair[0],
            reverse=True,
        )
        primary_record = scored[0][1]
        for sc, rec in scored[:5]:
            s = _extract_entity_summary(rec, primary_meta)
            matched_candidates.append(
                {
                    "lei": s["lei"],
                    "legal_name": s["legal_name"],
                    "entity_status": s["entity_status"],
                    "legal_entity_status": s["legal_entity_status"],
                    "jurisdiction": s["jurisdiction"],
                    "bic": s["bic"],
                    "match_score": sc,
                }
            )

    summary = _extract_entity_summary(primary_record, primary_meta)
    resolved_lei = summary["lei"]
    mod97_resolved = validate_lei_mod97(resolved_lei)
    if not mod97_resolved["valid"] or not summary["legal_name"]:
        return _fail(
            "MALFORMED_GLEIF_RECORD",
            f"GLEIF returned invalid LEI or empty legal_name: {resolved_lei!r}",
            lei=resolved_lei,
            mod97_valid=bool(mod97_resolved["valid"]),
            company_name=summary["legal_name"] or name_str,
        )

    # 4. Concurrent Parent-Child Graph Traversal
    relationships = primary_record.get("relationships") if isinstance(primary_record.get("relationships"), Mapping) else {}
    graph_tasks: Dict[str, Callable[[], Any]] = {}
    if include_parents:
        graph_tasks["direct_parent"] = lambda: _fetch_parent_edge(resolved_lei, "direct-parent", relationships, get_fn)
        graph_tasks["ultimate_parent"] = lambda: _fetch_parent_edge(resolved_lei, "ultimate-parent", relationships, get_fn)
    if include_children:
        graph_tasks["direct_children"] = lambda: _fetch_direct_children_preview(resolved_lei, get_fn)

    try:
        graph_res = _run_concurrent_tasks(graph_tasks)
    except Exception as exc:
        return _fail(
            "GLEIF_PARENT_GRAPH_ERROR",
            f"Parent-child traversal failed: {exc}",
            lei=resolved_lei,
            mod97_valid=True,
            company_name=summary["legal_name"],
        )

    dp_info = graph_res.get("direct_parent") if include_parents else None
    up_info = graph_res.get("ultimate_parent") if include_parents else None

    direct_parent_lei = dp_info.get("lei") if isinstance(dp_info, Mapping) else None
    direct_parent_legal_name = dp_info.get("legal_name") if isinstance(dp_info, Mapping) else None
    ultimate_parent_lei = up_info.get("lei") if isinstance(up_info, Mapping) else None
    ultimate_parent_legal_name = up_info.get("legal_name") if isinstance(up_info, Mapping) else None

    parent_graph: Dict[str, Any] = {"included": bool(include_parents)}
    if include_parents and isinstance(dp_info, Mapping) and isinstance(up_info, Mapping):
        parent_graph.update(
            {
                "direct_parent": dp_info,
                "ultimate_parent": up_info,
                "is_ultimate_parent_self": bool(
                    not direct_parent_lei and not ultimate_parent_lei and (dp_info.get("reporting_exception") or up_info.get("reporting_exception"))
                ),
            }
        )
    if include_children and "direct_children" in graph_res:
        parent_graph["direct_children"] = graph_res["direct_children"]

    # 5. Deterministic Canonical gleif_sha256 + Recursive multi_tsa_rfc3161_failover_molecule Call
    gleif_record_sha256 = canonical_sha256(primary_record)
    witness_snapshot = {
        "schema_version": SCHEMA_VERSION,
        "lei": resolved_lei,
        "mod97_valid": True,
        "entity_status": summary["entity_status"],
        "legal_entity_status": summary["legal_entity_status"],
        "legal_name": summary["legal_name"],
        "jurisdiction": summary["jurisdiction"],
        "bic": summary["bic"],
        "managing_lou": summary["managing_lou"],
        "golden_copy_publish_date": summary["golden_copy_publish_date"],
        "direct_parent_lei": direct_parent_lei,
        "direct_parent_legal_name": direct_parent_legal_name,
        "ultimate_parent_lei": ultimate_parent_lei,
        "ultimate_parent_legal_name": ultimate_parent_legal_name,
        "parent_graph": parent_graph,
        "gleif_record_sha256": gleif_record_sha256,
    }
    gleif_sha256 = canonical_sha256(witness_snapshot)

    tsa_fn = tsa_invoker or _default_tsa_invoker
    try:
        raw_tsa = tsa_fn(gleif_sha256, include_tsr_base64, TSA_TIMEOUT_SEC)
    except Exception as exc:
        return _fail(
            "RFC3161_TSA_FAILED",
            f"Sibling '{SIBLING_TSA_CARD_ID}' invocation failed: {exc}",
            lei=resolved_lei,
            mod97_valid=True,
            company_name=summary["legal_name"],
            extra={"gleif_sha256": gleif_sha256},
        )

    tsa_ok, rfc3161_tsr = _verify_and_format_tsr(
        raw_tsa,
        gleif_sha256=gleif_sha256,
        include_tsr_base64=True,
    )
    if not tsa_ok:
        return _fail(
            "RFC3161_TSA_FAILED",
            str(rfc3161_tsr.get("detail") or rfc3161_tsr.get("error") or "Unverified RFC 3161 TSR"),
            lei=resolved_lei,
            mod97_valid=True,
            company_name=summary["legal_name"],
            extra={"gleif_sha256": gleif_sha256, "rfc3161_tsr": rfc3161_tsr},
        )

    now_epoch = time.time()
    result: Dict[str, Any] = {
        "ok": True,
        "outcome": "ok",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "query_mode": query_mode,
        "lei": resolved_lei,
        "mod97_valid": True,
        "mod97_check": mod97_resolved,
        "entity_status": summary["entity_status"],
        "legal_entity_status": summary["legal_entity_status"],
        "conformity_flag": summary["conformity_flag"],
        "corroboration_level": summary["corroboration_level"],
        "legal_name": summary["legal_name"],
        "legal_name_language": summary["legal_name_language"],
        "other_names": summary["other_names"],
        "jurisdiction": summary["jurisdiction"],
        "category": summary["category"],
        "legal_form": summary["legal_form"],
        "registered_at_id": summary["registered_at_id"],
        "registered_as": summary["registered_as"],
        "creation_date": summary["creation_date"],
        "legal_address": summary["legal_address"],
        "headquarters_address": summary["headquarters_address"],
        "bic": summary["bic"],
        "mic": summary["mic"],
        "ocid": summary["ocid"],
        "permid": summary["permid"],
        "spglobal": summary["spglobal"],
        "initial_registration_date": summary["initial_registration_date"],
        "last_update_date": summary["last_update_date"],
        "next_renewal_date": summary["next_renewal_date"],
        "managing_lou": summary["managing_lou"],
        "golden_copy_publish_date": summary["golden_copy_publish_date"],
        "successor_entities": summary["successor_entities"],
        "evidence_url": summary["evidence_url"],
        "gleif_portal_url": summary["gleif_portal_url"],
        "direct_parent_lei": direct_parent_lei,
        "direct_parent_legal_name": direct_parent_legal_name,
        "ultimate_parent_lei": ultimate_parent_lei,
        "ultimate_parent_legal_name": ultimate_parent_legal_name,
        "parent_graph": parent_graph,
        "matched_candidates": matched_candidates,
        "gleif_record_sha256": gleif_record_sha256,
        "gleif_sha256": gleif_sha256,
        "rfc3161_tsr": rfc3161_tsr,
        "used_cards": [SIBLING_TSA_CARD_ID],
        "composed_nodes": [
            {
                "card_id": SIBLING_TSA_CARD_ID,
                "purpose": "RFC-3161 ASN.1 DER timestamping with DigiCert/Sectigo/FreeTSA active failover",
                "transport": rfc3161_tsr["transport"],
                "tsa_provider": rfc3161_tsr["tsa_provider"],
                "digest_verified": True,
            }
        ],
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "archive_cache": {
            "enabled": True,
            "cache_hit": False,
            "hit_source": "live_gleif_api_v1",
            "cache_key": cache_key,
            "ttl_sec": ttl_sec,
            "discount_pct": 0,
            "original_captured_at_utc": utc_now_iso(now_epoch),
            "expires_at_utc": utc_now_iso(now_epoch + ttl_sec),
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
        "billable": True,
        "charged_micros": LIST_PRICE_MICROS,
        "paid_micros": LIST_PRICE_MICROS,
        "verified_at_utc": utc_now_iso(now_epoch),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }

    _cache_put(
        db_path,
        cache_key=cache_key,
        lei=resolved_lei,
        query_mode=query_mode,
        gleif_sha256=gleif_sha256,
        ttl_sec=ttl_sec,
        payload=result,
    )
    if not include_tsr_base64 and isinstance(result.get("rfc3161_tsr"), dict):
        result["rfc3161_tsr"]["tsr_base64"] = ""
    return result


__all__ = [
    "CARD_ID",
    "HAND_ID",
    "LIST_PRICE_MICROS",
    "CACHE_HIT_PRICE_MICROS",
    "validate_lei_mod97",
    "verify_tsr_der_against_sha256",
    "handle",
]
