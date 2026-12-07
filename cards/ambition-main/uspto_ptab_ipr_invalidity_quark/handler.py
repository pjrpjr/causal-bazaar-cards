"""PD-009 Sovereign Quark Causal Hand: USPTO PTAB/IPR Post-Grant Invalidity & Prior-Art Search.

Card ID : uspto_ptab_ipr_invalidity_quark
Hand ID : h_uspto_ptab_ipr_invalidity_v1
Layer   : L1_meta_routed (curated) | Scale: quark | Mother: ambition-main
Demand  : PD-009 (reverse-ordered by patent-fda-breakout-organism 9836d4ab)

Pure Python 3.12+ standard library (`0` third-party dependencies, `0` unclosed resources
under `-W error::ResourceWarning`).

Live Dual-Source Architecture:
  1. USPTO PTAB Post-Grant Proceedings (IPR / PGR / CBM / DER):
     - Queries live Unified Patents PTAB Elasticsearch & full-docket API
       (`api.unifiedpatents.com/cases/ptab/_search`, `/patents/{id}/cases`,
       `/cases/ptab/{case_number}`) + optional BYOK official USPTO ODP v3
       (`api.uspto.gov/api/v1/patent/trials/proceedings/search` when `USPTO_ODP_API_KEY` set).
     - Extracts `trial_number`, `proceeding_type`, `status`, `institution_decision`,
       `final_written_decision`, `challenged_claims`, `asserted_grounds`, `petitioner`,
       `patent_owner`, `judges`, `lawfirms`, PTAB prior-art Exhibits, and `evidence_url`.
  2. Prior-Art & Citation Graph Cross-Verification (`include_prior_art=true`):
     - Live Google Patents HTML parser (`patents.google.com/patent/{id}/en`, with automatic
       failover to sibling `us_zero_ram_web_markdown_fetch_live`) separating
       `examiner` (`examinerCited *`), `third_party`, and `applicant` backward citations,
       NPL citations, forward citations, legal events, and litigation markers.
     - Cross-checked with Unified Patents `patents/{id}` & `pqai/patent` semantic prior art.
  3. Cryptographic Witness & ArchiveCache:
     - Recursively invokes graduated sibling `multi_tsa_rfc3161_failover_molecule`
       (verified ASN.1 DER TimeStampResp) + Ed25519 signature (`witness.ed25519`, `witness.tsa`).
     - Persistent SQLite WAL ArchiveCache (7d default TTL: 100% cold $0.04 / 10% repeat $0.004).
     - Strict Verified-Only Billing: invalid or non-existent US patent numbers fail closed at $0.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = "pd009.uspto_ptab_ipr_invalidity.v1"
CARD_ID = "uspto_ptab_ipr_invalidity_quark"
HAND_ID = "h_uspto_ptab_ipr_invalidity_v1"

SIBLING_TSA_CARD_ID = "multi_tsa_rfc3161_failover_molecule"
SIBLING_WEB_CARD_ID = "us_zero_ram_web_markdown_fetch_live"

LIST_PRICE_MICROS = 40_000         # $0.0400 live cold lookup
CACHE_HIT_PRICE_MICROS = 4_000     # $0.0040 10% ArchiveCache repeat (90% off)
CACHE_HIT_DISCOUNT_PCT = 90

DEFAULT_CACHE_TTL_DAYS = 7
MIN_CACHE_TTL_DAYS = 1
MAX_CACHE_TTL_DAYS = 30
DEFAULT_CACHE_TTL_SEC = DEFAULT_CACHE_TTL_DAYS * 86_400

UP_API_BASE = "https://api.unifiedpatents.com"
GP_PATENT_URL_TMPL = "https://patents.google.com/patent/{patent_id}/en"
GP_XHR_URL_TMPL = "https://patents.google.com/xhr/result?id=patent/{patent_id}/en"
USPTO_ODP_TRIALS_URL = "https://api.uspto.gov/api/v1/patent/trials/proceedings/search"

HTTP_TIMEOUT_SEC = 14.0
TSA_TIMEOUT_SEC = 18.0
MAX_HTTP_BYTES = 4 * 1024 * 1024
MAX_TRIALS_ENRICHED = 8
MAX_PRIOR_ART_ITEMS = 30

USER_AGENT_API = "CausalBazaar-USPTO-PTAB-Quark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"
USER_AGENT_BROWSER = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

_STORE_URL_DEFAULT = os.environ.get("BAZAAR_STORE_URL", "https://store-v2.206.189.67.53.sslip.io").rstrip("/")
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)
_BUYER_KEY_CANDIDATES = (
    os.environ.get("PD009_BUYER_KEY_FILE", ""),
    os.environ.get("BAZAAR_BUYER_KEY_FILE", ""),
    "/root/ainaive-work/s2_hypergraph_gen2/caller_key.secret",
    "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
)
_RACKNERD_STATE_DIR = Path("/root/ainaive-work/bazaar-hand-runner/state")
_WISH90_KEY_DIR = Path("/root/ainaive-work/wish90_hypergraph_hands/keys")

_SHA256_OID_DER = bytes.fromhex("0609608648016503040201")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x1f\x7f;|&$`'\"<>(){}\\\/!?#%@]")

# Supported US patent formats after stripping whitespace/commas/hyphens/*PED:
#  - Utility granted: (US)?[1-9]\d{5,7}([ABC][129]?)?  (6-8 digits, e.g. 7858662, US8387612B2)
#  - Reissue / Plant / Design / Statutory / Defensive: (US)?(RE|PP|D|H|T)\d{4,6}([EPS]\d?)?
#  - Published US Application: (US)?(19|20)\d{9}(A[129])?
_US_UTILITY_RE = re.compile(r"^(?:US)?([1-9]\d{5,7})([ABC]\d?)?$")
_US_SPECIAL_RE = re.compile(r"^(?:US)?((?:RE|PP|D|H|T)\d{4,6})([EPS]\d?)?$")
_US_PGPUB_RE = re.compile(r"^(?:US)?((?:19|20)\d{9})(A\d?)?$")

_ALLOWED_INPUT_KEYS = frozenset(
    {
        "patent_number",
        "patent_id",
        "include_prior_art",
        "include_tsa",
        "include_tsr_base64",
        "include_ed25519",
        "bypass_cache",
        "force_live",
        "cache_ttl_days",
        "cache_ttl_sec",
    }
)

HttpFn = Callable[[str, str, Optional[Dict[str, Any]], Dict[str, str], float], Tuple[int, str]]
SubcardInvokerFn = Callable[[str, Dict[str, Any], int, str, float], Dict[str, Any]]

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
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _clean_text(text: Any) -> str:
    if text is None:
        return ""
    return " ".join(str(text).split()).strip()


def _fail(code: str, detail: str, *, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "card_id": CARD_ID,
        "error": code,
        "detail": detail[:400],
        "paid_micros": 0,
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
    }
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Strict US Patent Number Normalization (Fail-Closed $0)
# ---------------------------------------------------------------------------

def normalize_us_patent_number(raw_value: Any) -> Dict[str, str]:
    """Validate and normalize a US patent identifier into canonical forms.

    Supports formats such as:
      - 'US8387612B2', 'US-8387612-B2', 'US 8,387,612 B2'
      - '8387612', 'US8387612', 'US7858662B2'
      - 'USRE44165E1', 'RE44165', 'USD789123S1', 'PP12345'
      - 'US20200123456A1'
    Rejects non-US prefixes (EP/WO/CN/JP/...), malformed tokens, and injection chars.
    """
    if not isinstance(raw_value, str):
        raise ValueError(f"patent_number must be a non-empty string, got {type(raw_value).__name__}")
    raw = raw_value.strip()
    if not raw or len(raw) > 48:
        raise ValueError("patent_number must be 1..48 characters")
    if _FORBIDDEN_CHARS_RE.search(raw):
        raise ValueError("patent_number contains forbidden control or injection characters")

    stripped = re.sub(r"\*PED\b", "", raw, flags=re.IGNORECASE)
    compact = re.sub(r"[\s,\-*]+", "", stripped).upper()
    if not compact:
        raise ValueError("patent_number cannot be empty")

    # Reject explicit non-US country codes (anything starting with 2+ alpha other than US/RE/PP)
    if re.match(r"^[A-Z]{2}", compact) and not (
        compact.startswith("US") or compact.startswith("RE") or compact.startswith("PP")
    ):
        raise ValueError(f"Only US patents are supported, got non-US prefix in {raw_value!r}")

    core = ""
    kind = ""
    pat_class = ""
    for pat_type, regex in (
        ("utility", _US_UTILITY_RE),
        ("special", _US_SPECIAL_RE),
        ("pgpub", _US_PGPUB_RE),
    ):
        m = regex.fullmatch(compact)
        if m:
            core = m.group(1)
            kind = m.group(2) or ""
            pat_class = pat_type
            break

    if not core:
        raise ValueError(f"Invalid US patent number format: {raw_value!r}")

    compact_id = f"US{core}{kind}"
    hyphen_id = f"US-{core}-{kind}" if kind else f"US-{core}"
    return {
        "input": raw,
        "core": core,
        "kind": kind,
        "patent_class": pat_class,
        "compact_id": compact_id,
        "hyphen_id": hyphen_id,
    }


# ---------------------------------------------------------------------------
# Default HTTP Transport (Zero Proxy Leak, Bounded Memory)
# ---------------------------------------------------------------------------

def _default_http(
    url: str,
    method: str = "GET",
    json_body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = HTTP_TIMEOUT_SEC,
) -> Tuple[int, str]:
    hdrs = {"User-Agent": USER_AGENT_API, "Accept": "application/json,text/html,*/*"}
    if headers:
        hdrs.update(headers)
    data = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else None
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_HTTP_BYTES)
            return int(getattr(resp, "status", 200)), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            if exc.fp is not None:
                body = exc.fp.read(32_768).decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(exc.code), body
    except Exception as exc:
        return 0, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Challenged Claims & Grounds Extraction from PTAB Filings
# ---------------------------------------------------------------------------

def _expand_claim_expression(expr: str) -> List[int]:
    """Expand '1-17, 19, and 48-52' into sorted unique claim integers (1..500)."""
    nums: set[int] = set()
    norm = re.sub(r"[–—]", "-", expr)
    for rm in re.finditer(r"\b(\d{1,3})\s*-\s*(\d{1,3})\b", norm):
        lo, hi = int(rm.group(1)), int(rm.group(2))
        if 1 <= lo <= hi <= 500 and (hi - lo) <= 200:
            nums.update(range(lo, hi + 1))
    cleaned = re.sub(r"\b\d{1,3}\s*-\s*\d{1,3}\b", " ", norm)
    for nm in re.finditer(r"\b(\d{1,3})\b", cleaned):
        val = int(nm.group(1))
        if 1 <= val <= 500:
            nums.add(val)
    return sorted(nums)


def extract_challenged_claims_from_texts(texts: Sequence[str]) -> Tuple[List[int], str]:
    patterns = (
        r"(?:institute\s+(?:an\s+)?inter\s+partes\s+review(?:\s+as)?\s+to\s+claims?|review\s+of\s+claims?)\s*[:\s]*([0-9][0-9,\s–—\-andor]{0,80})",
        r"(?:cancellation\s+of\s+challenged\s+claims?|challenged\s+claims?\s+(?:are|include))\s*[:\s]*(?:claims?\s+)?([0-9][0-9,\s–—\-andor]{0,80})",
        r"claims?\s+([0-9][0-9,\s–—\-andor]{0,80}?)\s*\(\s*[\"“]?the\s+[\"“]?challenged\s+claims?",
        r"(?:finding|determine|conclude)\s+(?:that\s+)?claims?\s+([0-9][0-9,\s–—\-andor]{0,80}?)\s+(?:are|is|have\s+been\s+shown\s+to\s+be)\s+(?:unpatentable|patentable)",
        r"petitioner\s+challenges\s+claims?\s+([0-9][0-9,\s–—\-andor]{0,80})",
        r"(?:challenged\s+claims?|unpatentable\s+claims?)\s*[:\s]*(?:claims?\s+)?([0-9][0-9,\s–—\-andor]{0,80})",
    )
    for txt in texts:
        if not txt:
            continue
        head = txt[:45_000]
        for pat in patterns:
            for m in re.finditer(pat, head, re.I):
                full_m = m.group(0)
                if "..." in full_m or "…" in full_m:
                    continue
                span = _clean_text(m.group(1))
                span = re.split(r"\b(?:of\s+the|as\s+|under\s+|based\s+|in\s+the)\b", span, maxsplit=1, flags=re.I)[0].strip(" ,.;:")
                claims = _expand_claim_expression(span)
                if claims:
                    return claims, span[:100]
    return [], ""


def extract_grounds_from_texts(texts: Sequence[str]) -> List[str]:
    joined = "\n".join(t[:35_000] for t in texts if t)
    if not joined:
        return []
    found: set[str] = set()
    for m in re.finditer(r"(?:35\s+U\.S\.C\.|§+)\s*(10[123]|112)\b", joined):
        found.add(f"35 U.S.C. § {m.group(1)}")
    return sorted(found)


def extract_ptab_exhibits(filings: Sequence[Mapping[str, Any]], trial_number: str) -> List[Dict[str, Any]]:
    exhibits: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for f in filings:
        dt = _clean_text(f.get("docket_text"))
        if not dt:
            continue
        ftype = str(f.get("type") or "").lower()
        is_ex = ftype == "exhibit" or bool(re.match(r"^(?:Ex\.?|Exhibit)\s*\d{3,4}", dt, re.I)) or bool(re.match(r"^10\d\d\b", dt))
        if not is_ex:
            continue
        # Skip the challenged patent itself if labeled Ex. 1001/1002 without other title, unless distinct
        pat_refs = re.findall(r"\b(?:US|EP|WO|JP|CN|DE|KR)[\s-]*\d{5,11}[A-Z]?\d?\b", dt, re.I)
        if pat_refs:
            ref_id = re.sub(r"[\s-]+", "", pat_refs[0]).upper()
            kind = "PATENT"
        else:
            # Skip generic declarations / CVs / prosecution histories when looking for prior art
            low = dt.lower()
            if any(skip in low for skip in ("file history", "prosecution", "curriculum vitae", "cv of", "declaration of", "transcript", "deposition", "claim chart", "power of attorney")):
                continue
            if not any(kw in low for kw in ("et al", "journal", "proceedings", "ieee", "diabetes", "patent", "application", "pub.", "wo ", "ep ", "manual", "handbook", "19", "20")):
                continue
            ref_id = f"PTAB-{trial_number}-EX{f.get('docket_number') or len(exhibits)+1}"
            kind = "NPL"

        norm_key = ref_id.upper()
        if norm_key in seen:
            continue
        seen.add(norm_key)
        exhibits.append(
            {
                "reference_id": ref_id,
                "kind": kind,
                "title": dt[:200],
                "cited_by": "ptab_petitioner",
                "relevance": "HIGH",
                "source": "ptab_exhibit",
                "date": str(f.get("filing_date") or "")[:10],
                "assignee": "",
                "trial_number": trial_number,
            }
        )
        if len(exhibits) >= 12:
            break
    return exhibits


# ---------------------------------------------------------------------------
# Google Patents HTML Parser (Examiner / Third-Party / Applicant Citations)
# ---------------------------------------------------------------------------

class _GooglePatentPriorArtParser(HTMLParser):
    """Extract examiner-cited, third-party-cited, applicant, NPL, forward citations & legal events."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str = ""
        self.assignee: str = ""
        self.examiner: str = ""
        self.has_litigation: bool = False
        self.backward_citations: List[Dict[str, Any]] = []
        self.forward_citations: List[Dict[str, Any]] = []
        self.npl_citations: List[Dict[str, Any]] = []
        self.legal_events: List[Dict[str, Any]] = []

        self._stack: List[str] = []
        self._in_title: bool = False
        self._title_parts: List[str] = []

        self._row_mode: Optional[str] = None
        self._row_depth: int = 0
        self._row_data: Dict[str, Any] = {}
        self._cap_field: Optional[str] = None
        self._cap_depth: int = 0
        self._cap_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        prop = amap.get("itemprop", "").strip()
        self._stack.append(tl)
        depth = len(self._stack)

        if tl == "meta" and prop == "hasLitigation" and amap.get("content", "").strip().lower() == "true":
            self.has_litigation = True
        elif tl == "meta" and amap.get("name", "").lower() == "dc.title" and not self.title:
            self.title = _clean_text(amap.get("content"))
        elif tl == "title" and not self.title:
            self._in_title = True
            self._title_parts = []

        if tl == "tr" and self._row_mode is None:
            if prop in ("backwardReferencesOrig", "backwardReferencesFamily", "forwardReferencesOrig", "detailedNonPatentLiterature", "legalEvents"):
                self._row_mode = prop
                self._row_depth = depth
                self._row_data = {"_examiner_cited": False, "_third_party_cited": False}

        if self._row_mode is not None:
            if prop == "examinerCited":
                self._row_data["_examiner_cited"] = True
            elif prop == "thirdPartyCited":
                self._row_data["_third_party_cited"] = True
            elif prop in (
                "publicationNumber",
                "priorityDate",
                "publicationDate",
                "assigneeOriginal",
                "title",
                "date",
                "code",
                "value",
            ):
                self._cap_field = prop
                self._cap_depth = depth
                self._cap_parts = []
                if prop in ("date", "priorityDate", "publicationDate") and amap.get("datetime"):
                    self._cap_parts.append(amap["datetime"])

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if not self._stack:
            return
        if self._stack[-1] == tl:
            self._stack.pop()
        else:
            for i in range(len(self._stack) - 1, -1, -1):
                if self._stack[i] == tl:
                    del self._stack[i:]
                    break
        depth_after = len(self._stack)

        if self._in_title and tl == "title":
            raw_t = _clean_text("".join(self._title_parts))
            raw_t = re.sub(r"\s*-\s*Google Patents\s*$", "", raw_t)
            raw_t = re.sub(r"^US[A-Z0-9]+\s*-\s*", "", raw_t)
            if raw_t and not self.title:
                self.title = raw_t
            self._in_title = False

        if self._cap_field is not None and depth_after < self._cap_depth:
            val = _clean_text("".join(self._cap_parts))
            if val and self._row_mode is not None and self._cap_field not in self._row_data:
                self._row_data[self._cap_field] = val
            self._cap_field = None
            self._cap_parts = []

        if self._row_mode is not None and depth_after < self._row_depth:
            self._finalize_row()
            self._row_mode = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._row_mode is not None and ("*" in data or "†" in data):
            if "†" in data:
                self._row_data["_third_party_cited"] = True
        if self._cap_field is not None:
            if not (self._cap_field in ("date", "priorityDate", "publicationDate") and self._cap_parts):
                self._cap_parts.append(data)

    def _finalize_row(self) -> None:
        d = self._row_data
        mode = self._row_mode
        cited_by = (
            "examiner"
            if d.get("_examiner_cited")
            else ("third_party" if d.get("_third_party_cited") else "applicant")
        )
        if mode in ("backwardReferencesOrig", "backwardReferencesFamily"):
            pub = _clean_text(d.get("publicationNumber"))
            if pub:
                self.backward_citations.append(
                    {
                        "publication_number": pub,
                        "priority_date": _clean_text(d.get("priorityDate")),
                        "publication_date": _clean_text(d.get("publicationDate")),
                        "assignee": _clean_text(d.get("assigneeOriginal")),
                        "title": _clean_text(d.get("title")),
                        "cited_by": cited_by,
                        "family_citation": mode == "backwardReferencesFamily",
                    }
                )
        elif mode == "forwardReferencesOrig":
            pub = _clean_text(d.get("publicationNumber"))
            if pub:
                self.forward_citations.append(
                    {
                        "publication_number": pub,
                        "publication_date": _clean_text(d.get("publicationDate")),
                        "assignee": _clean_text(d.get("assigneeOriginal")),
                        "title": _clean_text(d.get("title")),
                    }
                )
        elif mode == "detailedNonPatentLiterature":
            title = _clean_text(d.get("title"))
            if title:
                self.npl_citations.append({"title": title[:220], "cited_by": cited_by})
        elif mode == "legalEvents":
            dt = _clean_text(d.get("date"))
            title = _clean_text(d.get("title"))
            if dt or title:
                self.legal_events.append(
                    {
                        "date": dt,
                        "code": _clean_text(d.get("code")),
                        "title": title,
                        "detail": _clean_text(d.get("value")),
                    }
                )


def parse_google_patents_html(html_text: str) -> Dict[str, Any]:
    parser = _GooglePatentPriorArtParser()
    parser.feed(html_text or "")
    parser.close()
    dedup_bwd: Dict[str, Dict[str, Any]] = {}
    for row in parser.backward_citations:
        pub = row["publication_number"]
        if pub not in dedup_bwd or (row["cited_by"] == "examiner" and dedup_bwd[pub]["cited_by"] != "examiner"):
            dedup_bwd[pub] = row
    return {
        "title": parser.title,
        "has_litigation": parser.has_litigation,
        "backward_citations": list(dedup_bwd.values()),
        "forward_citations_count": len(parser.forward_citations),
        "npl_citations": parser.npl_citations,
        "legal_events": parser.legal_events,
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib ASN.1 DER RFC 3161 Verification & Sibling Invokers
# ---------------------------------------------------------------------------

def _read_asn1_tlv(buf: bytes, offset: int) -> Tuple[int, int, int, int]:
    if offset >= len(buf):
        raise ValueError("ASN.1 buffer underflow")
    tag = buf[offset]
    idx = offset + 1
    if idx >= len(buf):
        raise ValueError("ASN.1 truncated length")
    first_len = buf[idx]
    idx += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or idx + num_octets > len(buf):
            raise ValueError("ASN.1 indefinite or out-of-bounds length")
        length = int.from_bytes(buf[idx : idx + num_octets], "big")
        idx += num_octets
    val_end = idx + length
    if val_end > len(buf):
        raise ValueError("ASN.1 value exceeds buffer")
    return tag, idx, val_end, val_end


def _parse_asn1_children(buf: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    items: List[Tuple[int, int, int]] = []
    pos = start
    while pos < end:
        tag, v_start, v_end, pos = _read_asn1_tlv(buf, pos)
        items.append((tag, v_start, v_end))
    return items


def verify_tsr_der_against_sha256(tsr_bytes: bytes, expected_sha256_hex: str) -> Tuple[bool, Dict[str, Any]]:
    if not tsr_bytes or len(tsr_bytes) < 64:
        return False, {"error": "TSR_TOO_SHORT"}
    if not _HEX64_RE.fullmatch(expected_sha256_hex.lower()):
        return False, {"error": "INVALID_EXPECTED_SHA256"}
    expected_digest = bytes.fromhex(expected_sha256_hex.lower())
    try:
        top_tag, top_vs, top_ve, top_next = _read_asn1_tlv(tsr_bytes, 0)
        if top_tag != 0x30 or top_next != len(tsr_bytes):
            return False, {"error": "TSR_NOT_SINGLE_SEQUENCE"}
        top_children = _parse_asn1_children(tsr_bytes, top_vs, top_ve)
        if len(top_children) < 2:
            return False, {"error": "TSR_MISSING_TIMESTAMP_TOKEN"}
        st_tag, st_vs, st_ve = top_children[0]
        if st_tag != 0x30:
            return False, {"error": "TSR_BAD_PKISTATUSINFO"}
        st_children = _parse_asn1_children(tsr_bytes, st_vs, st_ve)
        if not st_children or st_children[0][0] != 0x02:
            return False, {"error": "TSR_MISSING_PKISTATUS"}
        pki_status_code = int.from_bytes(tsr_bytes[st_children[0][1] : st_children[0][2]], "big", signed=True)
        if pki_status_code not in (0, 1):
            return False, {"error": f"TSR_REJECTED_STATUS_{pki_status_code}"}

        # Locate SHA-256 digest inside MessageImprint: SEQUENCE { AlgId{SHA256_OID,...}, OCTET STRING 32B }
        needle = _SHA256_OID_DER
        pos = 0
        imprint_matched = False
        while True:
            idx = tsr_bytes.find(needle, pos)
            if idx < 0:
                break
            win = tsr_bytes[idx : min(len(tsr_bytes), idx + 64)]
            oct_idx = win.find(b"\x04\x20")
            if oct_idx >= 0 and oct_idx + 2 + 32 <= len(win):
                if win[oct_idx + 2 : oct_idx + 34] == expected_digest:
                    imprint_matched = True
                    break
            pos = idx + 1
        if not imprint_matched:
            return False, {"error": "TSR_MESSAGE_IMPRINT_MISMATCH"}
        return True, {"ok": True, "pki_status_code": pki_status_code, "digest_verified": True}
    except Exception as exc:
        return False, {"error": f"TSR_ASN1_ERROR: {exc}"}


def _read_first_secret(candidates: Sequence[str]) -> str:
    for cand in candidates:
        p = str(cand or "").strip()
        if not p:
            continue
        try:
            fp = Path(p)
            if fp.is_file():
                val = fp.read_text(encoding="utf-8").strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def _default_subcard_invoker(
    card_id: str,
    inputs: Dict[str, Any],
    max_cost_micros: int,
    idem_key: str,
    timeout_sec: float = TSA_TIMEOUT_SEC,
) -> Dict[str, Any]:
    """Invoke a sibling Causal Bazaar card via Store-v2 x402 API, falling back to local runner."""
    buyer_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_first_secret(_BUYER_KEY_CANDIDATES)
    if buyer_tok:
        endpoint = f"{_STORE_URL_DEFAULT}/use/{urllib.parse.quote(card_id, safe='')}"
        body = json.dumps(
            {
                "input": inputs,
                "idem_key": idem_key,
                "max_cost_micros": int(max_cost_micros),
                "timeout_sec": min(float(timeout_sec), 22.0),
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
        try:
            with _DIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
                doc = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            out = doc.get("output") if isinstance(doc, Mapping) else None
            if isinstance(out, dict) and doc.get("outcome") == "ok" and out.get("ok") is not False:
                return {
                    "ok": True,
                    "card_id": card_id,
                    "transport": "store_v2_live",
                    "run_id": str(doc.get("run_id") or ""),
                    "receipt_sig": str(doc.get("receipt_sig") or ""),
                    "paid_micros": int(doc.get("paid_micros") or 0),
                    "output": out,
                }
        except Exception:
            pass

    runner_tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret(_RUNNER_TOKEN_CANDIDATES)
    if runner_tok:
        endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(card_id, safe='')}"
        body = json.dumps({"inputs": inputs}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {runner_tok}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with _DIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
                env = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            res = env.get("result") if isinstance(env, Mapping) else None
            if isinstance(res, dict) and res.get("ok") is not False:
                return {
                    "ok": True,
                    "card_id": card_id,
                    "transport": "bazaar_hand_runner",
                    "run_id": "",
                    "receipt_sig": "",
                    "paid_micros": 0,
                    "output": res,
                }
        except Exception:
            pass

    return {
        "ok": False,
        "card_id": card_id,
        "error": "SUBCARD_UNAVAILABLE",
        "detail": f"Unable to invoke sibling '{card_id}' via Store-v2 or local runner",
    }


def _sign_ed25519(digest_hex: str, key_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Sign canonical evidence_sha256 digest using Wish90 Ed25519 key via OpenSSL."""
    kdir = key_dir
    if kdir is None:
        try:
            if _WISH90_KEY_DIR.is_dir() and (_WISH90_KEY_DIR / "wish90_ed25519.pem").is_file():
                kdir = _WISH90_KEY_DIR
        except OSError:
            kdir = None

    if kdir is None:
        base_tmp = Path(tempfile.gettempdir()) / "pd009_ed25519_keys"
        kdir = base_tmp

    try:
        kdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "alg": "Ed25519", "error": f"{type(exc).__name__}: {exc}"[:160]}

    priv = kdir / "wish90_ed25519.pem"
    pub = kdir / "wish90_ed25519_pub.pem"
    try:
        if not priv.is_file() or not pub.is_file():
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                check=True,
                capture_output=True,
                timeout=8,
            )
            os.chmod(priv, 0o600)
            subprocess.run(
                ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                check=True,
                capture_output=True,
                timeout=8,
            )

        with tempfile.TemporaryDirectory(prefix="pd009_sig_") as td:
            td_path = Path(td)
            msg_p = td_path / "msg.txt"
            sig_p = td_path / "msg.sig"
            msg_p.write_bytes(digest_hex.encode("ascii"))
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
                check=True,
                capture_output=True,
                timeout=8,
            )
            sig_bytes = sig_p.read_bytes()
            ver = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
                capture_output=True,
                timeout=8,
            )
            if ver.returncode != 0:
                return {"ok": False, "error": "ED25519_SELF_VERIFY_FAILED"}
        pub_pem = pub.read_text(encoding="utf-8").strip()
        return {
            "ok": True,
            "alg": "Ed25519",
            "key_id": hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()[:16],
            "signed_sha256": digest_hex,
            "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
            "public_key_pem": pub_pem,
            "self_verified": True,
        }
    except Exception as exc:
        return {"ok": False, "alg": "Ed25519", "error": f"{type(exc).__name__}: {exc}"[:160]}


# ---------------------------------------------------------------------------
# Persistent SQLite WAL ArchiveCache (7d TTL, 100% Cold / 10% Repeat)
# ---------------------------------------------------------------------------

def _resolve_cache_db_path(explicit_path: Optional[Path] = None) -> Path:
    if explicit_path is not None:
        return Path(explicit_path).expanduser().resolve()
    env_p = (os.environ.get("PD009_CACHE_DB") or "").strip()
    if env_p:
        return Path(env_p).expanduser().resolve()
    try:
        if _RACKNERD_STATE_DIR.is_dir() and os.access(_RACKNERD_STATE_DIR, os.W_OK):
            return _RACKNERD_STATE_DIR / "pd009_ptab_archive_cache.sqlite3"
    except OSError:
        pass
    return Path(tempfile.gettempdir()) / "pd009_ptab_archive_cache.sqlite3"


def _open_cache_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    with _CACHE_INIT_LOCK:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pd009_archive_cache (
                cache_key TEXT PRIMARY KEY,
                patent_number TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at_utc TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()
    return conn


def _cache_get(db_path: Path, cache_key: str) -> Optional[Dict[str, Any]]:
    if not db_path.is_file():
        return None
    now = time.time()
    try:
        with contextlib.closing(_open_cache_db(db_path)) as conn:
            row = conn.execute(
                "SELECT expires_at, created_at_utc, payload_json FROM pd009_archive_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            expires_at, created_at_utc, payload_json = float(row[0]), str(row[1]), str(row[2])
            if expires_at < now:
                conn.execute("DELETE FROM pd009_archive_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                return None
            conn.execute("UPDATE pd009_archive_cache SET hits = hits + 1 WHERE cache_key = ?", (cache_key,))
            conn.commit()
            data = json.loads(payload_json)
            if isinstance(data, dict):
                data["_cached_at_utc"] = created_at_utc
                return data
    except Exception:
        return None
    return None


def _cache_put(db_path: Path, cache_key: str, patent_number: str, ttl_sec: int, payload: Dict[str, Any]) -> None:
    if ttl_sec <= 0:
        return
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > 240_000:
        return
    now = time.time()
    created_utc = utc_now_iso(now)
    try:
        with contextlib.closing(_open_cache_db(db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pd009_archive_cache
                    (cache_key, patent_number, expires_at, created_at_utc, payload_json, hits)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (cache_key, patent_number, now + ttl_sec, created_utc, raw),
            )
            conn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Live Multi-Source PTAB + Prior-Art Aggregation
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
        out: Dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=min(4, len(tasks))) as pool:
            futs = {pool.submit(fn): name for name, fn in tasks.items()}
            for fut, name in futs.items():
                out[name] = fut.result()
        return out
    finally:
        try:
            threading.stack_size(prev_stack)
        except (ValueError, RuntimeError):
            pass


def _safe_json_loads(raw: str) -> Optional[Dict[str, Any]]:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _resolve_patent_record(
    norm: Dict[str, str],
    http_fn: HttpFn,
) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """Resolve canonical US patent metadata & hyphenated ID via Unified Patents v6."""
    up_headers = {"Origin": "https://portal.unifiedpatents.com", "Accept": "application/json"}
    if norm["kind"]:
        st, raw = http_fn(f"{UP_API_BASE}/patents/{norm['hyphen_id']}", "GET", None, up_headers, HTTP_TIMEOUT_SEC)
        doc = _safe_json_loads(raw)
        if st == 200 and doc and doc.get("found") and isinstance(doc.get("_source"), dict):
            return doc["_source"], norm["compact_id"], norm["hyphen_id"]

    # Query patents/v6/_search by grant_number + country='US' when kind code omitted or fallback needed
    st2, raw2 = http_fn(
        f"{UP_API_BASE}/patents/v6/_search",
        "POST",
        {
            "query": {"bool": {"must": [{"term": {"country": "US"}}, {"term": {"grant_number": norm["core"]}}]}},
            "size": 3,
        },
        up_headers,
        HTTP_TIMEOUT_SEC,
    )
    doc2 = _safe_json_loads(raw2)
    if st2 == 200 and doc2:
        hits = ((doc2.get("hits") or {}).get("hits") or [])
        if hits and isinstance(hits[0].get("_source"), dict):
            src = hits[0]["_source"]
            pub = str(src.get("publication_number") or hits[0].get("_id") or norm["hyphen_id"])
            compact = pub.replace("-", "")
            return src, compact, pub
    return None, norm["compact_id"], norm["hyphen_id"]


def _fetch_ptab_trials_raw(
    core_num: str,
    hyphen_id: str,
    http_fn: HttpFn,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Query Unified Patents PTAB Elasticsearch + /cases + optional BYOK USPTO ODP."""
    up_headers = {"Origin": "https://portal.unifiedpatents.com", "Accept": "application/json"}
    trials_by_num: Dict[str, Dict[str, Any]] = {}
    prosecution_list: List[Dict[str, Any]] = []
    source_label = "unifiedpatents_ptab_live"

    def _query_es() -> Tuple[int, str]:
        return http_fn(
            f"{UP_API_BASE}/cases/ptab/_search",
            "POST",
            {
                "query": {"term": {"patent.patent_number": core_num}},
                "size": 50,
                "_source": {"excludes": ["filings"]},
            },
            up_headers,
            HTTP_TIMEOUT_SEC,
        )

    def _query_pat_cases() -> Tuple[int, str]:
        return http_fn(f"{UP_API_BASE}/patents/{hyphen_id}/cases", "GET", None, up_headers, HTTP_TIMEOUT_SEC)

    def _query_odp() -> Tuple[int, str]:
        odp_key = (os.environ.get("USPTO_ODP_API_KEY") or "").strip()
        if not odp_key:
            return 0, ""
        return http_fn(
            USPTO_ODP_TRIALS_URL,
            "POST",
            {"q": f"patentOwnerData.patentNumber:{core_num}", "pagination": {"offset": 0, "limit": 25}},
            {"X-API-KEY": odp_key, "Accept": "application/json"},
            HTTP_TIMEOUT_SEC,
        )

    res_map = _run_concurrent_tasks({"es": _query_es, "cases": _query_pat_cases, "odp": _query_odp})

    st_es, raw_es = res_map["es"]
    doc_es = _safe_json_loads(raw_es)
    if st_es == 200 and doc_es:
        for hit in ((doc_es.get("hits") or {}).get("hits") or []):
            src = hit.get("_source")
            if isinstance(src, dict) and src.get("case_number"):
                trials_by_num[str(src["case_number"])] = src

    st_cases, raw_cases = res_map["cases"]
    doc_cases = _safe_json_loads(raw_cases)
    if st_cases == 200 and doc_cases:
        for row in (doc_cases.get("ptab") or []):
            if isinstance(row, dict) and row.get("case_number"):
                cn = str(row["case_number"])
                if cn not in trials_by_num:
                    trials_by_num[cn] = row
        for p in (doc_cases.get("prosecution") or []):
            if isinstance(p, dict):
                prosecution_list.append(p)

    st_odp, raw_odp = res_map["odp"]
    if st_odp == 200 and raw_odp:
        odp_doc = _safe_json_loads(raw_odp)
        if odp_doc and odp_doc.get("patentTrialProceedingDataBag"):
            source_label = "uspto_odp_v3+unifiedpatents_ptab_live"

    ordered = sorted(
        trials_by_num.values(),
        key=lambda x: str(x.get("filing_date") or ""),
        reverse=True,
    )
    return ordered, prosecution_list, source_label


def _enrich_ptab_trial(
    summary: Mapping[str, Any],
    http_fn: HttpFn,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    case_num = str(summary.get("case_number") or "").strip()
    up_headers = {"Origin": "https://portal.unifiedpatents.com", "Accept": "application/json"}
    st, raw = http_fn(f"{UP_API_BASE}/cases/ptab/{urllib.parse.quote(case_num, safe='')}", "GET", None, up_headers, HTTP_TIMEOUT_SEC)
    src: Dict[str, Any] = dict(summary)
    if st == 200:
        doc = _safe_json_loads(raw)
        if doc and isinstance(doc.get("_source"), dict):
            src = doc["_source"]

    filings = src.get("filings") if isinstance(src.get("filings"), list) else []
    priority_texts_ranked: List[Tuple[int, str]] = []
    inst_summary = ""
    fwd_summary = ""
    for f in filings:
        if not isinstance(f, Mapping):
            continue
        ut = str(f.get("up_type") or "")
        ft = str(f.get("full_text") or "")
        if ut in ("Final Decision", "Institution Decision", "Petition") and ft:
            rank = 0 if ut == "Final Decision" else (1 if ut == "Institution Decision" else 2)
            priority_texts_ranked.append((rank, ft))
            if ut == "Institution Decision" and not inst_summary:
                inst_summary = _clean_text(f.get("docket_text"))
            if ut == "Final Decision" and not fwd_summary:
                fwd_summary = _clean_text(f.get("docket_text"))
    priority_texts = [t for _, t in sorted(priority_texts_ranked, key=lambda x: x[0])]

    claims_list, claims_span = extract_challenged_claims_from_texts(priority_texts)
    grounds = extract_grounds_from_texts(priority_texts)
    exhibits = extract_ptab_exhibits(filings, case_num)

    ptype = str(src.get("type") or "").strip().upper()
    if not ptype:
        m_pt = re.match(r"^(IPR|PGR|CBM|DER)", case_num.upper())
        ptype = m_pt.group(1) if m_pt else "PTAB"

    status = str(src.get("up_status_concat") or src.get("ptab_status") or src.get("up_status") or "").strip()
    inst_outcome = str(src.get("up_institution_outcome") or src.get("claim_outcome_at_institution") or "").strip()
    fwd_outcome = str(src.get("claim_outcome_at_fwd") or "").strip()

    petitioners = [str(x) for x in (src.get("petitioners") or []) if x]
    if not petitioners and src.get("ptab_petitioner"):
        petitioners = [str(src["ptab_petitioner"])]
    owners = [str(x) for x in (src.get("patent_owners") or []) if x]
    if not owners and src.get("ptab_patent_owner"):
        owners = [str(src["ptab_patent_owner"])]

    trial_obj = {
        "trial_number": case_num,
        "proceeding_type": ptype,
        "status": status,
        "filing_date": str(src.get("filing_date") or "")[:10],
        "institution_date": str(src.get("up_institution_date") or src.get("ptab_institution_date") or "")[:10],
        "termination_date": str(src.get("up_termination_date") or "")[:10],
        "institution_decision": {
            "outcome": inst_outcome,
            "claim_outcome": str(src.get("claim_outcome_at_institution") or ""),
            "docket_summary": inst_summary,
        },
        "final_written_decision": {
            "outcome": fwd_outcome,
            "status": status if "final" in status.lower() or fwd_outcome else "",
            "docket_summary": fwd_summary,
        },
        "challenged_claims": claims_list,
        "challenged_claims_text": claims_span,
        "asserted_grounds": grounds,
        "petitioner": petitioners[0] if petitioners else "",
        "petitioners": petitioners,
        "patent_owner": owners[0] if owners else "",
        "patent_owners": owners,
        "judges": src.get("judges") if isinstance(src.get("judges"), dict) else {},
        "filings_count": len(filings),
        "evidence_url": f"https://portal.unifiedpatents.com/ptab/case/{case_num}",
        "uspto_odp_url": f"https://data.uspto.gov/ptab/trials/{case_num}",
    }
    return trial_obj, exhibits


def _fetch_google_patents_data(
    compact_id: str,
    http_fn: HttpFn,
    subcard_fn: SubcardInvokerFn,
) -> Tuple[Optional[Dict[str, Any]], str]:
    gp_headers = {
        "User-Agent": USER_AGENT_BROWSER,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    url = GP_PATENT_URL_TMPL.format(patent_id=compact_id)
    st, html_text = http_fn(url, "GET", None, gp_headers, HTTP_TIMEOUT_SEC)
    if st == 200 and len(html_text) > 1000 and ("backwardReferencesOrig" in html_text or "application/ld+json" in html_text or "Google Patents" in html_text):
        return parse_google_patents_html(html_text), "google_patents_html_live"

    xhr_url = GP_XHR_URL_TMPL.format(patent_id=compact_id)
    st2, xhr_text = http_fn(xhr_url, "GET", None, gp_headers, HTTP_TIMEOUT_SEC)
    if st2 == 200 and len(xhr_text) > 1000:
        return parse_google_patents_html(xhr_text), "google_patents_xhr_live"

    # Failover to graduated sibling us_zero_ram_web_markdown_fetch_live when Google throttles direct IP
    bro = subcard_fn(
        SIBLING_WEB_CARD_ID,
        {"url": url, "max_chars": 16000, "include_tsa": False, "timeout": 12},
        25_000,
        f"pd009_gp_{compact_id}_{int(time.time() // 60)}",
        18.0,
    )
    if bro.get("ok") and isinstance(bro.get("output"), dict):
        md = str(bro["output"].get("markdown") or "")
        title = str(bro["output"].get("title") or "")
        if md or title:
            return {
                "title": re.sub(r"\s*-\s*Google Patents\s*$", "", title),
                "has_litigation": "litigation" in md.lower(),
                "backward_citations": [],
                "forward_citations_count": 0,
                "npl_citations": [],
                "legal_events": [],
                "_sibling_web_run_id": str(bro.get("run_id") or ""),
                "_sibling_web_paid_micros": int(bro.get("paid_micros") or 0),
            }, f"bazaar:{SIBLING_WEB_CARD_ID}"
    return None, "google_patents_unavailable"


def _build_prior_art_list(
    *,
    ptab_exhibits: Sequence[Dict[str, Any]],
    gp_data: Optional[Mapping[str, Any]],
    up_patent: Optional[Mapping[str, Any]],
    pqai_items: Sequence[Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    items: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(entry: Dict[str, Any]) -> None:
        key = re.sub(r"[\s-]+", "", str(entry.get("reference_id") or "")).upper()
        if not key or key in seen_ids:
            return
        seen_ids.add(key)
        items.append(entry)

    # 1. Adversarial PTAB Exhibits (highest prior-art signal)
    for ex in ptab_exhibits:
        _add(dict(ex))

    # 2. Google Patents examiner-cited & third-party-cited backward citations
    gp_bwd = list((gp_data or {}).get("backward_citations") or [])
    gp_examiner = [r for r in gp_bwd if r.get("cited_by") == "examiner"]
    gp_third = [r for r in gp_bwd if r.get("cited_by") == "third_party"]
    gp_app = [r for r in gp_bwd if r.get("cited_by") not in ("examiner", "third_party")]

    for row in gp_examiner[:10]:
        _add(
            {
                "reference_id": row["publication_number"],
                "kind": "PATENT",
                "title": row.get("title") or "",
                "cited_by": "examiner",
                "relevance": "HIGH",
                "source": "google_patents",
                "date": row.get("publication_date") or row.get("priority_date") or "",
                "assignee": row.get("assignee") or "",
            }
        )
    for row in gp_third[:5]:
        _add(
            {
                "reference_id": row["publication_number"],
                "kind": "PATENT",
                "title": row.get("title") or "",
                "cited_by": "third_party",
                "relevance": "HIGH",
                "source": "google_patents",
                "date": row.get("publication_date") or row.get("priority_date") or "",
                "assignee": row.get("assignee") or "",
            }
        )

    # 3. Unified Patents PQAI semantic prior-art candidates
    for pq in pqai_items[:6]:
        pub_id = str(pq.get("publication_id") or pq.get("id") or "").strip()
        if pub_id:
            _add(
                {
                    "reference_id": pub_id,
                    "kind": "PATENT" if str(pq.get("type") or "patent") == "patent" else "NPL",
                    "title": _clean_text(pq.get("title"))[:200],
                    "cited_by": "semantic_pqai",
                    "relevance": "MEDIUM",
                    "source": "unified_patents_pqai",
                    "date": str(pq.get("publication_date") or "")[:10],
                    "assignee": "",
                }
            )

    # 4. Google Patents applicant-cited & Unified Patents backward patent citations
    for row in gp_app[:8]:
        _add(
            {
                "reference_id": row["publication_number"],
                "kind": "PATENT",
                "title": row.get("title") or "",
                "cited_by": "applicant",
                "relevance": "LOW",
                "source": "google_patents",
                "date": row.get("publication_date") or row.get("priority_date") or "",
                "assignee": row.get("assignee") or "",
            }
        )

    up_cit_pat = list((up_patent or {}).get("citations_pat") or [])
    if len(items) < 12 and up_cit_pat:
        for pat_ref in up_cit_pat[:10]:
            ref_clean = str(pat_ref).replace("-", "").upper()
            _add(
                {
                    "reference_id": ref_clean,
                    "kind": "PATENT",
                    "title": "",
                    "cited_by": "applicant",
                    "relevance": "LOW",
                    "source": "unified_patents",
                    "date": "",
                    "assignee": "",
                }
            )

    # 5. Google Patents / Unified Patents Non-Patent Literature (NPL)
    gp_npl = list((gp_data or {}).get("npl_citations") or [])
    for idx, npl in enumerate(gp_npl[:5]):
        _add(
            {
                "reference_id": f"NPL-{idx+1}",
                "kind": "NPL",
                "title": str(npl.get("title") or "")[:200],
                "cited_by": str(npl.get("cited_by") or "applicant"),
                "relevance": "MEDIUM" if npl.get("cited_by") == "examiner" else "LOW",
                "source": "google_patents",
                "date": "",
                "assignee": "",
            }
        )

    up_npl = list((up_patent or {}).get("citations_npl") or [])
    if not gp_npl and up_npl:
        for idx, npl_t in enumerate(up_npl[:4]):
            _add(
                {
                    "reference_id": f"NPL-{idx+1}",
                    "kind": "NPL",
                    "title": _clean_text(npl_t)[:200],
                    "cited_by": "applicant",
                    "relevance": "LOW",
                    "source": "unified_patents",
                    "date": "",
                    "assignee": "",
                }
            )

    bwd_count = max(len(gp_bwd), int((up_patent or {}).get("num_cit_pat") or len(up_cit_pat)))
    npl_count = max(len(gp_npl), int((up_patent or {}).get("num_cit_npl") or len(up_npl)))
    fwd_count = max(
        int((gp_data or {}).get("forward_citations_count") or 0),
        int((up_patent or {}).get("num_cit_pat_forward") or 0),
    )
    summary = {
        "backward_patents_count": bwd_count,
        "examiner_cited_count": len(gp_examiner),
        "third_party_cited_count": len(gp_third),
        "npl_count": npl_count,
        "forward_citations_count": fwd_count,
        "ptab_exhibits_count": len(ptab_exhibits),
        "pqai_candidates_count": len(pqai_items),
    }
    return items[:MAX_PRIOR_ART_ITEMS], summary


def compute_invalidity_risk(
    *,
    trials: Sequence[Mapping[str, Any]],
    prosecution: Sequence[Mapping[str, Any]],
    prior_art_summary: Mapping[str, int],
    up_patent: Optional[Mapping[str, Any]],
    gp_data: Optional[Mapping[str, Any]],
) -> Tuple[str, int, List[str]]:
    """Compute explainable LOW|MEDIUM|HIGH invalidity risk tier & score (0..100)."""
    score = 10
    rationale: List[str] = []

    has_unpatentable = False
    has_instituted = False
    has_settled_or_pending = False
    for t in trials:
        fwd_out = str((t.get("final_written_decision") or {}).get("outcome") or "").lower()
        inst_out = str((t.get("institution_decision") or {}).get("outcome") or "").lower()
        inst_claims = str((t.get("institution_decision") or {}).get("claim_outcome") or "").lower()
        status = str(t.get("status") or "").lower()
        if any(k in fwd_out for k in ("unpatentable", "mixed", "adverse", "cancel")):
            has_unpatentable = True
        if "instituted" in inst_out and "not instituted" not in inst_out:
            has_instituted = True
        if "instituted" in inst_claims and "no claims" not in inst_claims:
            has_instituted = True
        if any(k in status for k in ("pending", "instituted", "settled")):
            has_settled_or_pending = True

    if has_unpatentable:
        score += 75
        rationale.append("PTAB Final Written Decision / adverse judgment found challenged claims unpatentable or mixed.")
    elif has_instituted:
        score += 55
        rationale.append("PTAB instituted post-grant review on challenged claims (reasonable likelihood threshold met).")
    elif len(trials) >= 2 and has_settled_or_pending:
        score += 50
        rationale.append(f"Multiple PTAB challenges ({len(trials)}) including settled/pending petitions.")
    elif len(trials) >= 1:
        score += 30
        rationale.append(f"{len(trials)} PTAB challenge(s) filed (terminated/not instituted); signals active adversarial scrutiny.")
    else:
        rationale.append("Zero USPTO PTAB post-grant trials (IPR/PGR/CBM/DER) found on record.")

    if prosecution:
        score += 20
        rationale.append(f"{len(prosecution)} post-grant reexamination/prosecution challenge record(s) found.")

    litigated = str((up_patent or {}).get("is_litigated") or "").lower() == "true" or bool((gp_data or {}).get("has_litigation"))
    if litigated:
        score += 18
        rationale.append("District-court or Hatch-Waxman patent litigation flag detected.")

    examiner_cnt = int(prior_art_summary.get("examiner_cited_count") or 0)
    fwd_cnt = int(prior_art_summary.get("forward_citations_count") or 0)
    bwd_cnt = int(prior_art_summary.get("backward_patents_count") or 0)
    if examiner_cnt >= 15:
        score += 10
        rationale.append(f"Substantial examiner-cited prior-art surface ({examiner_cnt} examiner references).")
    if fwd_cnt >= 50 or bwd_cnt >= 200:
        score += 8
        rationale.append(f"Crowded technical art ({bwd_cnt} backward refs, {fwd_cnt} forward citations).")

    score = max(0, min(100, score))
    if has_unpatentable or has_instituted or score >= 65:
        tier = "HIGH"
    elif len(trials) >= 1 or litigated or prosecution or score >= 35:
        tier = "MEDIUM"
    else:
        tier = "LOW"
    return tier, score, rationale


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------

def _parse_bool(val: Any, field: str, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    raise ValueError(f"Field '{field}' must be a boolean")


def handle(
    inputs: Dict[str, Any],
    ctx: Optional[Dict[str, Any]] = None,
    *,
    http_fn: Optional[HttpFn] = None,
    subcard_invoker: Optional[SubcardInvokerFn] = None,
    cache_db_path: Optional[Path] = None,
    key_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute live USPTO PTAB/IPR + Google Patents prior-art invalidity check."""
    t0 = time.monotonic()
    _ = ctx
    if not isinstance(inputs, dict):
        return _fail("INVALID_INPUT_OBJECT", f"Expected JSON object, got {type(inputs).__name__}")

    unknown_keys = sorted(k for k in inputs.keys() if not str(k).startswith("_") and k not in _ALLOWED_INPUT_KEYS)
    if unknown_keys:
        return _fail("UNKNOWN_INPUT_KEYS", f"Unsupported input keys: {', '.join(unknown_keys)}")

    raw_patent = inputs.get("patent_number")
    if raw_patent is None:
        raw_patent = inputs.get("patent_id")
    if raw_patent is None:
        return _fail("MISSING_PATENT_NUMBER", "patent_number is required (e.g. 'US8387612B2' or '8387612')")

    try:
        norm = normalize_us_patent_number(raw_patent)
        include_prior_art = _parse_bool(inputs.get("include_prior_art"), "include_prior_art", True)
        include_tsa = _parse_bool(inputs.get("include_tsa"), "include_tsa", True)
        include_tsr_b64 = _parse_bool(inputs.get("include_tsr_base64"), "include_tsr_base64", True)
        include_ed25519 = _parse_bool(inputs.get("include_ed25519"), "include_ed25519", True)
        bypass_cache = _parse_bool(inputs.get("bypass_cache") or inputs.get("force_live"), "bypass_cache", False)
    except ValueError as exc:
        return _fail("INVALID_US_PATENT_OR_OPTIONS", str(exc))

    ttl_days = DEFAULT_CACHE_TTL_DAYS
    if inputs.get("cache_ttl_days") is not None:
        raw_d = inputs["cache_ttl_days"]
        if isinstance(raw_d, bool) or not isinstance(raw_d, (int, float)):
            return _fail("INVALID_CACHE_TTL", "cache_ttl_days must be integer 1..30")
        ttl_days = max(MIN_CACHE_TTL_DAYS, min(int(raw_d), MAX_CACHE_TTL_DAYS))
    ttl_sec = ttl_days * 86_400
    if inputs.get("cache_ttl_sec") is not None:
        raw_s = inputs["cache_ttl_sec"]
        if isinstance(raw_s, bool) or not isinstance(raw_s, (int, float)):
            return _fail("INVALID_CACHE_TTL", "cache_ttl_sec must be integer")
        ttl_sec = max(60, min(int(raw_s), MAX_CACHE_TTL_DAYS * 86_400))

    db_path = _resolve_cache_db_path(cache_db_path)
    cache_key = hashlib.sha256(
        f"{CARD_ID}|{norm['core']}|{norm['kind']}|{int(include_prior_art)}".encode("utf-8")
    ).hexdigest()

    if not bypass_cache:
        cached = _cache_get(db_path, cache_key)
        if cached is not None and cached.get("ok"):
            out = dict(cached)
            cached_at = str(out.pop("_cached_at_utc", out.get("cached_at_utc") or utc_now_iso()))
            out["cache_hit"] = True
            out["archive_cache_discount_pct"] = CACHE_HIT_DISCOUNT_PCT
            out["archive_cache_ttl_days"] = ttl_days
            out["cached_at_utc"] = cached_at
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            out["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            return out

    do_http = http_fn or _default_http
    do_sub = subcard_invoker or _default_subcard_invoker

    # 1. Resolve canonical patent ID (e.g. '8387612' -> 'US8387612B2' / 'US-8387612-B2')
    up_patent, compact_id, hyphen_id = _resolve_patent_record(norm, do_http)

    # 2. Fetch PTAB trials + Prior Art concurrently
    def _task_ptab() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
        return _fetch_ptab_trials_raw(norm["core"], hyphen_id, do_http)

    def _task_gp() -> Tuple[Optional[Dict[str, Any]], str]:
        if not include_prior_art and up_patent is not None:
            return None, "skipped"
        return _fetch_google_patents_data(compact_id, do_http, do_sub)

    def _task_pqai() -> List[Dict[str, Any]]:
        if not include_prior_art:
            return []
        st, raw = do_http(
            f"{UP_API_BASE}/pqai/patent?pn={urllib.parse.quote(hyphen_id, safe='')}&n=10",
            "GET",
            None,
            {"Origin": "https://portal.unifiedpatents.com", "Accept": "application/json"},
            HTTP_TIMEOUT_SEC,
        )
        doc = _safe_json_loads(raw)
        if st == 200 and doc and isinstance(doc.get("results"), list):
            return [r for r in doc["results"] if isinstance(r, dict)]
        return []

    parallel_res = _run_concurrent_tasks({"ptab": _task_ptab, "gp": _task_gp, "pqai": _task_pqai})
    ptab_summaries, prosecution_list, ptab_source = parallel_res["ptab"]
    gp_data, gp_source = parallel_res["gp"]
    pqai_items = parallel_res["pqai"]

    # Fail-closed $0 if patent does not exist in ANY authoritative source
    if up_patent is None and not ptab_summaries and gp_data is None:
        return _fail(
            "PATENT_NOT_FOUND",
            f"US patent {compact_id} could not be verified on USPTO PTAB, Unified Patents, or Google Patents",
            extra={"patent_number": compact_id},
        )

    # 3. Enrich top PTAB trials concurrently with full docket filings & challenged claims
    enriched_trials: List[Dict[str, Any]] = []
    ptab_exhibits: List[Dict[str, Any]] = []
    if ptab_summaries:
        trial_tasks = {
            str(i): (lambda s=s: _enrich_ptab_trial(s, do_http))
            for i, s in enumerate(ptab_summaries[:MAX_TRIALS_ENRICHED])
        }
        enriched_map = _run_concurrent_tasks(trial_tasks)
        for i in range(len(trial_tasks)):
            tr_obj, exs = enriched_map[str(i)]
            enriched_trials.append(tr_obj)
            ptab_exhibits.extend(exs)

    # 4. Build prior-art graph & compute explainable invalidity risk
    if include_prior_art:
        asserted_prior_art, prior_art_summary = _build_prior_art_list(
            ptab_exhibits=ptab_exhibits,
            gp_data=gp_data,
            up_patent=up_patent,
            pqai_items=pqai_items,
        )
    else:
        asserted_prior_art = []
        prior_art_summary = {
            "backward_patents_count": int((up_patent or {}).get("num_cit_pat") or 0),
            "examiner_cited_count": 0,
            "third_party_cited_count": 0,
            "npl_count": int((up_patent or {}).get("num_cit_npl") or 0),
            "forward_citations_count": int((up_patent or {}).get("num_cit_pat_forward") or 0),
            "ptab_exhibits_count": len(ptab_exhibits),
            "pqai_candidates_count": 0,
        }

    risk_tier, risk_score, risk_rationale = compute_invalidity_risk(
        trials=enriched_trials,
        prosecution=prosecution_list,
        prior_art_summary=prior_art_summary,
        up_patent=up_patent,
        gp_data=gp_data,
    )

    patent_meta = {
        "title": _clean_text((up_patent or {}).get("title") or (gp_data or {}).get("title") or ""),
        "assignee_current": list((up_patent or {}).get("assignee_current") or []),
        "assignee_original": list((up_patent or {}).get("assignee_original") or []),
        "filing_date": str((up_patent or {}).get("filing_date") or "")[:10],
        "grant_date": str((up_patent or {}).get("grant_date") or "")[:10],
        "expiration_date": str((up_patent or {}).get("expiration_date") or "")[:10],
        "examiner": list((up_patent or {}).get("examiner") or []),
        "is_challenged": str((up_patent or {}).get("is_challenged") or "").lower() == "true" or len(ptab_summaries) > 0,
        "is_litigated": str((up_patent or {}).get("is_litigated") or "").lower() == "true" or bool((gp_data or {}).get("has_litigation")),
        "rating_validity": (up_patent or {}).get("rating_validity"),
    }

    prior_art_sources: List[str] = []
    if gp_data is not None:
        prior_art_sources.append(gp_source)
    if up_patent is not None:
        prior_art_sources.append("unified_patents_v6")
    if pqai_items:
        prior_art_sources.append("unified_patents_pqai")
    if ptab_exhibits:
        prior_art_sources.append("ptab_docket_exhibits")

    core_evidence = {
        "schema_version": SCHEMA_VERSION,
        "patent_number": compact_id,
        "numeric_patent_number": norm["core"],
        "patent_meta": patent_meta,
        "ptab_trials_count": len(ptab_summaries),
        "trials": enriched_trials,
        "invalidity_risk_tier": risk_tier,
        "invalidity_risk_score": risk_score,
        "invalidity_risk_rationale": risk_rationale,
        "asserted_prior_art": asserted_prior_art,
        "prior_art_summary": prior_art_summary,
    }
    evidence_sha256 = hashlib.sha256(canonical_json_bytes(core_evidence)).hexdigest()

    # 5. Cryptographic Witness: Sibling RFC-3161 (multi_tsa_rfc3161_failover_molecule) + Ed25519
    used_cards_receipts: List[Dict[str, Any]] = []
    if gp_data and gp_data.get("_sibling_web_run_id"):
        used_cards_receipts.append(
            {
                "card_id": SIBLING_WEB_CARD_ID,
                "run_id": gp_data["_sibling_web_run_id"],
                "paid_micros": int(gp_data.get("_sibling_web_paid_micros") or 0),
            }
        )

    tsa_witness: Dict[str, Any] = {"ok": False, "skipped": True}
    if include_tsa:
        tsa_env = do_sub(
            SIBLING_TSA_CARD_ID,
            {
                "sha256": evidence_sha256,
                "mode": "issue",
                "include_tsr_base64": True,
                "tsa_order": ["digicert", "sectigo", "freetsa"],
            },
            18_000,
            f"pd009_tsa_{evidence_sha256[:20]}_{int(time.time() // 60)}",
            TSA_TIMEOUT_SEC,
        )
        if not tsa_env.get("ok") or not isinstance(tsa_env.get("output"), dict):
            return _fail(
                "TSA_SIBLING_FAILED",
                str(tsa_env.get("detail") or tsa_env.get("error") or "multi_tsa_rfc3161_failover_molecule failed"),
                extra={"patent_number": compact_id, "evidence_sha256": evidence_sha256},
            )
        raw_tsa = tsa_env["output"]
        tsr_b64 = str(raw_tsa.get("tsr_base64") or "").strip()
        try:
            tsr_bytes = base64.b64decode(tsr_b64, validate=True) if tsr_b64 else b""
        except Exception:
            tsr_bytes = b""
        der_ok, der_info = verify_tsr_der_against_sha256(tsr_bytes, evidence_sha256)
        if not der_ok:
            return _fail(
                "TSA_DER_VERIFICATION_FAILED",
                str(der_info.get("error") or "TSR DER verification failed"),
                extra={"patent_number": compact_id, "evidence_sha256": evidence_sha256},
            )
        tsa_witness = {
            "ok": True,
            "tsa_source": f"bazaar:{SIBLING_TSA_CARD_ID}",
            "transport": str(tsa_env.get("transport") or "store_v2_live"),
            "sibling_run_id": str(tsa_env.get("run_id") or ""),
            "receipt_sig": str(tsa_env.get("receipt_sig") or ""),
            "paid_micros": int(tsa_env.get("paid_micros") or 0),
            "tsa_provider": str(raw_tsa.get("tsa_provider") or ""),
            "pki_status": str(raw_tsa.get("pki_status") or "granted"),
            "gen_time_utc": str(raw_tsa.get("gen_time_utc") or ""),
            "serial_number_hex": str(raw_tsa.get("serial_number_hex") or ""),
            "digest_verified": True,
            "cms_signature_verified": bool(raw_tsa.get("cms_signature_verified", False)),
            "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
            "tsr_bytes_len": len(tsr_bytes),
            "tsr_base64": tsr_b64 if include_tsr_b64 else "",
        }
        used_cards_receipts.append(
            {
                "card_id": SIBLING_TSA_CARD_ID,
                "run_id": tsa_witness["sibling_run_id"],
                "receipt_sig": tsa_witness["receipt_sig"],
                "paid_micros": tsa_witness["paid_micros"],
            }
        )

    ed_witness: Dict[str, Any] = {"ok": False, "skipped": True}
    if include_ed25519:
        ed_witness = _sign_ed25519(evidence_sha256, key_dir=key_dir)

    cached_at = utc_now_iso()
    result: Dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        **core_evidence,
        "sources": {
            "ptab_source": ptab_source,
            "prior_art_sources": prior_art_sources,
            "uspto_odp_note": (
                "Official api.uspto.gov ODP v3 queried via X-API-KEY"
                if "uspto_odp_v3" in ptab_source
                else "Synced USPTO PTAB feed via api.unifiedpatents.com (api.uspto.gov requires ID.me ODP key)"
            ),
        },
        "cache_hit": False,
        "archive_cache_ttl_days": ttl_days,
        "archive_cache_discount_pct": 0,
        "cached_at_utc": cached_at,
        "paid_micros": LIST_PRICE_MICROS,
        "used_cards_receipts": used_cards_receipts,
        "evidence_sha256": evidence_sha256,
        "witness": {
            "ed25519": ed_witness,
            "tsa": tsa_witness,
        },
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }

    _cache_put(db_path, cache_key, compact_id, ttl_sec, result)
    return result
