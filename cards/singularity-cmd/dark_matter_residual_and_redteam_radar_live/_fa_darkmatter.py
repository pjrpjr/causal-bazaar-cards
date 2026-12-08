"""Dark-Matter Gravitational Residual Hunters (6 Live Channels, Pure Python Stdlib)."""

from __future__ import annotations

import concurrent.futures
import csv
import gzip
import html
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

try:
    from . import _fa_security, _fa_sensors, _fa_store
except ImportError:
    import _fa_security  # type: ignore[no-redef]
    import _fa_sensors  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

_SEC_UA = "FastMeshFindAnything/2.0 (research@fastmesh.dev)"
_BROWSER_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

# Strict Pharmacy Benefit Manager (PBM) entities ONLY — excludes generic full medical ASO carriers like CIGNA HEALTH
_PBM_NEEDLES = (
    "EXPRESS SCRIPTS",
    "OPTUMRX",
    "OPTUM RX",
    "CAREMARK",
    "CVS CAREMARK",
    "PRIME THERAPEUTICS",
    "NAVITUS",
    "MEDIMPACT",
    "ELIXIR",
    "TRUE RX",
    "MAGELLAN RX",
    "CARELONRX",
    "INGENIORX",
)

_AMT_UNIT_RE = re.compile(
    r"\$\s*([0-9]{1,4}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)\s*(billion|million|thousand|m|b|bn|k)?\b",
    re.I,
)
_XBRL_HIDDEN_BLOCK_RE = re.compile(
    r"<(?:ix:header|ix:hidden|script|style|noscript)\b[^>]*>.*?</(?:ix:header|ix:hidden|script|style|noscript)>|"
    r"<div[^>]+style=[\"'][^\"']*display\s*:\s*none[^\"']*[\"'][^>]*>.*?</div>",
    re.I | re.S,
)
_TAG_RE = re.compile(r"<[^>]+>")
_WARRANT_OR_UNIT_SUFFIX_RE = re.compile(r"(?:^[A-Z]{4,5}(?:W|WS|WT|WF|U|R)$|-(?:WT|WS|UN|RI)$)")

_PRV_BOILERPLATE_RE = re.compile(
    r"\b(?:risk\s+factors?|may\s+be\s+eligible|could\s+(?:receive|be\s+eligible|qualify)|"
    r"might\s+(?:receive|qualify)|no\s+assurance|if\s+approved.*?(?:may|could|might)|"
    r"we\s+cannot\s+guarantee|uncertain\s+whether\s+we\s+will\s+receive|program\s+may\s+sunset)\b",
    re.I,
)
_PRV_ACTIVE_CATALYST_RE = re.compile(
    r"\b(?:pdufa\s+(?:target\s+)?(?:action\s+)?date|target\s+action\s+date|"
    r"(?:bla|nda)\s+(?:has\s+been\s+)?(?:accepted|submitted|filed|under\s+priority\s+review)|"
    r"accepted\s+(?:the\s+|our\s+)?(?:bla|nda)|"
    r"granted\s+(?:priority\s+review|a\s+priority\s+review\s+voucher)|"
    r"awarded\s+(?:a\s+)?(?:rare\s+pediatric\s+disease\s+)?priority\s+review\s+voucher|"
    r"received\s+(?:a\s+)?(?:rare\s+pediatric\s+disease\s+)?priority\s+review\s+voucher|"
    r"sale\s+of\s+(?:its|our|the)\s+priority\s+review\s+voucher)\b",
    re.I,
)
_PDUFA_DATE_RE = re.compile(
    r"(?:pdufa(?:\s+target)?(?:\s+action)?\s+date|target\s+action\s+date)[^.;\n]{0,60}?"
    r"((?:January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan\.?|Feb\.?|Mar\.?|Apr\.?|Jun\.?|Jul\.?|Aug\.?|Sep\.?|Sept\.?|Oct\.?|Nov\.?|Dec\.?)\s+\d{1,2},?\s+20\d{2}|"
    r"20\d{2}-\d{2}-\d{2}|Q[1-4]\s+20\d{2})",
    re.I,
)
_PRV_DRUG_NAME_RE = re.compile(
    r"(?:(?:BLA|NDA)\s+(?:for|of)\s+|priority\s+review\s+(?:of|for)\s+|pdufa\s+(?:target\s+)?(?:action\s+)?date\s+for\s+)"
    r"([A-Z][A-Za-z0-9-]{2,28}(?:\s+[A-Z][A-Za-z0-9-]{2,24})?)",
)


def _http_get_bytes(url: str, *, headers: dict[str, str] | None = None, timeout: float = 20.0, max_bytes: int = 2_000_000) -> bytes:
    _fa_security.safe_public_https_url(url)
    hdrs = {"User-Agent": _BROWSER_UA, "Accept": "application/json,text/html,*/*", "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        resp_ctx = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as err:
        reason_txt = str(err).lower()
        if any(k in reason_txt for k in ("proxy", "connection refused", "tunnel")):
            direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            resp_ctx = direct_opener.open(req, timeout=timeout)
        else:
            raise
    with resp_ctx as resp:
        raw = resp.read(max_bytes)
        if (resp.headers.get("Content-Encoding") or "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
        return raw


def _http_get_json(url: str, *, headers: dict[str, str] | None = None, timeout: float = 20.0) -> Any:
    return json.loads(_http_get_bytes(url, headers=headers, timeout=timeout).decode("utf-8", errors="replace"))


def _is_warrant_or_unit_ticker(tkr: str) -> bool:
    t = str(tkr or "").strip().upper()
    if not t:
        return False
    return bool(_WARRANT_OR_UNIT_SUFFIX_RE.match(t))


def _resolve_primary_ticker(
    entity_name: str,
    cik_pad: str,
    by_cik: dict[str, tuple[str, str]],
    by_name: dict[str, tuple[str, str]],
) -> str:
    """Resolve primary common-stock ticker while rejecting warrant/unit suffixes (e.g. EXYNW, NCPLW, SPKWF)."""
    cik_tkr = by_cik[cik_pad][0] if cik_pad in by_cik else ""
    if cik_tkr and not _is_warrant_or_unit_ticker(cik_tkr):
        return cik_tkr

    paren_candidates: list[str] = []
    for grp in re.findall(r"\(([^()]{1,40})\)", str(entity_name or "")):
        if "CIK" in grp.upper():
            continue
        for tok in re.split(r"[,;/\s]+", grp.strip()):
            clean = tok.strip().upper()
            if re.match(r"^[A-Z]{1,6}(?:[.-][A-Z0-9]{1,2})?$", clean):
                if clean not in paren_candidates:
                    paren_candidates.append(clean)

    common_parens = [t for t in paren_candidates if not _is_warrant_or_unit_ticker(t)]
    if common_parens:
        common_parens.sort(key=lambda t: (len(t), t))
        return common_parens[0]

    norm = re.sub(r"[^a-z0-9]", "", str(entity_name or "").lower())[:18]
    if norm in by_name:
        name_tkr = by_name[norm][0]
        if name_tkr and not _is_warrant_or_unit_ticker(name_tkr):
            return name_tkr

    if cik_tkr:
        return cik_tkr
    # Strip trailing warrant suffix only if a single warrant ticker appeared alone and no common match was found
    return ""


def _cached_sec_tickers(cache_dir: Path) -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    """Load CIK->(ticker, title) and normalized name->(ticker, cik) from SEC company_tickers.json."""
    cpath = cache_dir / "sec_company_tickers.json"
    cpath.parent.mkdir(parents=True, exist_ok=True)
    need_fetch = (not cpath.is_file()) or ((time.time() - cpath.stat().st_mtime) > 7 * 86_400)
    if need_fetch:
        try:
            raw = _http_get_bytes("https://www.sec.gov/files/company_tickers.json", headers={"User-Agent": _SEC_UA}, timeout=25.0, max_bytes=12_000_000)
            if len(raw) > 50_000:
                cpath.write_bytes(raw)
        except Exception:
            pass
    by_cik: dict[str, tuple[str, str]] = {}
    by_name: dict[str, tuple[str, str]] = {}
    if cpath.is_file():
        try:
            obj = json.loads(cpath.read_text(encoding="utf-8", errors="replace"))
            for v in obj.values():
                cik_pad = str(v.get("cik_str") or "").zfill(10)
                tkr = str(v.get("ticker") or "").upper()
                title = str(v.get("title") or "")
                if cik_pad and tkr:
                    prev = by_cik.get(cik_pad)
                    # Prefer non-warrant common ticker when multiple securities share a CIK
                    if prev is None or (_is_warrant_or_unit_ticker(prev[0]) and not _is_warrant_or_unit_ticker(tkr)):
                        by_cik[cik_pad] = (tkr, title)
                    norm = re.sub(r"[^a-z0-9]", "", title.lower())[:18]
                    if norm:
                        prev_n = by_name.get(norm)
                        if prev_n is None or (_is_warrant_or_unit_ticker(prev_n[0]) and not _is_warrant_or_unit_ticker(tkr)):
                            by_name[norm] = (tkr, cik_pad)
        except Exception:
            pass
    return by_cik, by_name


def _fetch_nasdaq_market_cap(ticker: str, mcap_cache: dict[str, float]) -> float:
    tkr = str(ticker or "").strip().upper()
    if not tkr or not re.match(r"^[A-Z]{1,6}$", tkr):
        return 0.0
    if tkr in mcap_cache:
        return mcap_cache[tkr]
    try:
        data = _http_get_json(
            f"https://api.nasdaq.com/api/quote/{tkr}/summary?assetclass=stocks",
            headers={"User-Agent": _BROWSER_UA, "Accept": "application/json"},
            timeout=10.0,
        )
        mc_str = str((((data.get("data") or {}).get("summaryData") or {}).get("MarketCap") or {}).get("value") or "")
        mc_clean = mc_str.replace("$", "").replace(",", "").strip()
        val = float(mc_clean) if mc_clean and mc_clean.replace(".", "", 1).isdigit() else 0.0
        mcap_cache[tkr] = val
        return val
    except Exception:
        mcap_cache[tkr] = 0.0
        return 0.0


def _parse_usd_match(num_str: str, unit: str | None) -> float:
    base = float(num_str.replace(",", ""))
    u = (unit or "").lower()
    if u in ("billion", "b", "bn"):
        return base * 1_000_000_000.0
    if u in ("million", "m"):
        return base * 1_000_000.0
    if u in ("thousand", "k"):
        return base * 1_000.0
    return base


_BLOCK_BREAK_RE = re.compile(
    r"</(?:tr|p|div|li|h[1-6]|table|blockquote|section)\b[^>]*>|<br\s*/?>",
    re.I,
)
_INLINE_SPLIT_NUM_RE = re.compile(r"\b(mil|bil)\s+(lion)\b", re.I)


def _strip_sec_html_clean(decoded_html: str) -> str:
    """Strip inline-XBRL hidden headers/scripts/styles before extracting visible SEC prose."""
    no_hidden = _XBRL_HIDDEN_BLOCK_RE.sub(" ", str(decoded_html or ""))
    with_breaks = _BLOCK_BREAK_RE.sub("\n", no_hidden)
    txt = html.unescape(_TAG_RE.sub(" ", with_breaks))
    txt = _INLINE_SPLIT_NUM_RE.sub(r"\1\2", txt)
    txt = re.sub(r"[ \t\r\f\v]+", " ", txt)
    txt = re.sub(r" *\n+ *", "\n", txt).strip()
    return txt


def _extract_sec_text_from_hit(hit: dict[str, Any], *, max_chars: int = 240_000) -> tuple[str, str]:
    """Fetch primary document text from SEC EFTS hit (_id = 'adsh:filename'), stripping XBRL hidden headers."""
    hid = str(hit.get("_id") or "")
    src = hit.get("_source") or {}
    ciks = src.get("ciks") or [""]
    cik_raw = str(ciks[0] or "").lstrip("0") or "0"
    adsh = str(src.get("adsh") or "")
    fname = hid.split(":", 1)[1] if ":" in hid else ""
    if not adsh or not cik_raw or not fname:
        return "", ""
    filing_url = f"https://www.sec.gov/Archives/edgar/data/{cik_raw}/{adsh.replace('-', '')}/{fname}"
    try:
        raw = _http_get_bytes(filing_url, headers={"User-Agent": _SEC_UA}, timeout=14.0, max_bytes=1_500_000)
        decoded = raw.decode("utf-8", errors="replace")
        txt = _strip_sec_html_clean(decoded)
        return filing_url, txt[:max_chars]
    except Exception:
        return filing_url, ""


_ABBREV_DOT_RE = re.compile(
    r"\b(U\.S|Inc|Corp|Co|Ltd|No|vs|approx|est|Jan|Feb|Mar|Apr|Aug|Sept|Sep|Oct|Nov|Dec)\.",
    re.I,
)
_IEEPA_SENTENCE_ANCHOR_RE = re.compile(
    r"(?:\bieepa\b|international emergency economic powers act|"
    r"(?:tariff|duty|duties)\s+(?:refund|refunds|repayment|repayments|recovery|claims?)|"
    r"refund\s+claims?\s+for\s+(?:ieepa\s+)?duties)",
    re.I,
)
_IEEPA_BACKREF_RE = re.compile(
    r"\b(?:of this amount|of this (?:expected )?recovery|of such (?:refund|recovery|benefit)|of these (?:refunds|recoveries|repayments)|thereof)\b",
    re.I,
)
_CUSTOMER_REFUND_RE = re.compile(
    r"(?:customer\s+(?:tariff\s+)?(?:refunds?|repayments?)|"
    r"(?:tariff|ieepa)\s+customer\s+repayments?|"
    r"(?:refunds?|repayments?)\s+to\s+customers)",
    re.I,
)
_FIN_STATEMENT_BLOCK_RE = re.compile(
    r"(?:consolidated\s+statements?\s+of\s+(?:income|operations|cash\s+flows|financial\s+position)|"
    r"reconciliation\s+of\s+gaap\b|"
    r"\(in\s+thousands(?:,\s*except|\s*,\s*unaudited|\))|"
    r"excluded\s+from\s+non-gaap\s*:)",
    re.I,
)
_FIN_TABLE_ROW_METRIC_RE = re.compile(
    r"\b(?:net\s+sales|cost\s+of\s+goods\s+sold|cost\s+of\s+sales|(?:gaap|non-gaap)\s+gross\s+profit|"
    r"gross\s+profit|operating\s+income|net\s+income|selling,\s*general\s+and\s+administrative|"
    r"depreciation\s+and\s+amortization|adjusted\s+ebitda|income\s+tax\s+(?:expense|benefit))\b",
    re.I,
)
_MULTI_NUM_COLUMNS_RE = re.compile(r"(?:\$?\s*\(?[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?\)?\s*){2,}")


def _split_prose_sentences(text: str) -> list[str]:
    """Split SEC HTML-stripped prose on row breaks, bullets, tildes, closing quotes, and sentence boundaries."""
    raw_lines = re.split(r"\n+", str(text or ""))
    out: list[str] = []
    for raw_ln in raw_lines:
        cleaned = re.sub(r"\s+", " ", raw_ln).strip()
        if not cleaned:
            continue
        masked = _ABBREV_DOT_RE.sub(lambda m: m.group(1) + "<DOT>", cleaned)
        parts = re.split(
            r"\s*[•◦●▪■·]\s+|\s*~\s+|"
            r"(?:(?<=[.!?])|(?<=[.!?:][”\"’'\)\]]))\s+(?=[A-Z0-9*\"“(\[\$])|"
            r"\s+(?=\d{1,2}\.\s+[A-Z])|"
            r"\s+(?=CONSOLIDATED\s+STATEMENTS?\s+OF\b)|"
            r"\s+(?=RECONCILIATION\s+OF\s+GAAP\b)",
            masked,
        )
        for p in parts:
            s = p.replace("<DOT>", ".").strip()
            if s:
                out.append(s)
    return out


_DIRECT_REFUND_BEFORE_RE = re.compile(
    r"(?:(?:ieepa|tariff|duty|duties)\s+(?:refunds?|claims?|benefits?|recover(?:y|ies)|repayments?)|"
    r"refund\s+claims?|total\s+net\s+benefit\s+of\s+the\s+ieepa\s+tariff\s+refund|"
    r"approval\s+for|pursuing\s+refunds?\s+of|received\s+(?:cash\s+refund\s+payments?\s+totaling|refunds?\s+(?:for|of).*?totaling)?|"
    r"additional\s+refund\s+claims?\s+of|favorably\s+impacted\s+(?:adjusted\s+)?gross\s+profit\s+by|"
    r"tariff\s+refund\s+receivable)\s*(?:of|for|was|were|by|to)?\s*(?:approximately\s+|approx\.?\s+)?$",
    re.I,
)
_DIRECT_REFUND_AFTER_RE = re.compile(
    r"^\s*(?:of|in|for|related\s+to)?\s*(?:net\s+|estimated\s+|total\s+|gross\s+|pre-tax\s+|after-tax\s+)?"
    r"(?:international\s+emergency\s+economic\s+powers\s+act|ieepa|tariff\s+refund|tariff\s+duty|"
    r"duty\s+refund|duties\s+previously|related\s+to\s+refund\s+claims?|"
    r"(?:benefit|recovery|refund|repayment|receivable)s?\s+(?:related\s+to|of|for)\s+(?:the\s+)?(?:expected\s+)?(?:recovery|refund|repayment|ieepa|tariff|dut))",
    re.I,
)
_METRIC_TOTAL_BEFORE_RE = re.compile(
    r"(?:net\s+sales|operating\s+income|adjusted\s+operating\s+income|gross\s+profit|gaap\s+gross\s+profit|"
    r"non-gaap\s+gross\s+profit|net\s+income|adjusted\s+ebitda[¹1]?|ebitda|working\s+capital|"
    r"cash\s+provided\s+by|free\s+cash\s+flow|cost\s+of\s+goods\s+sold|"
    r"operating\s+expenses|share\s+repurchases|compared\s+to)\s*"
    r"(?:increased|decreased|grew|rose|fell|was|were|remained|of|to)?\s*(?:[0-9.]+%\s+to\s+)?$",
    re.I,
)


def _is_tabular_financial_context(sent: str, before: str, after: str) -> bool:
    """Reject financial-statement table lines / multi-column GAAP totals so revenue/gross profit never leaks."""
    if _FIN_STATEMENT_BLOCK_RE.search(sent) and not re.search(
        r"\b(?:recognized|pursuing|received|expected\s+recovery|Supreme\s+Court|ruling)\b", sent, re.I
    ):
        return True
    if _FIN_TABLE_ROW_METRIC_RE.search(before[-140:]) and _MULTI_NUM_COLUMNS_RE.search(f"{before[-80:]} {after[:80]}"):
        return True
    if _FIN_TABLE_ROW_METRIC_RE.search(before[-140:]) and not re.search(
        r"\b(?:ieepa|tariff\s+refund|duty\s+refund|refund\s+claim|expected\s+recovery|favorably\s+impacted)\b",
        before[-120:],
        re.I,
    ):
        if "excluded from non-gaap" in after[:90].lower() or _MULTI_NUM_COLUMNS_RE.search(before[-100:]):
            return True
    return False


def extract_ieepa_amounts_from_text(text: str) -> dict[str, Any]:
    """Sentence-level IEEPA parser: strictly isolates IEEPA clauses and emits None when absent."""
    sentences = _split_prose_sentences(text)
    if not sentences:
        return {
            "refund_claimed_usd": None,
            "factory_payable_usd": None,
            "unbooked_usd": None,
            "customer_refund_usd": None,
            "refund_usd": None,
            "factory_usd": None,
            "has_factory": 0,
            "customer_refund_program_flag": 0,
            "ieepa_sentence": "",
            "snippet": "",
        }

    matched_sentences: list[str] = []
    prev_was_ieepa = False
    for sent in sentences:
        is_ieepa = bool(_IEEPA_SENTENCE_ANCHOR_RE.search(sent))
        if is_ieepa:
            matched_sentences.append(sent)
            prev_was_ieepa = True
        elif prev_was_ieepa and (_IEEPA_BACKREF_RE.search(sent) or _CUSTOMER_REFUND_RE.search(sent)):
            matched_sentences.append(sent)
            prev_was_ieepa = True
        else:
            prev_was_ieepa = False

    if not matched_sentences:
        return {
            "refund_claimed_usd": None,
            "factory_payable_usd": None,
            "unbooked_usd": None,
            "customer_refund_usd": None,
            "refund_usd": None,
            "factory_usd": None,
            "has_factory": 0,
            "customer_refund_program_flag": 0,
            "ieepa_sentence": "",
            "snippet": "",
        }

    refund_claimed: float | None = None
    factory_payable: float | None = None
    unbooked_val: float | None = None
    customer_refund_usd: float | None = None
    has_factory = 0
    customer_flag = 0
    best_sentence = ""

    for sent in matched_sentences:
        slow = sent.lower()
        if any(k in slow for k in ("factory", "factories", "supplier", "suppliers", "vendor", "manufacturing partner", "payable to")):
            has_factory = 1
        if _CUSTOMER_REFUND_RE.search(sent):
            customer_flag = 1

        for m in _AMT_UNIT_RE.finditer(sent):
            val = _parse_usd_match(m.group(1), m.group(2))
            if val < 100_000.0 or val > 50_000_000_000.0:
                continue

            before_raw = sent[max(0, m.start() - 140): m.start()]
            after_raw = sent[m.end(): min(len(sent), m.end() + 140)]
            before = before_raw.lower()
            after = after_raw.lower()
            clause_before = re.split(r"[,;]", before)[-1]
            clause_after = re.split(r"[,;]", after)[0]
            local_clause = f"{clause_before} {clause_after}"

            if _is_tabular_financial_context(sent, before, after):
                continue
            if re.search(r"^(?:\s+(?:of|in))?\s*(?:related\s+)?interest\b", after[:45]):
                continue
            if re.search(r"^\s+in\s+(?:cash|working\s+capital|debt|inventory)\b", after[:35]):
                continue
            if "excluding" in clause_before and "tariff" not in clause_after and "ieepa" not in clause_after:
                continue
            if _METRIC_TOTAL_BEFORE_RE.search(before[-65:]) and not _DIRECT_REFUND_AFTER_RE.search(after[:95]):
                continue
            is_tariffs_paid = bool(re.search(r"paid\s+(?:approximately\s+)?$", before[-30:]) and re.search(r"^\s+in\s+tariffs\b", after[:25]))

            if any(w in local_clause for w in ("payable to", "owed to", "factory", "factories", "supplier", "suppliers", "vendor", "partner")):
                if factory_payable is None or val > factory_payable:
                    factory_payable = val
                has_factory = 1
            elif any(w in local_clause for w in ("unbooked", "not recognized", "not yet recorded", "not recorded", "unrecognized")):
                if unbooked_val is None or val > unbooked_val:
                    unbooked_val = val
            elif _CUSTOMER_REFUND_RE.search(local_clause):
                customer_flag = 1
                if customer_refund_usd is None or val > customer_refund_usd:
                    customer_refund_usd = val
            elif not is_tariffs_paid and (
                _DIRECT_REFUND_BEFORE_RE.search(before[-95:])
                or _DIRECT_REFUND_AFTER_RE.search(after[:115])
                or (
                    "tariff refund" in local_clause
                    or "ieepa" in local_clause
                    or "duty refund" in local_clause
                    or ("recovery" in local_clause and ("tariff" in local_clause or "duties" in local_clause))
                )
            ):
                if re.search(r",\s*which\s+include", after[:30]) or re.search(r"(?:sales|income|ebitda|profit)\s+(?:of|to)\s*$", before[-35:]):
                    if not _DIRECT_REFUND_AFTER_RE.search(after[:60]):
                        continue
                if refund_claimed is None or val > refund_claimed:
                    refund_claimed = val
                    best_sentence = sent

    non_table_sents = [s for s in matched_sentences if not _FIN_STATEMENT_BLOCK_RE.search(s)]
    if not best_sentence:
        best_sentence = max(non_table_sents, key=len) if non_table_sents else matched_sentences[0]
    joined_snippet = re.sub(r"\s+", " ", " | ".join(non_table_sents) or " | ".join(matched_sentences))
    return {
        "refund_claimed_usd": refund_claimed,
        "factory_payable_usd": factory_payable,
        "unbooked_usd": unbooked_val,
        "customer_refund_usd": customer_refund_usd,
        "refund_usd": refund_claimed,
        "factory_usd": factory_payable,
        "has_factory": has_factory,
        "customer_refund_program_flag": customer_flag,
        "ieepa_sentence": re.sub(r"\s+", " ", best_sentence).strip()[:500],
        "snippet": joined_snippet[:420],
    }


def sweep_ieepa_clawback_residuals(store: _fa_store.VaultStore, cache_dir: Path) -> dict[str, Any]:
    """Dark-Matter 1: SEC IEEPA tariff refunds x OEM factory clawbacks x Nasdaq MarketCap ratio."""
    now = _fa_security.utc_now_iso()
    end_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    start_dt = (datetime.now(timezone.utc) - timedelta(days=180)).strftime("%Y-%m-%d")
    by_cik, by_name = _cached_sec_tickers(cache_dir)
    mcap_cache: dict[str, float] = {}
    hits_map: dict[str, dict[str, Any]] = {}

    queries = [
        '"IEEPA" "refund" "payable"',
        '"IEEPA" "tariff" "refund"',
    ]
    errors: list[str] = []
    for q in queries:
        try:
            qs = urllib.parse.urlencode({
                "q": q,
                "forms": "8-K,10-Q,10-K",
                "dateRange": "custom",
                "startdt": start_dt,
                "enddt": end_dt,
            })
            res = _http_get_json("https://efts.sec.gov/LATEST/search-index?" + qs, headers={"User-Agent": _SEC_UA}, timeout=18.0)
            for h in (res.get("hits", {}).get("hits") or [])[:18]:
                adsh = str((h.get("_source") or {}).get("adsh") or "")
                if adsh and adsh not in hits_map:
                    hits_map[adsh] = h
        except Exception as exc:
            errors.append(f"efts_ieepa:{exc}")

    saved = 0
    for adsh, hit in list(hits_map.items())[:24]:
        src = hit.get("_source") or {}
        ciks = src.get("ciks") or [""]
        cik_pad = str(ciks[0] or "").zfill(10)
        names = src.get("display_names") or [""]
        entity_name = str(names[0] or "")
        tkr = _resolve_primary_ticker(entity_name, cik_pad, by_cik, by_name)

        filing_url, text = _extract_sec_text_from_hit(hit)
        parsed = extract_ieepa_amounts_from_text(text) if text else {
            "refund_claimed_usd": None,
            "factory_payable_usd": None,
            "unbooked_usd": None,
            "customer_refund_usd": None,
            "has_factory": 0,
            "customer_refund_program_flag": 0,
            "ieepa_sentence": "",
            "snippet": "",
        }
        mcap_val = _fetch_nasdaq_market_cap(tkr, mcap_cache) if tkr else 0.0
        mcap: float | None = mcap_val if mcap_val > 0 else None
        refund_usd: float | None = parsed.get("refund_claimed_usd")
        ratio: float | None = round(refund_usd / mcap, 4) if (mcap is not None and mcap > 0 and refund_usd is not None and refund_usd > 0) else None
        store.conn.execute(
            """
            INSERT INTO ieepa_residuals(
                adsh, ticker, entity_name, cik, form, file_date, refund_claimed_usd,
                factory_payable_usd, unbooked_usd, market_cap_usd, refund_to_mcap_ratio,
                has_factory_clause, customer_refund_program_flag, customer_refund_usd,
                ieepa_sentence, snippet, filing_url, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(adsh) DO UPDATE SET
              ticker=excluded.ticker, refund_claimed_usd=excluded.refund_claimed_usd,
              factory_payable_usd=excluded.factory_payable_usd, unbooked_usd=excluded.unbooked_usd,
              market_cap_usd=excluded.market_cap_usd, refund_to_mcap_ratio=excluded.refund_to_mcap_ratio,
              has_factory_clause=excluded.has_factory_clause,
              customer_refund_program_flag=excluded.customer_refund_program_flag,
              customer_refund_usd=excluded.customer_refund_usd,
              ieepa_sentence=excluded.ieepa_sentence, snippet=excluded.snippet,
              filing_url=excluded.filing_url, updated_at=excluded.updated_at
            """,
            (
                adsh, tkr, entity_name[:120], cik_pad, str(src.get("form") or ""),
                str(src.get("file_date") or ""), refund_usd, parsed.get("factory_payable_usd"),
                parsed.get("unbooked_usd"), mcap, ratio, int(parsed.get("has_factory") or 0),
                int(parsed.get("customer_refund_program_flag") or 0), parsed.get("customer_refund_usd"),
                str(parsed.get("ieepa_sentence") or "")[:500],
                str(parsed.get("snippet") or "")[:420], filing_url, now,
            ),
        )
        saved += 1
    store.conn.commit()
    return {"saved": saved, "errors": errors}


def _extract_item402_snippet(text: str, item_code: str) -> str:
    if not text:
        return ""
    low = text.lower()
    anchors = (f"item {item_code}", "non-reliance", "restatement", "resigned", "dismissed", "independent registered")
    for anc in anchors:
        p = low.find(anc)
        if p >= 0:
            raw = text[max(0, p - 20): min(len(text), p + 380)]
            return re.sub(r"\s+", " ", raw).strip()[:380]
    return re.sub(r"\s+", " ", text[:380]).strip()


def sweep_sec_item402_blowups(store: _fa_store.VaultStore, cache_dir: Path) -> dict[str, Any]:
    """Dark-Matter 2: SEC 8-K Item 4.02 (Financial Restatement) & Item 4.01 (Auditor Departure)."""
    now = _fa_security.utc_now_iso()
    end_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    start_dt = (datetime.now(timezone.utc) - timedelta(days=45)).strftime("%Y-%m-%d")
    by_cik, by_name = _cached_sec_tickers(cache_dir)
    mcap_cache: dict[str, float] = {}
    errors: list[str] = []
    saved = 0

    col_info = {str(r["name"]): int(r["notnull"] or 0) for r in store.conn.execute("PRAGMA table_info(sec_item402_blowups)").fetchall()}
    mcap_nullable = col_info.get("market_cap_usd", 0) == 0

    for item_code, q in (("4.02", '"Item 4.02" "Non-Reliance"'), ("4.01", '"Item 4.01" "resigned" "independent registered"')):
        try:
            qs = urllib.parse.urlencode({
                "q": q,
                "forms": "8-K",
                "dateRange": "custom",
                "startdt": start_dt,
                "enddt": end_dt,
            })
            res = _http_get_json("https://efts.sec.gov/LATEST/search-index?" + qs, headers={"User-Agent": _SEC_UA}, timeout=18.0)
            for h in (res.get("hits", {}).get("hits") or [])[:15]:
                src = h.get("_source") or {}
                adsh = str(src.get("adsh") or "")
                if not adsh:
                    continue
                ciks = src.get("ciks") or [""]
                cik_pad = str(ciks[0] or "").zfill(10)
                entity_name = str((src.get("display_names") or [""])[0] or "")
                tkr = _resolve_primary_ticker(entity_name, cik_pad, by_cik, by_name)
                filing_url, text = _extract_sec_text_from_hit(h, max_chars=120_000)
                snip = _extract_item402_snippet(text, item_code)
                mcap_raw = _fetch_nasdaq_market_cap(tkr, mcap_cache) if tkr else 0.0
                mcap_val: float | None = mcap_raw if mcap_raw > 0 else (None if mcap_nullable else 0.0)
                store.conn.execute(
                    """
                    INSERT INTO sec_item402_blowups(
                        adsh, ticker, entity_name, cik, form, file_date, item_code, market_cap_usd, snippet, filing_url, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(adsh) DO UPDATE SET
                      ticker=excluded.ticker, market_cap_usd=excluded.market_cap_usd,
                      snippet=excluded.snippet, filing_url=excluded.filing_url, updated_at=excluded.updated_at
                    """,
                    (
                        adsh, tkr, entity_name[:120], cik_pad, str(src.get("form") or "8-K"),
                        str(src.get("file_date") or ""), item_code, mcap_val, snip[:380], filing_url, now,
                    ),
                )
                saved += 1
        except Exception as exc:
            errors.append(f"item_{item_code}:{exc}")
    store.conn.commit()
    return {"saved": saved, "errors": errors}


def sweep_dol_pbm_named_sponsors(store: _fa_store.VaultStore, cache_dir: Path) -> dict[str, Any]:
    """Dark-Matter 3: Streaming DOL Schedule C ITEM2 x F_5500 Join for Named $1M-$200M Employers (strict PBM vendors, participants>0)."""
    now = _fa_security.utc_now_iso()
    item2_zip = _fa_sensors._cached_download(
        "https://askebsa.dol.gov/FOIA%20Files/2025/Latest/F_SCH_C_PART1_ITEM2_2025_Latest.zip",
        cache_dir / "F_SCH_C_PART1_ITEM2_2025_Latest.zip",
        timeout=55.0,
    )
    f5500_zip = _fa_sensors._cached_download(
        "https://askebsa.dol.gov/FOIA%20Files/2025/Latest/F_5500_2025_Latest.zip",
        cache_dir / "F_5500_2025_Latest.zip",
        timeout=70.0,
    )

    ack_best: dict[str, tuple[str, float]] = {}
    with zipfile.ZipFile(item2_zip) as zf:
        csv_nm = [n for n in zf.namelist() if n.lower().endswith(".csv")][0]
        with zf.open(csv_nm) as bf:
            reader = csv.DictReader(io.TextIOWrapper(bf, encoding="utf-8", errors="ignore"))
            for row in reader:
                prov = str(row.get("PROVIDER_OTHER_NAME") or "").upper()
                if not prov:
                    continue
                # Explicitly exclude generic Cigna Health full medical ASO carrier (Express Scripts is the PBM)
                if "CIGNA HEALTH" in prov and "EXPRESS SCRIPTS" not in prov and "PBM" not in prov:
                    continue
                matched_vendor = ""
                for v in _PBM_NEEDLES:
                    if v in prov:
                        matched_vendor = "OPTUMRX" if v == "OPTUM RX" else ("CAREMARK" if v == "CVS CAREMARK" else v)
                        break
                if not matched_vendor:
                    continue
                ack = str(row.get("ACK_ID") or "").strip()
                if not ack:
                    continue
                try:
                    comp = float(str(row.get("PROVIDER_OTHER_DIRECT_COMP_AMT") or "0").strip() or 0.0)
                except ValueError:
                    comp = 0.0
                if comp < 50_000.0:
                    continue
                prev = ack_best.get(ack)
                if prev is None or comp > prev[1]:
                    ack_best[ack] = (matched_vendor, comp)

    top_acks = dict(sorted(ack_best.items(), key=lambda kv: kv[1][1], reverse=True)[:2000])
    matched_rows: list[tuple[Any, ...]] = []
    with zipfile.ZipFile(f5500_zip) as zf:
        csv_nm = [n for n in zf.namelist() if n.lower().endswith(".csv")][0]
        with zf.open(csv_nm) as bf:
            reader = csv.DictReader(io.TextIOWrapper(bf, encoding="utf-8", errors="ignore"))
            for row in reader:
                ack = str(row.get("ACK_ID") or "").strip()
                if ack not in top_acks:
                    continue
                vendor, comp = top_acks[ack]
                sponsor = str(row.get("SPONSOR_DFE_NAME") or "").strip()
                if not sponsor:
                    continue
                try:
                    partcp = int(float(str(row.get("TOT_ACTIVE_PARTCP_CNT") or row.get("TOT_PARTCP_BOY_CNT") or "0") or 0))
                except ValueError:
                    partcp = 0
                # Strictly require active participant count > 0 (zero empty shell plans)
                if partcp <= 0:
                    continue
                admin_nm = str(row.get("ADMIN_SIGNED_NAME") or row.get("SPONS_SIGNED_NAME") or row.get("ADMIN_NAME") or "").strip()
                phone = str(row.get("ADMIN_PHONE_NUM") or row.get("SPONS_DFE_PHONE_NUM") or "").strip()
                matched_rows.append((
                    ack,
                    sponsor[:120],
                    str(row.get("SPONS_DFE_EIN") or "").strip()[:20],
                    partcp,
                    vendor,
                    round(comp, 2),
                    admin_nm[:100],
                    phone[:32],
                    str(row.get("SPONS_DFE_MAIL_US_STATE") or "").strip()[:8],
                    str(row.get("SPONS_DFE_MAIL_US_CITY") or "").strip()[:48],
                    now,
                ))

    matched_rows.sort(key=lambda r: float(r[5]), reverse=True)
    saved = 0
    for tup in matched_rows[:500]:
        store.conn.execute(
            """
            INSERT INTO pbm_sponsors(
                ack_id, sponsor_name, ein, participants, pbm_vendor, direct_comp_usd,
                admin_name, admin_phone, state, city, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ack_id) DO UPDATE SET
              pbm_vendor=excluded.pbm_vendor,
              direct_comp_usd=excluded.direct_comp_usd, participants=excluded.participants,
              admin_name=excluded.admin_name, admin_phone=excluded.admin_phone, updated_at=excluded.updated_at
            """,
            tup,
        )
        saved += 1
    store.conn.commit()
    return {"candidate_acks": len(ack_best), "joined_saved": saved}


def parse_fda_prv_filing_text(text: str) -> dict[str, Any]:
    """Parse real PDUFA date, drug name, and disclosed PRV valuation from SEC text; reject risk-factor boilerplate."""
    sentences = _split_prose_sentences(text)
    prv_sents = [
        s for s in sentences
        if re.search(r"\b(?:priority\s+review\s+voucher|pdufa)\b", s, re.I)
    ]
    if not prv_sents:
        return {"is_active_catalyst": False, "drug_name": "", "pdufa_date": "", "disclosed_prv_usd": None, "snippet": ""}

    active_sents = [s for s in prv_sents if _PRV_ACTIVE_CATALYST_RE.search(s) and not _PRV_BOILERPLATE_RE.search(s)]
    if not active_sents:
        return {
            "is_active_catalyst": False,
            "drug_name": "",
            "pdufa_date": "",
            "disclosed_prv_usd": None,
            "snippet": prv_sents[0][:320],
        }

    pdufa_date = ""
    drug_name = ""
    disclosed_prv_usd: float | None = None
    best_snip = active_sents[0]

    for s in active_sents:
        if not pdufa_date:
            dm = _PDUFA_DATE_RE.search(s)
            if dm:
                pdufa_date = dm.group(1).strip()[:32]
                best_snip = s
        if not drug_name:
            nm = _PRV_DRUG_NAME_RE.search(s)
            if nm:
                cand_drug = nm.group(1).strip()
                if cand_drug.lower() not in ("the", "our", "its", "fda", "priority", "review", "voucher", "rare", "pediatric"):
                    drug_name = cand_drug[:80]
        # Extract PRV dollar amount ONLY if explicitly tied to a voucher sale / proceeds / valuation clause
        if re.search(r"\b(?:voucher|prv)\b", s, re.I) and re.search(r"\b(?:sold|sale|proceeds|valued|value|purchase\s+price|gross\s+proceeds|net\s+proceeds)\b", s, re.I):
            for am in _AMT_UNIT_RE.finditer(s):
                v = _parse_usd_match(am.group(1), am.group(2))
                if 20_000_000.0 <= v <= 500_000_000.0:
                    if disclosed_prv_usd is None or v > disclosed_prv_usd:
                        disclosed_prv_usd = v

    return {
        "is_active_catalyst": True,
        "drug_name": drug_name,
        "pdufa_date": pdufa_date,
        "disclosed_prv_usd": disclosed_prv_usd,
        "snippet": re.sub(r"\s+", " ", best_snip).strip()[:380],
    }


def sweep_fda_prv_residuals(store: _fa_store.VaultStore, cache_dir: Path) -> dict[str, Any]:
    """Dark-Matter 4: SEC/FDA Priority Review Voucher active catalysts (zero hardcoded $180M, zero boilerplate)."""
    now = _fa_security.utc_now_iso()
    end_dt = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    start_dt = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    by_cik, by_name = _cached_sec_tickers(cache_dir)
    mcap_cache: dict[str, float] = {}
    saved = 0
    rejected_boilerplate = 0
    errors: list[str] = []

    col_info = {str(r["name"]): int(r["notnull"] or 0) for r in store.conn.execute("PRAGMA table_info(fda_prv_residuals)").fetchall()}
    prv_nullable = col_info.get("est_prv_usd", 0) == 0

    try:
        qs = urllib.parse.urlencode({
            "q": '"Priority Review Voucher" "PDUFA"',
            "forms": "8-K,10-Q,10-K",
            "dateRange": "custom",
            "startdt": start_dt,
            "enddt": end_dt,
        })
        res = _http_get_json("https://efts.sec.gov/LATEST/search-index?" + qs, headers={"User-Agent": _SEC_UA}, timeout=18.0)
        seen_tkr: set[str] = set()
        for h in (res.get("hits", {}).get("hits") or [])[:25]:
            src = h.get("_source") or {}
            ciks = src.get("ciks") or [""]
            cik_pad = str(ciks[0] or "").zfill(10)
            entity_name = str((src.get("display_names") or [""])[0] or "")
            tkr = _resolve_primary_ticker(entity_name, cik_pad, by_cik, by_name)
            if not tkr or tkr in seen_tkr:
                continue
            seen_tkr.add(tkr)

            filing_url, text = _extract_sec_text_from_hit(h, max_chars=240_000)
            parsed_prv = parse_fda_prv_filing_text(text)
            if not parsed_prv["is_active_catalyst"]:
                rejected_boilerplate += 1
                continue

            mcap_raw = _fetch_nasdaq_market_cap(tkr, mcap_cache)
            if mcap_raw > 6_500_000_000.0:
                continue
            mcap_val: float | None = mcap_raw if mcap_raw > 0 else None
            est_prv: float | None = parsed_prv["disclosed_prv_usd"]
            ratio: float | None = (
                round(est_prv / mcap_val, 3)
                if (est_prv is not None and mcap_val is not None and mcap_val > 0)
                else None
            )
            if not prv_nullable and (mcap_val is None or est_prv is None or ratio is None):
                continue

            ev_obj = {
                "adsh": src.get("adsh"),
                "file_date": src.get("file_date"),
                "form": src.get("form"),
                "cik": cik_pad,
                "filing_url": filing_url,
                "snippet": parsed_prv["snippet"],
            }
            store.conn.execute(
                """
                INSERT INTO fda_prv_residuals(
                    ticker, entity_name, drug_name, pdufa_date, market_cap_usd, est_prv_usd,
                    prv_to_mcap_ratio, redteam_status, evidence_json, updated_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ticker) DO UPDATE SET
                  drug_name=excluded.drug_name,
                  pdufa_date=excluded.pdufa_date,
                  market_cap_usd=excluded.market_cap_usd,
                  est_prv_usd=excluded.est_prv_usd,
                  prv_to_mcap_ratio=excluded.prv_to_mcap_ratio,
                  evidence_json=excluded.evidence_json,
                  updated_at=excluded.updated_at
                """,
                (
                    tkr,
                    entity_name[:120],
                    parsed_prv["drug_name"],
                    parsed_prv["pdufa_date"],
                    mcap_val,
                    est_prv,
                    ratio,
                    "PENDING",
                    json.dumps(ev_obj, ensure_ascii=False),
                    now,
                ),
            )
            saved += 1
    except Exception as exc:
        errors.append(f"fda_prv:{exc}")
    store.conn.commit()
    return {"saved": saved, "rejected_boilerplate": rejected_boilerplate, "errors": errors}


def parse_japanese_yen_low(text: str) -> float:
    """Parse Japanese monetary expressions like '1億5,000万円', '100〜500万円', '¥630,000' into JPY."""
    s = str(text or "").replace(",", "").replace(" ", "").replace("\u3000", "").strip()
    if not s or "赤字" in s or "非公開" in s or "応相談" in s or "不明" in s:
        return -1.0
    if "無料" in s or s == "0円" or s == "¥0":
        return 0.0

    # Split ranges on 〜 / ～ / ~ and inherit right-hand 万/億 unit if left side is a bare number (e.g. '100〜500万円')
    parts = re.split(r"[〜～~]", s)
    part = parts[0].strip()
    if len(parts) >= 2 and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", part):
        rhs = parts[1]
        if "億" in rhs and "万" not in rhs:
            part = part + "億"
        elif "万" in rhs:
            part = part + "万"

    total = 0.0
    m_oku = re.search(r"([0-9]+(?:\.[0-9]+)?)億", part)
    if m_oku:
        total += float(m_oku.group(1)) * 100_000_000.0
    m_man = re.search(r"([0-9]+(?:\.[0-9]+)?)万", part)
    if m_man:
        total += float(m_man.group(1)) * 10_000.0
    if total > 0:
        return total
    m_yen = re.search(r"([0-9]+(?:\.[0-9]+)?)円", part)
    if m_yen:
        return float(m_yen.group(1))
    m_sym = re.search(r"[¥￥]([0-9]+(?:\.[0-9]+)?)", part)
    if m_sym:
        return float(m_sym.group(1))
    return -1.0


def parse_tranbi_html(html_text: str, *, jpy_per_usd: float = 150.0) -> list[dict[str, Any]]:
    """Parse TRANBI /buy/list/ cards purely from semantic HTML with symbolic/shell guards."""
    deals: list[dict[str, Any]] = []
    fx = float(jpy_per_usd) if (jpy_per_usd and float(jpy_per_usd) > 0) else 150.0
    for m in re.finditer(r'<a\s+href="(/buy/detail/\?id=(\d+))"[^>]*>(.*?)</a>', html_text, re.S):
        rel_url, did, inner = m.group(1), m.group(2), m.group(3)
        tm = re.search(r'buyListCard__titleText"[^>]*>(.*?)</div>', inner, re.S)
        title = html.unescape(_TAG_RE.sub("", tm.group(1))).strip() if tm else ""
        if not title:
            continue
        kv: dict[str, str] = {}
        for item_m in re.finditer(r'<dt[^>]*>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>', inner, re.S):
            k = html.unescape(_TAG_RE.sub("", item_m.group(1))).strip()
            v = html.unescape(_TAG_RE.sub(" ", item_m.group(2))).strip()
            v = re.sub(r"\s+", " ", v)
            kv[k] = v
        ask_text = kv.get("売却希望価格") or ""
        if not ask_text:
            am = re.search(r"売却希望価格.*?([0-9,〜～]+(?:億|万)?円|無料)", inner, re.S)
            ask_text = am.group(1) if am else ""
        ask_jpy = parse_japanese_yen_low(ask_text)
        rev_raw = parse_japanese_yen_low(kv.get("売上高") or "")
        prof_raw = parse_japanese_yen_low(kv.get("営業利益") or "")
        if ask_jpy < 0:
            continue

        # Reject bogus ¥1 revenue placeholders while keeping genuine 0 (unopened shell) distinct
        rev_jpy: float | None = rev_raw if (rev_raw == 0.0 or rev_raw >= 10_000.0) else None
        prof_jpy: float | None = prof_raw if prof_raw >= 10_000.0 else None

        is_symbolic_or_shell = (ask_jpy < 10_000.0) or (rev_jpy is not None and rev_jpy == 0.0) or ("未開業" in title)
        if is_symbolic_or_shell:
            mult: float | None = None
            profit_status = "symbolic_or_unopened_shell"
        elif prof_jpy is not None and prof_jpy > 0:
            mult = round(ask_jpy / prof_jpy, 2)
            profit_status = "disclosed"
        else:
            mult = None
            profit_status = "undisclosed"

        cat = kv.get("業種") or ""
        if not cat:
            cm = re.search(r"業種.*?<dd[^>]*>(.*?)</dd>", inner, re.S)
            cat = html.unescape(_TAG_RE.sub(" ", cm.group(1))).strip() if cm else "SME"
        deals.append({
            "deal_id": f"tranbi_{did}",
            "source": "tranbi",
            "title_ja": title[:140],
            "category": re.sub(r"\s+", " ", cat)[:80] or "SME",
            "region": (kv.get("所在地") or "Japan")[:40],
            "ask_price_jpy": ask_jpy,
            "ask_price_usd": round(ask_jpy / fx, 2),
            "revenue_jpy_low": rev_jpy,
            "profit_jpy_low": prof_jpy,
            "profit_multiple": mult,
            "profit_status": profit_status,
            "employees_text": (kv.get("従業員数") or "")[:40],
            "reason_ja": "TRANBI公開" if "早期売却希望" not in inner else "早期売却希望",
            "url": f"https://www.tranbi.com{rel_url}",
        })
    return deals


def parse_batonz_html(html_text: str, *, jpy_per_usd: float = 150.0) -> list[dict[str, Any]]:
    """Parse BATONZ SSR /sell_cases/<id> blocks cleanly, honestly flagging auth_walled_profit."""
    deals: list[dict[str, Any]] = []
    fx = float(jpy_per_usd) if (jpy_per_usd and float(jpy_per_usd) > 0) else 150.0
    for m in re.finditer(r'<a\s+href="(/sell_cases/(\d+))"[^>]*>(.*?)</a>', html_text, re.S):
        rel_url, cid, inner = m.group(1), m.group(2), m.group(3)
        flat = re.sub(r"\s+", " ", html.unescape(_TAG_RE.sub(" | ", inner)))
        flat = re.sub(r"(?:\s*\|\s*)+", " | ", flat).strip()
        ask_m = re.search(r"譲渡希望額\s*\|\s*([0-9,億万円〜～.]+|応相談)", flat)
        ask_jpy = parse_japanese_yen_low(ask_m.group(1) if ask_m else "")
        if ask_jpy < 0:
            continue
        rev_m = re.search(r"売上高\s*\|\s*([0-9,億万円〜～.]+)", flat)
        prof_m = re.search(r"営業利益\s*\|\s*([^|]+)", flat)
        reg_m = re.search(r"地域\s*\|\s*([^|]+)", flat)
        cat_m = re.search(r"業種\s*\|\s*([^|]+)", flat)
        rev_raw = parse_japanese_yen_low(rev_m.group(1) if rev_m else "")
        prof_chunk = prof_m.group(1).strip() if prof_m else ""
        prof_raw = parse_japanese_yen_low(prof_chunk)
        rev_jpy: float | None = rev_raw if (rev_raw == 0.0 or rev_raw >= 10_000.0) else None
        prof_jpy: float | None = prof_raw if prof_raw >= 10_000.0 else None

        is_symbolic_or_shell = (ask_jpy < 10_000.0) or (rev_jpy is not None and rev_jpy == 0.0)
        if is_symbolic_or_shell:
            mult: float | None = None
            profit_status = "symbolic_or_unopened_shell"
        elif prof_jpy is not None and prof_jpy > 0:
            mult = round(ask_jpy / prof_jpy, 2)
            profit_status = "disclosed"
        else:
            mult = None
            # BATONZ public search cards gate operating profit behind member login
            profit_status = "auth_walled_profit"

        parts = [p.strip() for p in flat.split("|") if p.strip() and not p.strip().startswith(("NEW", "公開", "更新", "譲渡希望", "売上", "地域", "業種", "お気に入り", "専門家"))]
        title = " / ".join(parts[:2])[:140] or f"BATONZ Case {cid}"
        deals.append({
            "deal_id": f"batonz_{cid}",
            "source": "batonz",
            "title_ja": title,
            "category": (cat_m.group(1).strip() if cat_m else "M&A")[:80],
            "region": (reg_m.group(1).strip() if reg_m else "Japan")[:40],
            "ask_price_jpy": ask_jpy,
            "ask_price_usd": round(ask_jpy / fx, 2),
            "revenue_jpy_low": rev_jpy,
            "profit_jpy_low": prof_jpy,
            "profit_multiple": mult,
            "profit_status": profit_status,
            "employees_text": "",
            "reason_ja": "会社譲渡" if "会社譲渡" in flat else "事業譲渡",
            "url": f"https://batonz.jp{rel_url}",
        })
    return deals


def _classify_rakkoma_category(title_ja: str, flat: str) -> str:
    hay = f"{title_ja} {flat}".lower()
    if "youtube" in hay or "チャンネル" in hay:
        return "YouTube/動画メディア"
    if "saas" in hay or "webアプリ" in hay or "アプリ" in hay or "ツール" in hay:
        return "Webアプリ/SaaS"
    if "ec" in hay or "shopify" in hay or "amazon" in hay or "物販" in hay or "ショップ" in hay:
        return "EC/D2C"
    if "アフィリエイト" in hay or "seo" in hay or "メディア" in hay or "ブログ" in hay:
        return "Webメディア/SEO"
    if "sns" in hay or "instagram" in hay or "tiktok" in hay or "xアカウント" in hay:
        return "SNSアカウント"
    return "オンライン事業"


def parse_rakkoma_html(html_text: str, *, jpy_per_usd: float = 150.0) -> list[dict[str, Any]]:
    """Parse Rakkoma (https://rakkoma.com/project/list) public online-business M&A cards without login.

    Extracts exact asking price, monthly revenue/profit (annualized x12), and exact annual profit multiples.
    """
    deals: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    fx = float(jpy_per_usd) if (jpy_per_usd and float(jpy_per_usd) > 0) else 150.0

    for m in re.finditer(r'<li\s+class="project_list[^"]*"[^>]*>(.*?)</li>', str(html_text or ""), re.S):
        block = m.group(1)
        id_m = re.search(r'/project/detail/(\d+)', block)
        if not id_m:
            continue
        pid = id_m.group(1)
        deal_id = f"rakkoma_{pid}"
        if deal_id in seen_ids:
            continue
        seen_ids.add(deal_id)

        flat = re.sub(r"\s+", " ", html.unescape(_TAG_RE.sub(" | ", block)))
        flat = re.sub(r"(?:\s*\|\s*)+", " | ", flat).strip()

        # Asking price STRICTLY from dedicated asking-price element or ':sitesell-value' or '¥ | <digits>' (NEVER title numbers!)
        ask_jpy = -1.0
        price_el = re.search(r'<span[^>]+class=["\'][^"\']*project_list_price_item[^"\']*["\'][^>]*>\s*([0-9,]+)\s*</span>', block, re.I)
        if price_el:
            ask_jpy = float(price_el.group(1).replace(",", ""))
        if ask_jpy < 0:
            val_attr = re.search(r':sitesell-value=["\'](\d+)["\']', block)
            if val_attr:
                ask_jpy = float(val_attr.group(1))
        if ask_jpy < 0:
            pre_rev = flat.split("売上/月", 1)[0]
            # Only accept explicit structured currency cell '¥ | 630,000' (NEVER match '127万円' embedded inside title prose!)
            ask_matches = list(re.finditer(r"(?:^|\|\s*)[¥￥]\s*\|\s*([0-9,]+)(?:\s*\||$)", pre_rev))
            if ask_matches:
                ask_jpy = float(ask_matches[-1].group(1).replace(",", ""))
        if ask_jpy < 0:
            # Negotiable / undisclosed asking price (希望価格なし / 応相談): never fabricate ask price from title text
            continue

        # Monthly revenue & monthly profit (e.g. '売上/月 | ¥ | 40,586' and '利益/月 | ¥ | 33,086')
        rev_mo_m = re.search(r"売上/月\s*\|\s*(?:[¥￥]\s*\|\s*)?([0-9,]+|不明|非公開)", flat)
        prof_mo_m = re.search(r"利益/月\s*\|\s*(?:[¥￥]\s*\|\s*)?([0-9,]+|不明|非公開|赤字)", flat)

        rev_mo: float | None = None
        if rev_mo_m and rev_mo_m.group(1).replace(",", "").isdigit():
            v = float(rev_mo_m.group(1).replace(",", ""))
            if v >= 0:
                rev_mo = v

        prof_mo: float | None = None
        if prof_mo_m and prof_mo_m.group(1).replace(",", "").isdigit():
            v = float(prof_mo_m.group(1).replace(",", ""))
            if v > 0:
                prof_mo = v

        rev_annual: float | None = round(rev_mo * 12.0, 2) if rev_mo is not None else None
        prof_annual: float | None = round(prof_mo * 12.0, 2) if prof_mo is not None else None

        is_symbolic = ask_jpy < 10_000.0
        if is_symbolic:
            mult: float | None = None
            profit_status = "symbolic_or_unopened_shell"
        elif prof_annual is not None and prof_annual > 0:
            mult = round(ask_jpy / prof_annual, 2)
            profit_status = "disclosed"
        else:
            mult = None
            profit_status = "undisclosed"

        # Extract title segment (typically appears right before '¥ | <ask_price>')
        pre_price = re.split(r"\|\s*[¥￥]\s*\|\s*[0-9,]+", flat, maxsplit=1)[0]
        segs = [
            seg.strip()
            for seg in pre_price.split("|")
            if seg.strip()
            and not re.fullmatch(r"(?:新着|広告|PR|※AI生成画像|-|\d+|\d{4}/\d{2}/\d{2}|（交渉中\s*:[^）]*）)", seg.strip())
        ]
        title = segs[-1][:140] if segs else f"Rakkoma Project {pid}"
        cat = _classify_rakkoma_category(title, flat)
        deals.append({
            "deal_id": deal_id,
            "source": "rakkoma",
            "title_ja": title,
            "category": cat[:80],
            "region": "Japan/Online",
            "ask_price_jpy": ask_jpy,
            "ask_price_usd": round(ask_jpy / fx, 2),
            "revenue_jpy_low": rev_annual,
            "profit_jpy_low": prof_annual,
            "profit_multiple": mult,
            "profit_status": profit_status,
            "monthly_revenue_jpy": rev_mo,
            "monthly_profit_jpy": prof_mo,
            "employees_text": "オンライン小規模/個人",
            "reason_ja": "ラッコM&A公開(月次利益×12換算)",
            "url": f"https://rakkoma.com/project/detail/{pid}",
        })
    return deals


def _upsert_japan_ma_deals(store: _fa_store.VaultStore, deals: list[dict[str, Any]], *, now: str) -> int:
    if getattr(store, "read_only", False) or not deals:
        return 0
    cols = {str(r[1]) for r in store.conn.execute("PRAGMA table_info(japan_ma_deals)").fetchall()}
    has_pstatus = "profit_status" in cols
    saved = 0
    seen: set[str] = set()
    for d in deals:
        if d["deal_id"] in seen:
            continue
        seen.add(d["deal_id"])
        pstatus = str(d.get("profit_status") or ("disclosed" if d.get("profit_jpy_low") else "undisclosed"))
        if has_pstatus:
            store.conn.execute(
                """
                INSERT INTO japan_ma_deals(
                    deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd,
                    revenue_jpy_low, profit_jpy_low, profit_multiple, employees_text, reason_ja, url, updated_at, profit_status
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(deal_id) DO UPDATE SET
                  title_ja=excluded.title_ja, category=excluded.category,
                  ask_price_jpy=excluded.ask_price_jpy, ask_price_usd=excluded.ask_price_usd,
                  revenue_jpy_low=excluded.revenue_jpy_low,
                  profit_jpy_low=excluded.profit_jpy_low,
                  profit_multiple=excluded.profit_multiple,
                  profit_status=excluded.profit_status,
                  updated_at=excluded.updated_at
                """,
                (
                    d["deal_id"], d["source"], d["title_ja"], d["category"], d["region"],
                    d["ask_price_jpy"], d["ask_price_usd"], d["revenue_jpy_low"], d["profit_jpy_low"],
                    d["profit_multiple"], d["employees_text"], d["reason_ja"], d["url"], now, pstatus,
                ),
            )
        else:
            store.conn.execute(
                """
                INSERT INTO japan_ma_deals(
                    deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd,
                    revenue_jpy_low, profit_jpy_low, profit_multiple, employees_text, reason_ja, url, updated_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(deal_id) DO UPDATE SET
                  ask_price_jpy=excluded.ask_price_jpy, ask_price_usd=excluded.ask_price_usd,
                  revenue_jpy_low=excluded.revenue_jpy_low,
                  profit_jpy_low=excluded.profit_jpy_low,
                  profit_multiple=excluded.profit_multiple,
                  updated_at=excluded.updated_at
                """,
                (
                    d["deal_id"], d["source"], d["title_ja"], d["category"], d["region"],
                    d["ask_price_jpy"], d["ask_price_usd"], d["revenue_jpy_low"], d["profit_jpy_low"],
                    d["profit_multiple"], d["employees_text"], d["reason_ja"], d["url"], now,
                ),
            )
        saved += 1
    store.conn.commit()
    return saved


def sweep_rakkoma_deals(
    store: _fa_store.VaultStore,
    *,
    pages: tuple[int, ...] = (1, 2, 3),
    max_multiple: float | None = None,
    http_get_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Scrape public Rakkoma (https://rakkoma.com/project/list) online-business M&A listings with public monthly profit."""
    now = _fa_security.utc_now_iso()
    hdrs = {"User-Agent": _BROWSER_UA, "Accept-Language": "ja,en-US;q=0.9"}
    getter = http_get_fn or (lambda u: _http_get_bytes(u, headers=hdrs, timeout=15.0).decode("utf-8", errors="ignore"))

    all_deals: list[dict[str, Any]] = []
    errors: list[str] = []
    for page in pages:
        u = "https://rakkoma.com/project/list" if int(page) <= 1 else f"https://rakkoma.com/project/list?page={int(page)}"
        try:
            body = getter(u)
            parsed = parse_rakkoma_html(body)
            all_deals.extend(parsed)
        except Exception as exc:
            errors.append(f"rakkoma_p{page}:{exc}")

    if max_multiple is not None and max_multiple > 0:
        filtered = [
            d for d in all_deals
            if d.get("profit_multiple") is not None and float(d["profit_multiple"]) <= float(max_multiple)
        ]
    else:
        filtered = all_deals

    saved = _upsert_japan_ma_deals(store, filtered, now=now)
    le_3x = [
        d for d in filtered
        if d.get("profit_multiple") is not None and float(d["profit_multiple"]) <= 3.0
    ]
    return {
        "ok": True,
        "parsed": len(all_deals),
        "saved": saved,
        "disclosed_count": sum(1 for d in filtered if d.get("profit_status") == "disclosed"),
        "le_3x_count": len(le_3x),
        "errors": errors,
    }


def sweep_japan_ma_darkpool(store: _fa_store.VaultStore) -> dict[str, Any]:
    """Dark-Matter 5: Cross-Language Japanese Profitable SME M&A Listings (TRANBI + BATONZ + Rakkoma)."""
    now = _fa_security.utc_now_iso()
    errors: list[str] = []
    hdrs = {"User-Agent": _BROWSER_UA, "Accept-Language": "ja,en-US;q=0.9"}

    all_deals: list[dict[str, Any]] = []
    for page in (1, 2, 3):
        u = "https://www.tranbi.com/buy/list/" if page == 1 else f"https://www.tranbi.com/buy/list/?page={page}"
        try:
            body = _http_get_bytes(u, headers=hdrs, timeout=15.0).decode("utf-8", errors="ignore")
            all_deals.extend(parse_tranbi_html(body))
        except Exception as exc:
            errors.append(f"tranbi_p{page}:{exc}")

    for page in (1, 2):
        u = "https://batonz.jp/sell_cases" if page == 1 else f"https://batonz.jp/sell_cases?page={page}"
        try:
            body = _http_get_bytes(u, headers=hdrs, timeout=15.0).decode("utf-8", errors="ignore")
            if "cf-turnstile" not in body.lower():
                all_deals.extend(parse_batonz_html(body))
        except Exception as exc:
            errors.append(f"batonz_p{page}:{exc}")

    for page in (1, 2, 3):
        u = "https://rakkoma.com/project/list" if page == 1 else f"https://rakkoma.com/project/list?page={page}"
        try:
            body = _http_get_bytes(u, headers=hdrs, timeout=15.0).decode("utf-8", errors="ignore")
            all_deals.extend(parse_rakkoma_html(body))
        except Exception as exc:
            errors.append(f"rakkoma_p{page}:{exc}")

    saved = _upsert_japan_ma_deals(store, all_deals, now=now)
    return {
        "saved": saved,
        "by_source": {
            "tranbi": sum(1 for d in all_deals if d["source"] == "tranbi"),
            "batonz": sum(1 for d in all_deals if d["source"] == "batonz"),
            "rakkoma": sum(1 for d in all_deals if d["source"] == "rakkoma"),
        },
        "errors": errors,
    }


def sweep_hl_whale_consensus(store: _fa_store.VaultStore) -> dict[str, Any]:
    """Dark-Matter 6: Live Hyperliquid Top-30 Active Whale Directional Consensus & Exotic Outliers."""
    now = _fa_security.utc_now_iso()
    rows = store.conn.execute(
        """
        SELECT address, tier, equity_usd, roi_30d FROM hl_gods
        WHERE tier='mega' ORDER BY pnl_30d DESC LIMIT 20
        """
    ).fetchall()
    small = store.conn.execute(
        """
        SELECT address, tier, equity_usd, roi_30d FROM hl_gods
        WHERE tier='small_cap' ORDER BY roi_30d DESC LIMIT 10
        """
    ).fetchall()
    targets = [dict(r) for r in rows] + [dict(r) for r in small]

    def _probe(row: dict[str, Any]) -> dict[str, Any] | None:
        addr = str(row["address"])
        try:
            st = _fa_sensors._http_json("https://api.hyperliquid.xyz/info", data={"type": "clearinghouseState", "user": addr}, timeout=10.0)
            eq = float((st.get("marginSummary") or {}).get("accountValue") or 0.0)
            long_notional = 0.0
            short_notional = 0.0
            upnl = 0.0
            exotics: list[dict[str, Any]] = []
            for ap in (st.get("assetPositions") or []):
                p = ap.get("position") or {}
                coin = str(p.get("coin") or "")
                szi = float(p.get("szi") or 0.0)
                val = abs(float(p.get("positionValue") or 0.0))
                pnl = float(p.get("unrealizedPnl") or 0.0)
                upnl += pnl
                if szi > 0:
                    long_notional += val
                elif szi < 0:
                    short_notional += val
                if (":" in coin or abs(pnl) >= 500_000.0) and val >= 50_000.0:
                    exotics.append({"coin": coin, "side": "LONG" if szi > 0 else "SHORT", "notional_usd": round(val, 2), "upnl_usd": round(pnl, 2)})
            if long_notional + short_notional < 50_000.0:
                return None
            return {
                "address": addr,
                "tier": row["tier"],
                "equity_usd": round(eq, 2),
                "long_notional": round(long_notional, 2),
                "short_notional": round(short_notional, 2),
                "net_side": "LONG" if long_notional >= short_notional else "SHORT",
                "upnl_usd": round(upnl, 2),
                "exotics": exotics,
            }
        except Exception:
            return None

    probed: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        for res in ex.map(_probe, targets):
            if res is not None:
                probed.append(res)

    if not probed:
        return {"probed_active": 0, "aligned_direction": "NONE"}

    longs = sum(1 for p in probed if p["net_side"] == "LONG")
    shorts = sum(1 for p in probed if p["net_side"] == "SHORT")
    direction = "SHORT" if shorts >= longs else "LONG"
    aligned_cnt = max(shorts, longs)
    ratio = round(aligned_cnt / len(probed), 3)
    tot_notional = round(sum(p["long_notional"] + p["short_notional"] for p in probed), 2)
    tot_upnl = round(sum(p["upnl_usd"] for p in probed), 2)
    outliers = []
    for p in probed:
        for eo in p["exotics"]:
            outliers.append({"address": p["address"], "equity_usd": p["equity_usd"], **eo})
    outliers.sort(key=lambda x: abs(float(x.get("upnl_usd") or 0.0)), reverse=True)

    aid = f"hl_consensus_{now[:13]}"
    store.conn.execute(
        """
        INSERT INTO hl_consensus_alerts(
            alert_id, ts_utc, active_whales_probed, aligned_direction, aligned_count,
            alignment_ratio, total_notional_usd, total_upnl_usd, outlier_trades_json, details_json
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(alert_id) DO UPDATE SET
          active_whales_probed=excluded.active_whales_probed, aligned_direction=excluded.aligned_direction,
          aligned_count=excluded.aligned_count, alignment_ratio=excluded.alignment_ratio,
          total_notional_usd=excluded.total_notional_usd, total_upnl_usd=excluded.total_upnl_usd,
          outlier_trades_json=excluded.outlier_trades_json, details_json=excluded.details_json
        """,
        (
            aid, now, len(probed), direction, aligned_cnt, ratio, tot_notional, tot_upnl,
            json.dumps(outliers[:15], ensure_ascii=False),
            json.dumps(probed[:20], ensure_ascii=False),
        ),
    )
    store.conn.commit()
    return {
        "alert_id": aid,
        "probed_active": len(probed),
        "aligned_direction": direction,
        "aligned_count": aligned_cnt,
        "alignment_ratio": ratio,
        "total_notional_usd": tot_notional,
        "total_upnl_usd": tot_upnl,
        "outlier_count": len(outliers),
    }
