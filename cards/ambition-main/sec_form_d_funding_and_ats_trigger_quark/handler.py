"""L1 Meta-Routed Quark (PD-015): Live SEC EDGAR Form D/8-K + Public ATS Hiring Velocity + HN Triggers.

Replaces expensive Clay / Apollo / ZoomInfo buying-intent fees with $0 official real-time feeds:
  1. SEC EDGAR (`efts.sec.gov` + `data.sec.gov/submissions/` + Form D `primary_doc.xml`)
  2. Public zero-auth ATS JSON boards (`Greenhouse`, `Lever`, `Ashby`) + SSRF-safe `/careers` slug discovery
  3. Hacker News Algolia live story/trigger feed (`hn.algolia.com/api/v1/search_by_date`)

Enforces:
  - Strict RFC hostname validation & anti-SSRF DNS global-IP checks (fail-closed $0 on invalid/private inputs)
  - Verified-only billing ($0 when no verifiable triggers/filings/roles exist)
  - Persistent SQLite WAL ArchiveCache (24h-7d TTL: 100% cold $0.012 / 10% warm repeat $0.0012)
  - Canonical SHA-256 `witness_sha256` + DigiCert-first multi-TSA RFC 3161 `rfc3161_tsa`
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

CARD_ID = "sec_form_d_funding_and_ats_trigger_quark"
SCHEMA_VERSION = "sec_form_d_funding_and_ats_trigger_quark.v1"
LIST_PRICE_MICROS = 12_000  # $0.0120 cold; 90% ArchiveCache discount -> 1200 micros ($0.0012)
ARCHIVE_CACHE_DISCOUNT_PCT = 90
DEFAULT_CACHE_TTL_SEC = 72 * 3600  # 3 days (within 24h-7d ArchiveCache window)
MIN_CACHE_TTL_SEC = 24 * 3600
MAX_CACHE_TTL_SEC = 7 * 24 * 3600

SEC_USER_AGENT = "CausalBazaarTriggerQuark/1.0 (ops@fastmesh.dev)"
WEB_USER_AGENT = "CausalBazaarTriggerQuark/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"

_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9]{2,59})$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_CIK_RE = re.compile(r"^(?:cik)?0*([1-9][0-9]{0,9})$", re.IGNORECASE)
_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".localdomain",
    ".localnet",
    ".intranet",
    ".invalid",
)
_ALLOWED_PORTS = frozenset({None, 80, 443})
_MAX_HTTP_BYTES = 2_500_000
_MAX_REDIRECTS = 4

# DER prefix for RFC 3161 TimeStampReq with SHA-256 OID (2.16.840.1.101.3.4.2.1), certReq=TRUE
_TSQ_PREFIX = bytes.fromhex("30390201013031300d060960864801650304020105000420")
_TSQ_SUFFIX = bytes.fromhex("0101ff")
_TSA_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "http://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)

_FUND_VEHICLE_WORDS = frozenset(
    {
        "fund",
        "lp",
        "l.p.",
        "spv",
        "ventures",
        "capital",
        "series",
        "master",
        "offshore",
        "partners",
        "trust",
        "etf",
        "coinvest",
        "co-invest",
        "fe",
        "feeder",
        "endowment",
        "property",
        "minerals",
        "gold",
        "holdings",
    }
)
_CORP_SUFFIX_WORDS = frozenset(
    {"inc", "corp", "corporation", "llc", "ltd", "pbc", "co", "company", "technologies", "labs", "systems"}
)
_8K_ITEM_LABELS = {
    "1.01": "Material Definitive Agreement",
    "1.02": "Termination of Material Agreement",
    "1.05": "Material Cybersecurity Incident",
    "2.01": "Completion of Acquisition or Disposition",
    "2.02": "Results of Operations / Financial Condition",
    "2.03": "Creation of Direct Financial Obligation",
    "3.02": "Unregistered Sales of Equity Securities",
    "5.02": "Executive Officer / Director Appointment or Departure",
    "7.01": "Regulation FD Disclosure",
    "8.01": "Other Material Event",
}

_ATS_LINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "greenhouse",
        re.compile(
            r"https?://(?:boards(?:-api)?|job-boards)\.greenhouse\.io/(?:v1/boards/)?([a-z0-9][a-z0-9_-]{1,62})",
            re.IGNORECASE,
        ),
    ),
    (
        "lever",
        re.compile(
            r"https?://(?:jobs|api)\.lever\.co/(?:v0/postings/)?([a-z0-9][a-z0-9_-]{1,62})",
            re.IGNORECASE,
        ),
    ),
    (
        "ashby",
        re.compile(
            r"https?://(?:jobs|api)\.ashbyhq\.com/(?:posting-api/job-board/)?([a-z0-9][a-z0-9_-]{1,62})",
            re.IGNORECASE,
        ),
    ),
)

_RE_SECURITY = re.compile(
    r"\b(?:security|infosec|appsec|secops|ciso|grc|compliance|trust|privacy|soc\s*2|fraud|risk|governance)\b",
    re.IGNORECASE,
)
_RE_SALES_GTM = re.compile(
    r"\b(?:sales|account executive|account manager|sdr|bdr|gtm|go-to-market|revenue|revops|cro|"
    r"solutions architect|solutions engineer|customer success|partnerships|commercial|business development|"
    r"marketing|growth)\b",
    re.IGNORECASE,
)
_RE_INFRA_AI = re.compile(
    r"\b(?:infrastructure|platform|devops|sre|site reliability|cloud|kubernetes|ml|ai|machine learning|"
    r"data engineer|distributed systems|llm|inference)\b",
    re.IGNORECASE,
)
_RE_EXEC = re.compile(
    r"\b(?:vp|vice president|chief\s+\w+\s+officer|cto|cfo|cro|ciso|cmo|coo|general counsel|head of|director)\b",
    re.IGNORECASE,
)
_RE_ENG = re.compile(
    r"\b(?:engineer|engineering|software|backend|frontend|fullstack|full-stack|mobile|ios|android|"
    r"developer|architect|systems|product engineer|security engineer)\b",
    re.IGNORECASE,
)
_RE_PRODUCT_DESIGN = re.compile(r"\b(?:product manager|product management|design|designer|ux|ui)\b", re.IGNORECASE)
_RE_OPS_PEOPLE = re.compile(
    r"\b(?:recruiter|recruiting|talent|people|human resources|finance|accounting|controller|operations|legal|counsel|support)\b",
    re.IGNORECASE,
)

_RE_HN_FUNDING = re.compile(
    r"\b(?:raises|raised|series\s+[a-z]|seed round|valuation|funding|ipo|acquires|acquired|acquisition|sec form d)\b",
    re.IGNORECASE,
)
_RE_HN_LAUNCH = re.compile(
    r"\b(?:launch hn|show hn|introducing|announcing|announces|general availability|v[0-9]+\.[0-9]+|migrating|open source)\b",
    re.IGNORECASE,
)
_RE_HN_HIRING = re.compile(r"\b(?:is hiring|who is hiring|careers|join our team)\b", re.IGNORECASE)
_RE_HN_SECURITY = re.compile(r"\b(?:breach|vulnerability|cve-|outage|incident|soc\s*2|compliance|zero-day)\b", re.IGNORECASE)

HttpFetchFn = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, str, bytes]]
DnsResolveFn = Callable[[str, int], list[Any]]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_archive_cache_path() -> Path:
    override = os.environ.get("SEC_ATS_ARCHIVE_CACHE_DB", "").strip()
    if override:
        return Path(override).expanduser()
    runner_state = Path("/root/ainaive-work/bazaar-hand-runner/state")
    if runner_state.is_dir() and os.access(runner_state, os.W_OK):
        return runner_state / "sec_ats_archive_cache.sqlite3"
    home_dir = Path.home() / ".causal-store-v2"
    try:
        home_dir.mkdir(parents=True, exist_ok=True)
        return home_dir / "sec_ats_archive_cache.sqlite3"
    except OSError:
        return Path("/tmp") / "sec_ats_archive_cache.sqlite3"


def _is_global_public_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _check_host_dns(host: str, port: int, dns_resolver: DnsResolveFn | None = None) -> list[str]:
    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, port)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records resolved for {host}")
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4] if isinstance(info, (tuple, list)) and len(info) >= 5 else info
        ip_str = str(sockaddr[0] if isinstance(sockaddr, (tuple, list)) else sockaddr).split("%", 1)[0]
        if not _is_global_public_ip(ip_str):
            raise ValueError(f"Non-public resolved IP blocked for SSRF protection: {ip_str}")
        if ip_str not in ips:
            ips.append(ip_str)
    return ips[:8]


def _validate_hostname_syntax(host: str) -> None:
    if not host or len(host) > 253:
        raise ValueError("Domain must be 1..253 characters")
    if host in ("localhost", "ip6-localhost", "broadcasthost") or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Disallowed internal or reserved domain: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValueError("Direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise
    if not _HOST_RE.match(host):
        raise ValueError(f"Invalid RFC hostname syntax: {host!r}")
    tld = host.rsplit(".", 1)[-1]
    if not _TLD_RE.match(tld):
        raise ValueError(f"Invalid top-level domain: {tld!r}")


def normalize_and_validate_domain(
    raw_domain: Any,
    *,
    dns_resolver: DnsResolveFn | None = None,
) -> tuple[str, str, list[str]]:
    """Strict RFC domain normalization + anti-SSRF DNS global-IP check."""
    if not isinstance(raw_domain, str):
        raise ValueError("domain must be a non-empty string")
    cand = raw_domain.strip()
    if not cand or len(cand) > 512:
        raise ValueError("domain must be non-empty and <= 512 characters")
    if any(ord(ch) < 32 or ch.isspace() or ch in ("\\", "@") for ch in cand):
        raise ValueError("domain contains forbidden whitespace, control, or credential characters")

    lower = cand.lower()
    if "://" in lower:
        parsed = urllib.parse.urlsplit(cand)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Disallowed URL scheme in domain: {parsed.scheme!r}")
        if parsed.username or parsed.password:
            raise ValueError("Credentials in domain URL are rejected")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid URL port: {exc}") from exc
        if port not in _ALLOWED_PORTS:
            raise ValueError(f"Disallowed port in domain URL: {port}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    elif ":" in lower or "/" in lower:
        # Reject host:port, paths, or custom schemes such as javascript:alert(1)
        raise ValueError(f"Invalid bare domain format: {cand!r}")
    else:
        host = lower.rstrip(".")

    _validate_hostname_syntax(host)
    ips = _check_host_dns(host, 443, dns_resolver=dns_resolver)
    canonical = host[4:] if host.startswith("www.") and host.count(".") >= 2 else host
    return canonical, host, ips


def validate_public_url(raw_url: str, *, dns_resolver: DnsResolveFn | None = None) -> str:
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be 1..2048 chars")
    parsed = urllib.parse.urlsplit(cand)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("URL userinfo rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"Disallowed URL port: {port}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    _validate_hostname_syntax(host)
    _check_host_dns(host, port or (443 if scheme == "https" else 80), dns_resolver=dns_resolver)
    return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def _default_http_fetch(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    *,
    dns_resolver: DnsResolveFn | None = None,
) -> tuple[int, str, bytes]:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    current = url
    hops = 0
    while True:
        safe_url = validate_public_url(current, dns_resolver=dns_resolver)
        req = urllib.request.Request(safe_url, data=body, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return int(getattr(resp, "status", 200)), safe_url, resp.read(_MAX_HTTP_BYTES)
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            loc = exc.headers.get("Location") if exc.headers else None
            err_body = exc.read(32_768) if exc.fp else b""
            exc.close()
            if code in (301, 302, 303, 307, 308) and loc and method == "GET":
                hops += 1
                if hops > _MAX_REDIRECTS:
                    return code, safe_url, err_body
                current = urllib.parse.urljoin(safe_url, loc)
                continue
            return code, safe_url, err_body


def _parse_iso_dt(raw: str | int | float | None) -> datetime | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    s = str(raw).strip()
    if not s:
        return None
    if s.isdigit():
        return _parse_iso_dt(int(s))
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _fmt_iso_utc(raw: str | int | float | None) -> str:
    dt = _parse_iso_dt(raw)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else (str(raw or "")[:32])


def _tokenize_brand(text: str) -> list[str]:
    return [tok for tok in re.split(r"[^a-z0-9]+", (text or "").lower()) if tok]


def _score_sec_entity_match(
    entity_name: str,
    brand_tokens: list[str],
    *,
    allow_fund_vehicles: bool,
    rank_val: int,
) -> float:
    tokens = _tokenize_brand(entity_name)
    if not tokens or not brand_tokens:
        return -1.0
    if not allow_fund_vehicles and any(t in _FUND_VEHICLE_WORDS for t in tokens):
        return -1.0
    # Require exact whole-token match for every brand token (eliminates "resendez" / "linearb" prefix false hits)
    token_set = set(tokens)
    if not all(bt in token_set for bt in brand_tokens):
        return -1.0
    non_suffix = [t for t in tokens if t not in _CORP_SUFFIX_WORDS]
    if non_suffix == brand_tokens:
        base = 100.0
    elif non_suffix[: len(brand_tokens)] == brand_tokens and len(non_suffix) <= len(brand_tokens) + 1:
        base = 75.0
    else:
        base = 40.0
    # Prefer entities with corporate suffix or active SEC filing rank
    if any(t in _CORP_SUFFIX_WORDS for t in tokens):
        base += 10.0
    if rank_val > 0:
        base += min(15.0, len(str(rank_val)))
    return base


def _parse_form_d_xml(xml_bytes: bytes) -> dict[str, Any]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return {}

    def _ft(path: str) -> str:
        val = root.findtext(path)
        return val.strip() if isinstance(val, str) else ""

    def _to_int_amount(raw: str) -> int | None:
        cleaned = re.sub(r"[^0-9.]", "", raw or "")
        if not cleaned:
            return None
        try:
            return int(float(cleaned))
        except ValueError:
            return None

    executives: list[dict[str, str]] = []
    for rp in root.findall(".//relatedPersonsList/relatedPersonInfo"):
        fn = (rp.findtext("./relatedPersonName/firstName") or "").strip()
        ln = (rp.findtext("./relatedPersonName/lastName") or "").strip()
        full = " ".join(p for p in (fn, ln) if p).strip()
        rels = [r.text.strip() for r in rp.findall("./relatedPersonRelationshipList/relationship") if r.text]
        if full:
            executives.append({"name": full, "relationships": ", ".join(rels)})

    return {
        "issuer_name": _ft(".//primaryIssuer/entityName"),
        "industry_group": _ft(".//industryGroup/industryGroupType"),
        "offering_amount_usd": _to_int_amount(_ft(".//offeringSalesAmounts/totalOfferingAmount")),
        "amount_sold_usd": _to_int_amount(_ft(".//offeringSalesAmounts/totalAmountSold")),
        "date_first_sale": _ft(".//typeOfFiling/dateOfFirstSale/value"),
        "executives": executives[:6],
    }


def _sec_archive_url(cik_int: int, accession: str, primary_doc: str) -> str:
    acc_nodash = accession.replace("-", "").strip()
    doc = (primary_doc or "primary_doc.xml").lstrip("/")
    return f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{doc}"


def fetch_sec_edgar_signals(
    *,
    domain: str,
    company: str | None,
    cik: str | None,
    timeout: float,
    fetcher: HttpFetchFn,
) -> dict[str, Any]:
    """Query SEC EDGAR (`efts.sec.gov` + `data.sec.gov/submissions`) with strict entity disambiguation."""
    headers = {"User-Agent": SEC_USER_AGENT, "Accept": "application/json,text/xml,*/*"}
    matched_ciks: list[tuple[str, str]] = []
    stem = domain.split(".", 1)[0]

    if cik:
        m = _CIK_RE.match(cik.strip())
        if not m:
            return {"ok": False, "error": "INVALID_CIK", "filings": [], "triggers": [], "entity_name": ""}
        matched_ciks.append((m.group(1).zfill(10), company or ""))
    else:
        queries: list[str] = []
        if company and company.strip():
            queries.append(company.strip())
        if stem and stem.lower() not in [q.lower() for q in queries]:
            queries.append(stem)

        candidates: list[tuple[float, str, str]] = []
        seen_ciks: set[str] = set()
        for q in queries[:2]:
            brand_tokens = _tokenize_brand(q)
            allow_funds = any(t in _FUND_VEHICLE_WORDS for t in brand_tokens)
            url = f"https://efts.sec.gov/LATEST/search-index?keysTyped={urllib.parse.quote(q)}"
            try:
                st, _fu, raw = fetcher("GET", url, headers, None, min(timeout, 6.0))
            except Exception:
                continue
            if st != 200:
                continue
            try:
                data = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            for hit in ((data.get("hits") or {}).get("hits") or [])[:12]:
                cid_raw = str(hit.get("_id") or "").strip()
                src = hit.get("_source") or {}
                ent = str(src.get("entity") or "").strip()
                rank_val = int(src.get("rank") or 0)
                if not cid_raw.isdigit() or not ent:
                    continue
                score = _score_sec_entity_match(ent, brand_tokens, allow_fund_vehicles=allow_funds, rank_val=rank_val)
                if score >= 70.0 and cid_raw.zfill(10) not in seen_ciks:
                    seen_ciks.add(cid_raw.zfill(10))
                    candidates.append((score, cid_raw.zfill(10), ent))
        candidates.sort(key=lambda x: -x[0])
        matched_ciks = [(c_id, ent) for _sc, c_id, ent in candidates[:2]]

    filings: list[dict[str, Any]] = []
    triggers: list[dict[str, Any]] = []
    resolved_entity = ""
    form_d_xml_fetched = 0

    for cik10, hint_name in matched_ciks:
        sub_url = f"https://data.sec.gov/submissions/CIK{cik10}.json"
        try:
            st, _fu, raw = fetcher("GET", sub_url, headers, None, min(timeout, 6.0))
        except Exception:
            continue
        if st != 200:
            continue
        try:
            sub = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            continue

        ent_name = str(sub.get("name") or hint_name or "").strip()
        cik_int = int(cik10)
        recent = (sub.get("filings") or {}).get("recent") or {}
        forms = recent.get("form") or []
        dates = recent.get("filingDate") or []
        accs = recent.get("accessionNumber") or []
        docs = recent.get("primaryDocument") or []
        items_col = recent.get("items") or []

        for idx, raw_form in enumerate(forms):
            form = str(raw_form or "").strip()
            if form not in ("D", "D/A", "8-K", "8-K/A", "S-1"):
                continue
            f_date = str(dates[idx] if idx < len(dates) else "").strip()
            acc = str(accs[idx] if idx < len(accs) else "").strip()
            pdoc = str(docs[idx] if idx < len(docs) else "").strip()
            raw_items = items_col[idx] if idx < len(items_col) else ""
            item_list = (
                [str(x).strip() for x in raw_items if str(x).strip()]
                if isinstance(raw_items, list)
                else [x.strip() for x in str(raw_items or "").split(",") if x.strip()]
            )
            ev_url = _sec_archive_url(cik_int, acc, pdoc)
            rec_entry: dict[str, Any] = {
                "form": form,
                "cik": cik10,
                "entity_name": ent_name,
                "filing_date": f_date,
                "accession_number": acc,
                "items": item_list,
                "item_descriptions": [_8K_ITEM_LABELS.get(it, it) for it in item_list],
                "evidence_url": ev_url,
            }

            if form in ("D", "D/A") and form_d_xml_fetched < 2 and acc:
                form_d_xml_fetched += 1
                xml_doc = pdoc.split("/")[-1] if "/" in pdoc else (pdoc or "primary_doc.xml")
                xml_url = _sec_archive_url(cik_int, acc, xml_doc)
                try:
                    xst, _xfu, xraw = fetcher("GET", xml_url, headers, None, min(timeout, 5.0))
                    if xst == 200 and xraw.lstrip().startswith(b"<"):
                        parsed_d = _parse_form_d_xml(xraw)
                        for k, v in parsed_d.items():
                            if v not in (None, "", []):
                                rec_entry[k] = v
                except Exception:
                    pass

            filings.append(rec_entry)

            if form in ("D", "D/A") and len([t for t in triggers if t["trigger_type"].startswith("sec_")]) < 5:
                amt = rec_entry.get("amount_sold_usd") or rec_entry.get("offering_amount_usd")
                amt_txt = f" (${amt:,})" if isinstance(amt, int) and amt > 0 else ""
                triggers.append(
                    {
                        "trigger_type": "sec_form_d_financing",
                        "headline": f"SEC Form {form} private placement{amt_txt} filed by {ent_name}",
                        "evidence_url": ev_url,
                        "detected_at": f"{f_date}T00:00:00Z" if f_date else utc_now_iso(),
                        "confidence": 96,
                    }
                )
            elif form.startswith("8-K") and len([t for t in triggers if t["trigger_type"].startswith("sec_")]) < 5:
                if "5.02" in item_list:
                    triggers.append(
                        {
                            "trigger_type": "sec_8k_executive_change",
                            "headline": f"SEC Form {form} Item 5.02 executive/director change filed by {ent_name}",
                            "evidence_url": ev_url,
                            "detected_at": f"{f_date}T00:00:00Z" if f_date else utc_now_iso(),
                            "confidence": 94,
                        }
                    )
                elif any(it in item_list for it in ("1.01", "2.01", "3.02", "1.05")):
                    key_it = next(it for it in ("1.01", "2.01", "3.02", "1.05") if it in item_list)
                    triggers.append(
                        {
                            "trigger_type": "sec_8k_material_event",
                            "headline": f"SEC Form {form} Item {key_it} ({_8K_ITEM_LABELS.get(key_it, key_it)}) by {ent_name}",
                            "evidence_url": ev_url,
                            "detected_at": f"{f_date}T00:00:00Z" if f_date else utc_now_iso(),
                            "confidence": 90,
                        }
                    )

            if len(filings) >= 10:
                break
        if filings:
            resolved_entity = ent_name
            break

    return {
        "ok": True,
        "entity_name": resolved_entity,
        "filings": filings[:10],
        "triggers": triggers[:6],
    }


def _discover_careers_ats_slugs(
    domain: str,
    *,
    timeout: float,
    fetcher: HttpFetchFn,
) -> list[tuple[str, str]]:
    """Inspect https://{domain}/careers and /jobs redirects/HTML for Greenhouse/Lever/Ashby slugs."""
    discovered: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    headers = {"User-Agent": WEB_USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}

    for path in ("/careers", "/jobs"):
        try:
            st, final_url, raw = fetcher("GET", f"https://{domain}{path}", headers, None, min(timeout, 4.0))
        except Exception:
            continue
        haystack = final_url + "\n" + raw[:200_000].decode("utf-8", errors="replace")
        for provider, pat in _ATS_LINK_PATTERNS:
            for match in pat.finditer(haystack):
                slug = match.group(1).strip().lower()
                if slug in ("v1", "v0", "boards", "postings", "posting-api", "embed", "assets"):
                    continue
                pair = (provider, slug)
                if _SLUG_RE.match(slug) and pair not in seen:
                    seen.add(pair)
                    discovered.append(pair)
        if st == 200 and discovered:
            break
    return discovered


def _classify_job_bucket(title: str, dept: str) -> str:
    combined = f"{title} {dept}".strip()
    if _RE_SECURITY.search(combined):
        return "Security"
    if _RE_SALES_GTM.search(combined):
        return "Sales"
    if _RE_EXEC.search(title):
        return "Exec"
    if _RE_ENG.search(combined) or _RE_INFRA_AI.search(combined):
        return "Eng"
    if _RE_PRODUCT_DESIGN.search(combined):
        return "Product_Design"
    if _RE_OPS_PEOPLE.search(combined):
        return "Ops_People"
    return "Other"


def _probe_greenhouse(slug: str, timeout: float, fetcher: HttpFetchFn) -> dict[str, Any] | None:
    headers = {"User-Agent": WEB_USER_AGENT, "Accept": "application/json"}
    jobs_norm: list[dict[str, Any]] = []
    board_company = ""

    st_d, _fu, raw_d = fetcher("GET", f"https://boards-api.greenhouse.io/v1/boards/{slug}/departments", headers, None, timeout)
    if st_d == 200:
        try:
            data_d = json.loads(raw_d.decode("utf-8", errors="replace"))
            seen_ids: set[Any] = set()
            for dept in data_d.get("departments") or []:
                dname = str(dept.get("name") or "").strip()
                for job in dept.get("jobs") or []:
                    jid = job.get("id")
                    if jid in seen_ids:
                        continue
                    seen_ids.add(jid)
                    if not board_company and job.get("company_name"):
                        board_company = str(job["company_name"]).strip()
                    cats = [
                        str(m.get("value") or "").strip()
                        for m in (job.get("metadata") or [])
                        if isinstance(m, dict) and m.get("value")
                    ]
                    dept_label = " / ".join(dict.fromkeys([c for c in ([dname] + cats) if c]))
                    jobs_norm.append(
                        {
                            "title": str(job.get("title") or "").strip(),
                            "department": dept_label,
                            "url": str(job.get("absolute_url") or f"https://boards.greenhouse.io/{slug}/jobs/{jid}"),
                            "published_at": _fmt_iso_utc(job.get("first_published") or job.get("updated_at")),
                            "updated_at": _fmt_iso_utc(job.get("updated_at")),
                        }
                    )
        except ValueError:
            jobs_norm = []

    if not jobs_norm:
        st_j, _fu, raw_j = fetcher("GET", f"https://boards-api.greenhouse.io/v1/boards/{slug}/jobs", headers, None, timeout)
        if st_j != 200:
            return None
        try:
            data_j = json.loads(raw_j.decode("utf-8", errors="replace"))
        except ValueError:
            return None
        for job in data_j.get("jobs") or []:
            if not board_company and job.get("company_name"):
                board_company = str(job["company_name"]).strip()
            jobs_norm.append(
                {
                    "title": str(job.get("title") or "").strip(),
                    "department": "",
                    "url": str(job.get("absolute_url") or f"https://boards.greenhouse.io/{slug}"),
                    "published_at": _fmt_iso_utc(job.get("first_published") or job.get("updated_at")),
                    "updated_at": _fmt_iso_utc(job.get("updated_at")),
                }
            )

    if not jobs_norm:
        return None
    return {
        "provider": "greenhouse",
        "slug": slug,
        "company_name": board_company,
        "board_url": f"https://boards.greenhouse.io/{slug}",
        "jobs": jobs_norm,
    }


def _probe_lever(slug: str, timeout: float, fetcher: HttpFetchFn) -> dict[str, Any] | None:
    headers = {"User-Agent": WEB_USER_AGENT, "Accept": "application/json"}
    st, _fu, raw = fetcher("GET", f"https://api.lever.co/v0/postings/{slug}?mode=json", headers, None, timeout)
    if st != 200:
        return None
    try:
        rows = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(rows, list) or not rows:
        return None
    jobs_norm: list[dict[str, Any]] = []
    for job in rows:
        if not isinstance(job, dict):
            continue
        cats = job.get("categories") or {}
        dept_label = str(cats.get("department") or cats.get("team") or "").strip()
        ts_str = _fmt_iso_utc(job.get("createdAt"))
        jobs_norm.append(
            {
                "title": str(job.get("text") or "").strip(),
                "department": dept_label,
                "url": str(job.get("hostedUrl") or f"https://jobs.lever.co/{slug}"),
                "published_at": ts_str,
                "updated_at": ts_str,
            }
        )
    return {
        "provider": "lever",
        "slug": slug,
        "company_name": "",
        "board_url": f"https://jobs.lever.co/{slug}",
        "jobs": jobs_norm,
    }


def _probe_ashby(slug: str, timeout: float, fetcher: HttpFetchFn) -> dict[str, Any] | None:
    headers = {"User-Agent": WEB_USER_AGENT, "Accept": "application/json"}
    st, _fu, raw = fetcher("GET", f"https://api.ashbyhq.com/posting-api/job-board/{slug}", headers, None, timeout)
    if st != 200:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    rows = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        return None
    jobs_norm: list[dict[str, Any]] = []
    for job in rows:
        if not isinstance(job, dict):
            continue
        dept_label = " / ".join(p for p in (str(job.get("department") or ""), str(job.get("team") or "")) if p)
        pub_str = _fmt_iso_utc(job.get("publishedAt"))
        jobs_norm.append(
            {
                "title": str(job.get("title") or "").strip(),
                "department": dept_label,
                "url": str(job.get("jobUrl") or f"https://jobs.ashbyhq.com/{slug}"),
                "published_at": pub_str,
                "updated_at": pub_str,
            }
        )
    return {
        "provider": "ashby",
        "slug": slug,
        "company_name": "",
        "board_url": f"https://jobs.ashbyhq.com/{slug}",
        "jobs": jobs_norm,
    }


def fetch_ats_hiring_signals(
    *,
    domain: str,
    company: str | None,
    ats_slug: str | None,
    timeout: float,
    fetcher: HttpFetchFn,
) -> dict[str, Any]:
    """Concurrently detect Greenhouse/Lever/Ashby ATS open roles, dept mix & buying triggers."""
    probe_fns = {"greenhouse": _probe_greenhouse, "lever": _probe_lever, "ashby": _probe_ashby}
    candidates: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    def _add_pair(prov: str, clean: str) -> None:
        if _SLUG_RE.match(clean) and (prov, clean) not in seen_pairs:
            seen_pairs.add((prov, clean))
            candidates.append((prov, clean))

    def _add_slug_all(s: str) -> None:
        clean = re.sub(r"[^a-z0-9_-]", "", (s or "").lower())
        for prov in ("greenhouse", "lever", "ashby"):
            _add_pair(prov, clean)

    if ats_slug and ats_slug.strip():
        _add_slug_all(ats_slug.strip())
    else:
        stem = domain.split(".", 1)[0].lower()
        _add_slug_all(stem)
        if "-" in stem:
            _add_slug_all(stem.replace("-", ""))
        if company and company.strip():
            comp_slug = re.sub(r"[^a-z0-9]+", "", company.strip().lower())
            if comp_slug and comp_slug != stem:
                _add_slug_all(comp_slug)

    board: dict[str, Any] | None = None
    with ThreadPoolExecutor(max_workers=8) as pool:
        f_disc = None if (ats_slug and ats_slug.strip()) else pool.submit(
            _discover_careers_ats_slugs, domain, timeout=min(timeout, 4.0), fetcher=fetcher
        )
        futs = [(prov, sl, pool.submit(probe_fns[prov], sl, min(timeout, 9.0), fetcher)) for prov, sl in candidates[:9]]
        for _prov, _sl, fut in futs:
            try:
                res = fut.result(timeout=min(timeout, 10.0))
            except Exception:
                res = None
            if res and res.get("jobs"):
                board = res
                break

        if not board and f_disc is not None:
            try:
                discovered = f_disc.result(timeout=min(timeout, 4.5))
            except Exception:
                discovered = []
            extra = [(p, s) for p, s in discovered if (p, s) not in seen_pairs]
            if extra:
                ext_futs = [(p, s, pool.submit(probe_fns[p], s, min(timeout, 9.0), fetcher)) for p, s in extra[:4]]
                for _p, _s, fut in ext_futs:
                    try:
                        res = fut.result(timeout=min(timeout, 10.0))
                    except Exception:
                        res = None
                    if res and res.get("jobs"):
                        board = res
                        break

    if not board:
        return {
            "ats_provider": None,
            "ats_slug": None,
            "ats_open_roles": 0,
            "department_breakdown": {},
            "hiring_velocity": {"roles_last_7d": 0, "roles_last_30d": 0, "roles_last_90d": 0},
            "company_name": "",
            "triggers": [],
        }

    jobs = board["jobs"]
    now_dt = datetime.now(timezone.utc)
    d7 = now_dt - timedelta(days=7)
    d30 = now_dt - timedelta(days=30)
    d90 = now_dt - timedelta(days=90)
    v7 = v30 = v90 = 0

    dept_counts: dict[str, int] = {
        "Eng": 0,
        "Sales": 0,
        "Security": 0,
        "Exec": 0,
        "Product_Design": 0,
        "Ops_People": 0,
        "Other": 0,
    }
    sec_roles: list[dict[str, Any]] = []
    gtm_roles: list[dict[str, Any]] = []
    infra_roles: list[dict[str, Any]] = []
    exec_roles: list[dict[str, Any]] = []

    for job in jobs:
        title = job["title"]
        dept = job["department"]
        bucket = _classify_job_bucket(title, dept)
        dept_counts[bucket] = dept_counts.get(bucket, 0) + 1
        dt = _parse_iso_dt(job.get("updated_at") or job.get("published_at"))
        if dt is not None:
            if dt >= d7:
                v7 += 1
            if dt >= d30:
                v30 += 1
            if dt >= d90:
                v90 += 1

        combined = f"{title} {dept}"
        if _RE_SECURITY.search(combined):
            sec_roles.append(job)
        if _RE_SALES_GTM.search(combined):
            gtm_roles.append(job)
        if _RE_INFRA_AI.search(combined):
            infra_roles.append(job)
        if _RE_EXEC.search(title):
            exec_roles.append(job)

    clean_depts = {k: v for k, v in dept_counts.items() if v > 0}
    triggers: list[dict[str, Any]] = []
    prov_title = board["provider"].capitalize()

    if sec_roles:
        top = sec_roles[0]
        triggers.append(
            {
                "trigger_type": "ats_security_compliance_hiring",
                "headline": f"Hiring {len(sec_roles)} security/compliance role(s) on {prov_title}: {top['title']}",
                "evidence_url": top["url"],
                "detected_at": top.get("updated_at") or top.get("published_at") or utc_now_iso(),
                "confidence": 92,
            }
        )
    if exec_roles:
        top = exec_roles[0]
        triggers.append(
            {
                "trigger_type": "ats_exec_leadership_hiring",
                "headline": f"Hiring {len(exec_roles)} executive/director leader(s) on {prov_title}: {top['title']}",
                "evidence_url": top["url"],
                "detected_at": top.get("updated_at") or top.get("published_at") or utc_now_iso(),
                "confidence": 90,
            }
        )
    if gtm_roles:
        top = gtm_roles[0]
        triggers.append(
            {
                "trigger_type": "ats_gtm_revenue_hiring",
                "headline": f"Hiring {len(gtm_roles)} GTM/sales role(s) on {prov_title}: {top['title']}",
                "evidence_url": top["url"],
                "detected_at": top.get("updated_at") or top.get("published_at") or utc_now_iso(),
                "confidence": 88,
            }
        )
    if infra_roles:
        top = infra_roles[0]
        triggers.append(
            {
                "trigger_type": "ats_infra_ai_hiring",
                "headline": f"Hiring {len(infra_roles)} infra/AI platform role(s) on {prov_title}: {top['title']}",
                "evidence_url": top["url"],
                "detected_at": top.get("updated_at") or top.get("published_at") or utc_now_iso(),
                "confidence": 85,
            }
        )

    triggers.append(
        {
            "trigger_type": "ats_hiring_velocity",
            "headline": (
                f"{len(jobs)} live open roles on {prov_title} ({board['slug']}): "
                + ", ".join(f"{k}={v}" for k, v in clean_depts.items())
            ),
            "evidence_url": jobs[0]["url"] if jobs else board["board_url"],
            "detected_at": jobs[0].get("updated_at") or utc_now_iso(),
            "confidence": 86,
        }
    )

    return {
        "ats_provider": board["provider"],
        "ats_slug": board["slug"],
        "ats_open_roles": len(jobs),
        "department_breakdown": clean_depts,
        "hiring_velocity": {"roles_last_7d": v7, "roles_last_30d": v30, "roles_last_90d": v90},
        "company_name": board.get("company_name") or "",
        "triggers": triggers,
    }


def _hn_hit_matches_target(hit: dict[str, Any], domain: str, brand_tokens: list[str]) -> bool:
    story_url = str(hit.get("url") or "").strip()
    title = str(hit.get("title") or "").strip()
    points = int(hit.get("points") or 0)
    if story_url:
        parsed = urllib.parse.urlsplit(story_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        path = (parsed.path or "").lower()
        # Reject third-party UGC spam links like open.spotify.com/episode/... unless title matches brand
        is_ugc_audio = host.startswith("open.") and ("/episode/" in path or "/show/" in path or "/track/" in path)
        if not is_ugc_audio and (host == domain or host.endswith("." + domain)):
            if points >= 2 or host == domain or host == f"www.{domain}" or host.startswith(("docs.", "blog.", "engineering.", "news.", "developer.")):
                return True
    title_tokens = set(_tokenize_brand(title))
    if domain in title.lower():
        return True
    return bool(brand_tokens) and all(bt in title_tokens for bt in brand_tokens)


def _classify_hn_signal(title: str, points: int) -> tuple[str, int]:
    if _RE_HN_FUNDING.search(title):
        return "hn_funding_signal", 88
    if _RE_HN_SECURITY.search(title):
        return "hn_security_signal", 85
    if _RE_HN_HIRING.search(title):
        return "hn_hiring_signal", 82
    if _RE_HN_LAUNCH.search(title) or points >= 50:
        return "hn_launch_breakout", 80
    return "hn_recent_story", 72


def fetch_hn_algolia_signals(
    *,
    domain: str,
    company: str | None,
    timeout: float,
    fetcher: HttpFetchFn,
) -> dict[str, Any]:
    """Query `hn.algolia.com/api/v1/search_by_date` for recent stories & buying triggers."""
    headers = {"User-Agent": WEB_USER_AGENT, "Accept": "application/json"}
    stem = domain.split(".", 1)[0]
    brand_tokens = _tokenize_brand(company or stem)
    query_terms = [f'"{domain}"']
    if company and company.strip() and company.strip().lower() != domain.lower():
        query_terms.append(f'"{company.strip()}"')

    seen_ids: set[str] = set()
    signals: list[dict[str, Any]] = []
    triggers: list[dict[str, Any]] = []

    for q in query_terms:
        url = (
            "https://hn.algolia.com/api/v1/search_by_date"
            f"?query={urllib.parse.quote(q)}&tags=story&hitsPerPage=12"
        )
        try:
            st, _fu, raw = fetcher("GET", url, headers, None, min(timeout, 6.0))
        except Exception:
            continue
        if st != 200:
            continue
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        for hit in data.get("hits") or []:
            oid = str(hit.get("objectID") or "").strip()
            if not oid or oid in seen_ids:
                continue
            if not _hn_hit_matches_target(hit, domain, brand_tokens):
                continue
            seen_ids.add(oid)
            title = str(hit.get("title") or "").strip()
            if not title:
                continue
            pts = int(hit.get("points") or 0)
            comments = int(hit.get("num_comments") or 0)
            created_at = _fmt_iso_utc(hit.get("created_at") or hit.get("created_at_i"))
            hn_url = f"https://news.ycombinator.com/item?id={oid}"
            sig_type, conf = _classify_hn_signal(title, pts)

            signals.append(
                {
                    "object_id": oid,
                    "title": title,
                    "story_url": str(hit.get("url") or hn_url),
                    "evidence_url": hn_url,
                    "points": pts,
                    "num_comments": comments,
                    "created_at": created_at,
                    "signal_type": sig_type,
                }
            )
            if len(triggers) < 4:
                triggers.append(
                    {
                        "trigger_type": sig_type,
                        "headline": f"HN ({pts} pts, {comments} comments): {title}",
                        "evidence_url": hn_url,
                        "detected_at": created_at or utc_now_iso(),
                        "confidence": conf,
                    }
                )
        if len(signals) >= 5:
            break

    return {"hn_signals": signals[:10], "triggers": triggers}


def request_rfc3161_timestamp(
    digest_hex: str,
    *,
    timeout: float = 8.0,
    fetcher: HttpFetchFn | None = None,
) -> dict[str, Any]:
    """Pure-Python ASN.1 DER RFC 3161 request via DigiCert -> Sectigo -> FreeTSA."""
    if not re.match(r"^[0-9a-f]{64}$", digest_hex):
        return {"ok": False, "provider": "none", "digest_sha256": digest_hex, "errors": ["invalid_sha256"]}
    tsq_der = _TSQ_PREFIX + bytes.fromhex(digest_hex) + _TSQ_SUFFIX
    tx = fetcher or (lambda m, u, h, b, t: _default_http_fetch(m, u, h, b, t))
    headers = {"Content-Type": "application/timestamp-query", "User-Agent": SEC_USER_AGENT}
    errors: list[str] = []

    for provider, endpoint in _TSA_ENDPOINTS:
        try:
            st, _fu, tsr_bytes = tx("POST", endpoint, headers, tsq_der, min(timeout, 8.0))
        except Exception as exc:
            errors.append(f"{provider}:{type(exc).__name__}")
            continue
        # Verify HTTP 200, non-trivial DER size, and PKIStatusInfo == 0 (granted: 30 03 02 01 00)
        pki_granted = b"\x30\x03\x02\x01\x00" in tsr_bytes[:32]
        if st == 200 and len(tsr_bytes) > 128 and pki_granted:
            return {
                "ok": True,
                "provider": provider,
                "endpoint": endpoint,
                "rfc3161_http_status": st,
                "pki_status_granted": True,
                "digest_sha256": digest_hex,
                "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
                "tsr_bytes_len": len(tsr_bytes),
                "tsr_b64": base64.b64encode(tsr_bytes).decode("ascii"),
            }
        errors.append(f"{provider}:http_{st}_len_{len(tsr_bytes)}_granted_{pki_granted}")

    return {"ok": False, "provider": "none", "digest_sha256": digest_hex, "errors": errors}


def _archive_cache_lookup(db_path: Path, cache_key: str) -> dict[str, Any] | None:
    if not db_path.is_file():
        return None
    now = time.time()
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        row = conn.execute(
            "SELECT expires_at, payload_json FROM sec_ats_archive_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        expires_at, payload_json = float(row[0]), str(row[1])
        if expires_at < now:
            conn.execute("DELETE FROM sec_ats_archive_cache WHERE cache_key = ?", (cache_key,))
            conn.commit()
            return None
        conn.execute(
            "UPDATE sec_ats_archive_cache SET hits = hits + 1, last_hit_at = ? WHERE cache_key = ?",
            (now, cache_key),
        )
        conn.commit()
        return json.loads(payload_json)
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _archive_cache_store(db_path: Path, cache_key: str, domain: str, ttl_sec: int, payload: dict[str, Any]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > 220_000:
        return
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sec_ats_archive_cache (
                cache_key TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                expires_at REAL NOT NULL,
                payload_json TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                last_hit_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO sec_ats_archive_cache
                (cache_key, domain, expires_at, payload_json, hits, created_at, last_hit_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            """,
            (cache_key, domain, now + ttl_sec, raw, now, now),
        )
        conn.commit()
    finally:
        conn.close()


def _make_cache_key(domain: str, company: str, cik: str, ats_slug: str, include_tsa: bool) -> str:
    canonical = json.dumps(
        {
            "domain": domain,
            "company": company.strip().lower(),
            "cik": cik.strip().lstrip("0").lower(),
            "ats_slug": ats_slug.strip().lower(),
            "include_tsa": bool(include_tsa),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _fail_closed(domain_raw: Any, error: str, detail: str, started_t0: float) -> dict[str, Any]:
    return {
        "ok": False,
        "outcome": "fail",
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "domain": str(domain_raw or "").strip(),
        "company": None,
        "ats_provider": None,
        "ats_slug": None,
        "triggers": [],
        "ats_open_roles": 0,
        "edgar_filings": [],
        "hn_signals": [],
        "cache_hit": False,
        "archive_cache_discount_pct": 0,
        "witness_sha256": None,
        "rfc3161_tsa": None,
        "paid_micros": 0,
        "billing": {
            "list_price_micros": LIST_PRICE_MICROS,
            "paid_micros": 0,
            "discount_pct": 0,
            "cache_hit": False,
            "waived": True,
            "cogs_micros": 0,
        },
        "error": error,
        "detail": detail,
        "elapsed_ms": round((time.monotonic() - started_t0) * 1000.0, 2),
    }


def _apply_billing_mode(payload: dict[str, Any], *, cache_hit: bool, elapsed_ms: float) -> dict[str, Any]:
    out = dict(payload)
    if cache_hit:
        paid = (LIST_PRICE_MICROS * (100 - ARCHIVE_CACHE_DISCOUNT_PCT)) // 100
        discount = ARCHIVE_CACHE_DISCOUNT_PCT
    else:
        paid = LIST_PRICE_MICROS
        discount = 0
    out["cache_hit"] = cache_hit
    out["archive_cache_discount_pct"] = discount
    out["paid_micros"] = paid
    out["billing"] = {
        "list_price_micros": LIST_PRICE_MICROS,
        "paid_micros": paid,
        "discount_pct": discount,
        "cache_hit": cache_hit,
        "waived": False,
        "cogs_micros": 0,
    }
    out["elapsed_ms"] = round(elapsed_ms, 2)
    return out


def probe_company_triggers(
    inputs: dict[str, Any],
    *,
    dns_resolver: DnsResolveFn | None = None,
    fetcher: HttpFetchFn | None = None,
    tsa_fetcher: HttpFetchFn | None = None,
    cache_db_path: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    req = dict(inputs or {})

    try:
        canonical_domain, _raw_host, _ips = normalize_and_validate_domain(
            req.get("domain"),
            dns_resolver=dns_resolver,
        )
    except ValueError as exc:
        return _fail_closed(req.get("domain"), "INVALID_OR_BLOCKED_DOMAIN", str(exc), t0)

    company_in = str(req.get("company") or "").strip()
    cik_in = str(req.get("cik") or "").strip()
    ats_slug_in = str(req.get("ats_slug") or "").strip().lower()
    if cik_in and not _CIK_RE.match(cik_in):
        return _fail_closed(canonical_domain, "INVALID_CIK", "cik must be 1..10 digits", t0)
    if ats_slug_in and not _SLUG_RE.match(ats_slug_in):
        return _fail_closed(canonical_domain, "INVALID_ATS_SLUG", "ats_slug contains invalid characters", t0)

    include_tsa = bool(req.get("include_tsa", True))
    bypass_cache = bool(req.get("bypass_cache", False))
    raw_ttl = req.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC)
    try:
        ttl_sec = max(MIN_CACHE_TTL_SEC, min(int(raw_ttl), MAX_CACHE_TTL_SEC))
    except (TypeError, ValueError):
        ttl_sec = DEFAULT_CACHE_TTL_SEC

    try:
        timeout = max(3.0, min(float(req.get("timeout_sec", 10.0)), 18.0))
    except (TypeError, ValueError):
        timeout = 10.0

    db_path = cache_db_path or _default_archive_cache_path()
    cache_key = _make_cache_key(canonical_domain, company_in, cik_in, ats_slug_in, include_tsa)
    if not bypass_cache:
        cached = _archive_cache_lookup(db_path, cache_key)
        if isinstance(cached, dict) and cached.get("ok") and cached.get("witness_sha256"):
            return _apply_billing_mode(cached, cache_hit=True, elapsed_ms=(time.monotonic() - t0) * 1000.0)

    tx: HttpFetchFn = fetcher or (lambda m, u, h, b, t: _default_http_fetch(m, u, h, b, t, dns_resolver=dns_resolver))

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_sec = pool.submit(
            fetch_sec_edgar_signals,
            domain=canonical_domain,
            company=company_in or None,
            cik=cik_in or None,
            timeout=timeout,
            fetcher=tx,
        )
        f_ats = pool.submit(
            fetch_ats_hiring_signals,
            domain=canonical_domain,
            company=company_in or None,
            ats_slug=ats_slug_in or None,
            timeout=timeout,
            fetcher=tx,
        )
        f_hn = pool.submit(
            fetch_hn_algolia_signals,
            domain=canonical_domain,
            company=company_in or None,
            timeout=timeout,
            fetcher=tx,
        )
        sec_res = f_sec.result()
        ats_res = f_ats.result()
        hn_res = f_hn.result()

    all_triggers = list(sec_res.get("triggers") or []) + list(ats_res.get("triggers") or []) + list(hn_res.get("triggers") or [])
    all_triggers.sort(key=lambda x: (int(x.get("confidence") or 0), str(x.get("detected_at") or "")), reverse=True)
    all_triggers = all_triggers[:16]

    edgar_filings = list(sec_res.get("filings") or [])
    hn_signals = list(hn_res.get("hn_signals") or [])
    ats_open_roles = int(ats_res.get("ats_open_roles") or 0)

    if not all_triggers and ats_open_roles == 0 and not edgar_filings and not hn_signals:
        return _fail_closed(
            canonical_domain,
            "NO_VERIFIABLE_SIGNALS",
            "No live SEC EDGAR filings, public ATS openings, or Hacker News signals found; $0 charged",
            t0,
        )

    company_name = (
        company_in
        or str(sec_res.get("entity_name") or "").strip()
        or str(ats_res.get("company_name") or "").strip()
        or canonical_domain.split(".", 1)[0].capitalize()
    )

    core_evidence = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": True,
        "domain": canonical_domain,
        "company": company_name,
        "ats_provider": ats_res.get("ats_provider"),
        "ats_slug": ats_res.get("ats_slug"),
        "triggers": all_triggers,
        "ats_open_roles": ats_open_roles,
        "department_breakdown": ats_res.get("department_breakdown") or {},
        "hiring_velocity": ats_res.get("hiring_velocity") or {},
        "edgar_filings": edgar_filings,
        "hn_signals": hn_signals,
    }
    witness_sha256 = hashlib.sha256(
        json.dumps(core_evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    tsa_receipt: dict[str, Any]
    if include_tsa:
        tsa_receipt = request_rfc3161_timestamp(witness_sha256, timeout=8.0, fetcher=tsa_fetcher or tx)
    else:
        tsa_receipt = {"ok": False, "provider": "skipped", "digest_sha256": witness_sha256}

    core_evidence["witness_sha256"] = witness_sha256
    core_evidence["rfc3161_tsa"] = tsa_receipt
    core_evidence["observed_at_utc"] = utc_now_iso()

    try:
        _archive_cache_store(db_path, cache_key, canonical_domain, ttl_sec, core_evidence)
    except OSError:
        pass
    except sqlite3.Error:
        pass

    return _apply_billing_mode(core_evidence, cache_hit=False, elapsed_ms=(time.monotonic() - t0) * 1000.0)


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    return probe_company_triggers(dict(inputs or {}))
