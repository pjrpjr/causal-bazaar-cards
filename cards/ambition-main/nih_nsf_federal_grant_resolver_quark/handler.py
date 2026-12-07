"""PD-018 Sovereign Quark Causal Hand: Live Official NIH RePORTER v2 & NSF Awards Federal Grant Resolver.

Card ID: nih_nsf_federal_grant_resolver_quark
Hand ID: h_pd018_nih_nsf_grant_v1
Layer:   L1_meta_routed (curated) | Scale: quark | Mother: ambition-main
Demand:  PD-018 (reverse-ordered by academic-sota-falsifier-viral-engine)

Pure Python 3.12+ standard library. Zero third-party dependencies.
Live $0-upstream official US government APIs:
  1. NIH RePORTER v2 Projects Search (`POST https://api.reporter.nih.gov/v2/projects/search`)
  2. NIH RePORTER v2 Linked Publications (`POST https://api.reporter.nih.gov/v2/publications/search`) -> exact PMIDs
  3. NSF Awards Official REST API (`GET https://api.nsf.gov/services/v1/awards.json`)
  4. Persistent 7-day SQLite WAL ArchiveCache (100% cold $0.01 / 10% warm $0.001) + strict
     Verified-Only Billing ($0 fail-closed on invalid/empty input or zero matched grants).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

CARD_ID = "nih_nsf_federal_grant_resolver_quark"
HAND_ID = "h_pd018_nih_nsf_grant_v1"
LIST_PRICE_MICROS = 10_000
CACHE_HIT_PRICE_MICROS = 1_000
DEFAULT_TTL_SEC = 7 * 86_400
USER_AGENT = "CausalBazaarGrantQuark/1.0 (+https://bazaar.fastmesh.dev; ops@fastmesh.dev)"

NIH_PROJECTS_URL = "https://api.reporter.nih.gov/v2/projects/search"
NIH_PUBS_URL = "https://api.reporter.nih.gov/v2/publications/search"
NSF_AWARDS_URL = "https://api.nsf.gov/services/v1/awards.json"

DEFAULT_DB_PATH = Path(
    os.environ.get(
        "PD018_ARCHIVE_CACHE_DB",
        "/root/ainaive-work/bazaar-hand-runner/state/pd018_nih_nsf_grant_cache.sqlite3",
    )
)
_DB_LOCK = threading.Lock()
_BAD_CHARS = ("\x00", "\n", "\r", "$", ";", "|", "`", "<", ">")
_VALID_AGENCIES = ("nih", "nsf", "both")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS archive_cache (
            cache_key TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            cached_at_utc TEXT NOT NULL,
            expires_at_epoch REAL NOT NULL
        )
        """
    )
    return conn


def _cache_get(db_path: Path, key: str) -> Optional[Tuple[Dict[str, Any], str]]:
    now = time.time()
    try:
        with _DB_LOCK:
            conn = _init_db(db_path)
            try:
                row = conn.execute(
                    "SELECT payload_json, cached_at_utc, expires_at_epoch FROM archive_cache WHERE cache_key=?",
                    (key,),
                ).fetchone()
                if not row or float(row[2]) <= now:
                    return None
                return json.loads(row[0]), str(row[1])
            finally:
                conn.close()
    except Exception:
        return None


def _cache_put(db_path: Path, key: str, payload: Dict[str, Any], ttl_sec: int) -> None:
    exp = time.time() + max(60, int(ttl_sec))
    now_iso = _utc_now()
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    try:
        with _DB_LOCK:
            conn = _init_db(db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO archive_cache (cache_key, payload_json, cached_at_utc, expires_at_epoch)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        payload_json=excluded.payload_json,
                        cached_at_utc=excluded.cached_at_utc,
                        expires_at_epoch=excluded.expires_at_epoch
                    """,
                    (key, blob, now_iso, exp),
                )
                conn.commit()
            finally:
                conn.close()
    except Exception:
        pass


def _http_call(
    url: str,
    *,
    method: str = "GET",
    json_body: Optional[Dict[str, Any]] = None,
    timeout: float = 12.0,
) -> Dict[str, Any]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
    }
    data: Optional[bytes] = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read()
        enc = (resp.headers.get("Content-Encoding") or "").lower()
        if "gzip" in enc or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return json.loads(raw.decode("utf-8"))


def _clean_str(val: Any, max_len: int = 120) -> Tuple[str, Optional[str]]:
    if val is None:
        return "", None
    if not isinstance(val, str):
        return "", "INVALID_STRING_FIELD"
    s = val.strip()
    if len(s) > max_len:
        return "", "FIELD_TOO_LONG"
    if any(ch in s for ch in _BAD_CHARS):
        return "", "INVALID_CHARS"
    return s, None


def _norm_date(raw: Any) -> Optional[str]:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if "T" in s:
        return s.split("T", 1)[0]
    m = re.match(r"^(\d{2})/(\d{2})/(\d{4})$", s)
    if m:
        return f"{m.group(3)}-{m.group(1)}-{m.group(2)}"
    return s[:10]


def _query_nih(
    *,
    grant_id: str,
    pi_name: str,
    org_name: str,
    keyword: str,
    min_award_usd: Optional[int],
    limit: int,
    fiscal_years: Optional[List[int]],
    http_fn: Callable[..., Dict[str, Any]],
) -> List[Dict[str, Any]]:
    criteria: Dict[str, Any] = {}
    if grant_id:
        criteria["project_nums"] = [grant_id]
    if pi_name:
        criteria["pi_names"] = [{"any_name": pi_name}]
    if org_name:
        criteria["org_names"] = [org_name]
    if keyword:
        criteria["advanced_text_search"] = {
            "operator": "and",
            "search_field": "projecttitle,terms",
            "search_text": keyword,
        }
    if min_award_usd is not None and min_award_usd > 0:
        criteria["award_amount_range"] = {"min_amount": int(min_award_usd)}
    if fiscal_years:
        criteria["fiscal_years"] = [int(y) for y in fiscal_years]
    elif not grant_id:
        criteria["fiscal_years"] = [2024, 2025, 2026]

    payload = {
        "criteria": criteria,
        "offset": 0,
        "limit": max(1, min(limit, 25)),
        "sort_field": "award_amount",
        "sort_order": "desc",
    }
    resp = http_fn(NIH_PROJECTS_URL, method="POST", json_body=payload, timeout=14.0)
    results = list(resp.get("results") or [])
    if not results:
        return []

    core_nums = sorted(
        {str(r.get("core_project_num") or "").strip() for r in results if r.get("core_project_num")}
    )
    pmids_by_core: Dict[str, List[str]] = {}
    if core_nums:
        try:
            pub_resp = http_fn(
                NIH_PUBS_URL,
                method="POST",
                json_body={"criteria": {"core_project_nums": core_nums[:15]}, "offset": 0, "limit": 100},
                timeout=10.0,
            )
            for pub in list(pub_resp.get("results") or []):
                cn = str(pub.get("coreproject") or pub.get("core_project_num") or "").strip()
                pmid = pub.get("pmid")
                if cn and pmid is not None:
                    lst = pmids_by_core.setdefault(cn, [])
                    sp = str(pmid)
                    if sp not in lst and len(lst) < 20:
                        lst.append(sp)
        except Exception:
            pass

    awards: List[Dict[str, Any]] = []
    for r in results:
        amt_raw = r.get("award_amount")
        if amt_raw is None:
            continue
        try:
            amt = int(round(float(amt_raw)))
        except (TypeError, ValueError):
            continue
        if min_award_usd is not None and amt < min_award_usd:
            continue
        core = str(r.get("core_project_num") or "").strip()
        pnum = str(r.get("project_num") or core).strip()
        pis: List[str] = []
        for pi in (r.get("principal_investigators") or []):
            full = re.sub(r"\s+", " ", str(pi.get("full_name") or "").strip())
            if full and full not in pis:
                pis.append(full)
        org = str((r.get("organization") or {}).get("org_name") or "").strip()
        ic = str((r.get("agency_ic_admin") or {}).get("abbreviation") or r.get("agency_code") or "NIH").strip()
        appl_id = r.get("appl_id")
        ev_url = (
            f"https://reporter.nih.gov/project-details/{appl_id}"
            if appl_id
            else f"https://reporter.nih.gov/search/results?q={urllib.parse.quote(pnum)}"
        )
        awards.append(
            {
                "agency": "NIH",
                "grant_id": pnum,
                "core_project_num": core,
                "project_title": str(r.get("project_title") or "").strip(),
                "org_name": org,
                "pi_names": pis,
                "award_amount_usd": amt,
                "start_date": _norm_date(r.get("project_start_date") or r.get("budget_start")),
                "end_date": _norm_date(r.get("project_end_date") or r.get("budget_end")),
                "fiscal_year": r.get("fiscal_year"),
                "funding_ic_or_program": ic,
                "pmids": pmids_by_core.get(core, []),
                "evidence_url": ev_url,
            }
        )
    return awards


def _query_nsf(
    *,
    grant_id: str,
    pi_name: str,
    org_name: str,
    keyword: str,
    min_award_usd: Optional[int],
    limit: int,
    http_fn: Callable[..., Dict[str, Any]],
) -> List[Dict[str, Any]]:
    params: Dict[str, Any] = {
        "rpp": str(max(10, min(limit * 4, 25))),
        "printFields": "id,title,awardeeName,pdPIName,piFirstName,piLastName,coPDPI,fundsObligatedAmt,estimatedTotalAmt,startDate,expDate,fundProgramName",
    }
    if grant_id:
        # NSF award IDs are typically 7-digit numeric strings
        clean_id = re.sub(r"^NSF[-\s]*", "", grant_id, flags=re.IGNORECASE).strip()
        if not clean_id.isdigit():
            return []
        params["id"] = clean_id
    if pi_name:
        params["pdPIName"] = pi_name
    if org_name:
        params["awardeeName"] = org_name
    if keyword:
        params["keyword"] = keyword
    elif not grant_id and not pi_name and not org_name:
        params["keyword"] = "research"

    if min_award_usd is not None and min_award_usd > 0:
        params["estimatedTotalAmtFrom"] = str(int(min_award_usd))

    url = f"{NSF_AWARDS_URL}?{urllib.parse.urlencode(params)}"
    resp = http_fn(url, method="GET", timeout=14.0)
    rows = list(((resp.get("response") or {}).get("award")) or [])
    awards: List[Dict[str, Any]] = []
    for r in rows:
        amt_str = r.get("estimatedTotalAmt") or r.get("fundsObligatedAmt")
        if amt_str is None:
            continue
        try:
            amt = int(round(float(str(amt_str).replace(",", ""))))
        except (TypeError, ValueError):
            continue
        if min_award_usd is not None and amt < min_award_usd:
            continue
        aid = str(r.get("id") or "").strip()
        pis: List[str] = []
        primary_pi = str(r.get("pdPIName") or f"{r.get('piFirstName') or ''} {r.get('piLastName') or ''}").strip()
        if primary_pi:
            pis.append(re.sub(r"\s+", " ", primary_pi))
        for cp in (r.get("coPDPI") or []):
            name_part = str(cp).split("@")[0].strip()
            # Strip trailing email local-part if present
            if "@" in str(cp):
                tokens = str(cp).split()
                name_part = " ".join(t for t in tokens if "@" not in t).strip()
            if name_part and name_part not in pis:
                pis.append(name_part)
        awards.append(
            {
                "agency": "NSF",
                "grant_id": aid,
                "core_project_num": aid,
                "project_title": str(r.get("title") or "").strip(),
                "org_name": str(r.get("awardeeName") or "").strip(),
                "pi_names": pis[:6],
                "award_amount_usd": amt,
                "start_date": _norm_date(r.get("startDate")),
                "end_date": _norm_date(r.get("expDate")),
                "fiscal_year": None,
                "funding_ic_or_program": str(r.get("fundProgramName") or "NSF").strip(),
                "pmids": [],
                "evidence_url": f"https://www.nsf.gov/awardsearch/showAward?AWD_ID={urllib.parse.quote(aid)}",
            }
        )
    awards.sort(key=lambda x: x["award_amount_usd"], reverse=True)
    return awards[:limit]


def handle(
    inputs: Mapping[str, Any],
    ctx: Optional[Mapping[str, Any]] = None,
    *,
    db_path: Optional[Path] = None,
    http_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    in_map = dict(inputs or {})
    grant_id, e1 = _clean_str(in_map.get("grant_id"), 64)
    pi_name, e2 = _clean_str(in_map.get("pi_name"), 100)
    org_name, e3 = _clean_str(in_map.get("org_name") or in_map.get("institution"), 120)
    keyword, e4 = _clean_str(in_map.get("keyword"), 120)
    for err in (e1, e2, e3, e4):
        if err:
            return {
                "ok": False,
                "outcome": "fail",
                "card_id": CARD_ID,
                "error": err,
                "detail": "Invalid characters or length in grant query fields; $0 charged.",
                "paid_micros": 0,
            }

    agency = str(in_map.get("agency") or "both").strip().lower()
    if agency not in _VALID_AGENCIES:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "error": "INVALID_AGENCY",
            "detail": "agency must be one of 'nih', 'nsf', or 'both'; $0 charged.",
            "paid_micros": 0,
        }

    min_award_raw = in_map.get("min_award_usd")
    min_award_usd: Optional[int] = None
    if min_award_raw is not None and min_award_raw != "":
        try:
            min_award_usd = int(min_award_raw)
            if min_award_usd < 0:
                raise ValueError("negative")
        except (TypeError, ValueError):
            return {
                "ok": False,
                "outcome": "fail",
                "card_id": CARD_ID,
                "error": "INVALID_MIN_AWARD_USD",
                "detail": "min_award_usd must be a non-negative integer; $0 charged.",
                "paid_micros": 0,
            }

    try:
        limit = int(in_map.get("limit") or 5)
    except (TypeError, ValueError):
        limit = 5
    limit = max(1, min(limit, 25))

    fiscal_years: Optional[List[int]] = None
    if isinstance(in_map.get("fiscal_years"), list) and in_map["fiscal_years"]:
        try:
            fiscal_years = [int(y) for y in in_map["fiscal_years"] if 1985 <= int(y) <= 2035]
        except (TypeError, ValueError):
            fiscal_years = None

    if not any((grant_id, pi_name, org_name, keyword, (min_award_usd is not None and min_award_usd > 0))):
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "error": "EMPTY_QUERY",
            "detail": "Provide at least one of grant_id, pi_name, org_name, keyword, or min_award_usd > 0; $0 charged.",
            "paid_micros": 0,
        }

    bypass_cache = bool(in_map.get("bypass_cache") or in_map.get("force_live"))
    eff_db = db_path or DEFAULT_DB_PATH
    caller = http_fn or _http_call
    query_sig = {
        "grant_id": grant_id,
        "pi_name": pi_name,
        "org_name": org_name,
        "keyword": keyword,
        "min_award_usd": min_award_usd,
        "agency": agency,
        "limit": limit,
        "fiscal_years": fiscal_years,
    }
    cache_key = "pd018:v1:" + _canonical_sha256(query_sig)

    if not bypass_cache:
        hit = _cache_get(eff_db, cache_key)
        if hit:
            payload, cached_at = hit
            out = dict(payload)
            out["cache_hit"] = True
            out["archive_cache_discount_pct"] = 90
            out["cached_at_utc"] = cached_at
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            return out

    awards: List[Dict[str, Any]] = []
    errors: List[str] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = {}
        if agency in ("nih", "both"):
            futs["nih"] = pool.submit(
                _query_nih,
                grant_id=grant_id,
                pi_name=pi_name,
                org_name=org_name,
                keyword=keyword,
                min_award_usd=min_award_usd,
                limit=limit,
                fiscal_years=fiscal_years,
                http_fn=caller,
            )
        if agency in ("nsf", "both"):
            futs["nsf"] = pool.submit(
                _query_nsf,
                grant_id=grant_id,
                pi_name=pi_name,
                org_name=org_name,
                keyword=keyword,
                min_award_usd=min_award_usd,
                limit=limit,
                http_fn=caller,
            )
        for name, fut in futs.items():
            try:
                awards.extend(fut.result(timeout=18.0))
            except Exception as exc:
                errors.append(f"{name}:{exc}")

    if not awards:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "error": "NO_GRANTS_FOUND" if not errors else "UPSTREAM_QUERY_FAILED",
            "detail": f"No verified NIH/NSF federal grants matched query ({'; '.join(errors) or '0 matches'}); fail-closed $0 charged.",
            "paid_micros": 0,
        }

    awards.sort(key=lambda x: x["award_amount_usd"], reverse=True)
    awards = awards[:limit]
    total_usd = sum(int(a["award_amount_usd"]) for a in awards)

    core_payload: Dict[str, Any] = {
        "ok": True,
        "card_id": CARD_ID,
        "agency": agency,
        "query": query_sig,
        "awards_count": len(awards),
        "total_award_amount_usd": total_usd,
        "awards": awards,
        "upstream_warnings": errors,
        "measured_at_utc": _utc_now(),
    }
    core_payload["capture_sha256"] = _canonical_sha256(core_payload)

    _cache_put(eff_db, cache_key, core_payload, DEFAULT_TTL_SEC)

    out = dict(core_payload)
    out["cache_hit"] = False
    out["archive_cache_discount_pct"] = 0
    out["paid_micros"] = LIST_PRICE_MICROS
    return out
