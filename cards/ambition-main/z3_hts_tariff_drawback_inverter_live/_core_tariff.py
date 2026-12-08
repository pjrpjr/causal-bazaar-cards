"""Pure Python 3.12+ stdlib uncastrated statutory tariff, 19 U.S.C. 1313(j)(2) drawback & TAA engine (v2.0)."""

from __future__ import annotations

from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import ipaddress
import json
import math
import re
import socket
from statistics import median
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

ALLOWLIST_HOSTS: frozenset[str] = frozenset(
    {
        "hts.usitc.gov",
        "www.federalregister.gov",
        "efts.sec.gov",
        "data.sec.gov",
        "sam.gov",
        "api.ted.europa.eu",
        "api.usaspending.gov",
    }
)

EU27_ISO2: frozenset[str] = frozenset(
    {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
        "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
        "SI", "ES", "SE",
    }
)
TAA_DESIGNATED_ISO2: frozenset[str] = frozenset(
    {
        "US", "CA", "MX", "AU", "BH", "CL", "CO", "CR", "DO", "GB", "GT", "HN",
        "IL", "IS", "JP", "JO", "KR", "LI", "MA", "MD", "ME", "NI", "NO", "NZ",
        "OM", "PA", "PE", "SG", "SV", "CH", "TW", "UA", "AM", "MK",
    }
    | EU27_ISO2
)
NON_TAA_RISK_ISO2: frozenset[str] = frozenset({"CN", "HK", "VN", "MY", "IN", "TH", "ID", "BR", "TR", "RU", "BY"})
FTA_ZERO_RATES: dict[str, str] = {
    "MX": "USMCA", "CA": "USMCA", "KR": "KORUS", "SG": "USSFTA",
    "AU": "AUSFTA", "BH": "US_BAHRAIN", "CL": "US_CHILE", "CO": "US_COLOMBIA",
    "IL": "US_ISRAEL", "JO": "US_JORDAN", "MA": "US_MOROCCO", "OM": "US_OMAN",
    "PA": "US_PANAMA", "PE": "US_PERU", "CR": "CAFTA_DR", "DO": "CAFTA_DR",
    "SV": "CAFTA_DR", "GT": "CAFTA_DR", "HN": "CAFTA_DR", "NI": "CAFTA_DR",
}
FTA_TERRITORIES: dict[str, frozenset[str]] = {
    "MX": frozenset({"US", "MX", "CA"}),
    "CA": frozenset({"US", "MX", "CA"}),
    "KR": frozenset({"US", "KR"}),
    "SG": frozenset({"US", "SG"}),
    "AU": frozenset({"US", "AU"}),
    "BH": frozenset({"US", "BH"}),
    "CL": frozenset({"US", "CL"}),
    "CO": frozenset({"US", "CO"}),
    "IL": frozenset({"US", "IL"}),
    "JO": frozenset({"US", "JO"}),
    "MA": frozenset({"US", "MA"}),
    "OM": frozenset({"US", "OM"}),
    "PA": frozenset({"US", "PA"}),
    "PE": frozenset({"US", "PE"}),
    **{c: frozenset({"US", "CR", "DO", "SV", "GT", "HN", "NI"}) for c in ("CR", "DO", "SV", "GT", "HN", "NI")},
}
_CH99_COUNTRY_PATTERNS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"\bhong\s+kong\b", re.I), frozenset({"HK"})),
    (re.compile(r"\b(?:people'?s\s+republic\s+of\s+)?china\b", re.I), frozenset({"CN"})),
    (
        re.compile(
            r"\bmember\s+(?:nations?|states?)\s+of\s+the\s+european\s+union\b"
            r"|\beuropean\s+union(?:\s+member\s+country)?\b",
            re.I,
        ),
        EU27_ISO2,
    ),
    (re.compile(r"\bunited\s+kingdom\b", re.I), frozenset({"GB"})),
    (re.compile(r"\bsouth\s+korea\b|\brepublic\s+of\s+korea\b", re.I), frozenset({"KR"})),
    (re.compile(r"\bjapan\b", re.I), frozenset({"JP"})),
    (re.compile(r"\bliechtenstein\b", re.I), frozenset({"LI"})),
    (re.compile(r"\bswitzerland\b", re.I), frozenset({"CH"})),
    (re.compile(r"\btaiwan\b", re.I), frozenset({"TW"})),
    (re.compile(r"\bmexico\b", re.I), frozenset({"MX"})),
    (re.compile(r"\bcanada\b", re.I), frozenset({"CA"})),
    (re.compile(r"\brussia(?:n\s+federation)?\b", re.I), frozenset({"RU"})),
    (re.compile(r"\bvietnam\b", re.I), frozenset({"VN"})),
    (re.compile(r"\bsingapore\b", re.I), frozenset({"SG"})),
    (re.compile(r"\bmalaysia\b", re.I), frozenset({"MY"})),
    (re.compile(r"\bthailand\b", re.I), frozenset({"TH"})),
    (re.compile(r"\bindonesia\b", re.I), frozenset({"ID"})),
    (re.compile(r"\bindia\b", re.I), frozenset({"IN"})),
    (re.compile(r"\bbrazil\b", re.I), frozenset({"BR"})),
    (re.compile(r"\baustralia\b", re.I), frozenset({"AU"})),
    (re.compile(r"\bnicaragua\b", re.I), frozenset({"NI"})),
    (re.compile(r"\bargentina\b", re.I), frozenset({"AR"})),
    (re.compile(r"\bcolombia\b", re.I), frozenset({"CO"})),
    (re.compile(r"\bchile\b", re.I), frozenset({"CL"})),
    (re.compile(r"\bperu\b", re.I), frozenset({"PE"})),
    (re.compile(r"\bisrael\b", re.I), frozenset({"IL"})),
    (re.compile(r"\bjordan\b", re.I), frozenset({"JO"})),
    (re.compile(r"\bmorocco\b", re.I), frozenset({"MA"})),
    (re.compile(r"\boman\b", re.I), frozenset({"OM"})),
    (re.compile(r"\bpanama\b", re.I), frozenset({"PA"})),
    (re.compile(r"\bbahrain\b", re.I), frozenset({"BH"})),
    (re.compile(r"\bcosta\s+rica\b", re.I), frozenset({"CR"})),
    (re.compile(r"\bdominican\s+republic\b", re.I), frozenset({"DO"})),
    (re.compile(r"\bel\s+salvador\b", re.I), frozenset({"SV"})),
    (re.compile(r"\bguatemala\b", re.I), frozenset({"GT"})),
    (re.compile(r"\bhonduras\b", re.I), frozenset({"HN"})),
    (re.compile(r"\bnorway\b", re.I), frozenset({"NO"})),
    (re.compile(r"\bnew\s+zealand\b", re.I), frozenset({"NZ"})),
    (re.compile(r"\bturkey\b|\bt[uü]rkiye\b", re.I), frozenset({"TR"})),
    (re.compile(r"\bphilippines\b", re.I), frozenset({"PH"})),
    (re.compile(r"\bukraine\b", re.I), frozenset({"UA"})),
    (re.compile(r"\bsouth\s+africa\b", re.I), frozenset({"ZA"})),
    (re.compile(r"\bcambodia\b", re.I), frozenset({"KH"})),
    (re.compile(r"\becuador\b", re.I), frozenset({"EC"})),
    (re.compile(r"\bbangladesh\b", re.I), frozenset({"BD"})),
    (re.compile(r"\bpakistan\b", re.I), frozenset({"PK"})),
    (re.compile(r"\bsri\s+lanka\b", re.I), frozenset({"LK"})),
    (re.compile(r"\begypt\b", re.I), frozenset({"EG"})),
    (re.compile(r"\balgeria\b", re.I), frozenset({"DZ"})),
    (re.compile(r"\bangola\b", re.I), frozenset({"AO"})),
    (re.compile(r"\bsaudi\s+arabia\b", re.I), frozenset({"SA"})),
    (re.compile(r"\bunited\s+arab\s+emirates\b", re.I), frozenset({"AE"})),
)
USITC_SPECIAL_SYMBOL_TO_ISO2: dict[str, frozenset[str]] = {
    "S": frozenset({"MX", "CA"}),
    "S+": frozenset({"MX", "CA"}),
    "SG": frozenset({"SG"}),
    "KR": frozenset({"KR"}),
    "AU": frozenset({"AU"}),
    "BH": frozenset({"BH"}),
    "CL": frozenset({"CL"}),
    "CO": frozenset({"CO"}),
    "IL": frozenset({"IL"}),
    "JO": frozenset({"JO"}),
    "MA": frozenset({"MA"}),
    "OM": frozenset({"OM"}),
    "PA": frozenset({"PA"}),
    "PE": frozenset({"PE"}),
    "P": frozenset({"CR", "DO", "SV", "GT", "HN", "NI"}),
    "P+": frozenset({"CR", "DO", "SV", "GT", "HN", "NI"}),
}
CHALLENGE_PAGE_RES = (
    re.compile(r"just\s+a\s+moment\.\.\.", re.I),
    re.compile(r"cf-turnstile|__cf_chl_", re.I),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_obj(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def to_fraction(val: Any) -> Fraction:
    if isinstance(val, Fraction):
        return val
    if isinstance(val, bool):
        raise ValueError("bool invalid")
    s = re.sub(r"<[^>]+>", "", str(val)).strip()
    if not s:
        raise ValueError("empty fraction")
    is_pct = s.endswith("%")
    if is_pct:
        s = s[:-1].strip()
    if s.lower() == "free":
        return Fraction(0)
    f = Fraction(s)
    return (f / 100) if is_pct else f


def parse_optional_fraction(val: Any) -> Fraction | None:
    if val is None or (isinstance(val, str) and not val.strip()):
        return None
    try:
        return to_fraction(val)
    except (ValueError, ZeroDivisionError):
        return None


def parse_usitc_rate_fraction(raw_rate: Any) -> Fraction | None:
    if raw_rate is None:
        return None
    cleaned = re.sub(r"<[^>]+>", " ", str(raw_rate)).strip()
    if not cleaned:
        return None
    low = cleaned.lower()
    if low == "free" or low.startswith("free "):
        return Fraction(0)
    if "no change" in low:
        return None
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", cleaned)
    return (Fraction(m.group(1)) / 100) if m else None


def parse_ch99_rate_details(raw_rate: Any) -> dict[str, Any]:
    if raw_rate is None:
        return {"ad_valorem_rate": None, "is_additive": False, "specific_duty_text": None}
    cleaned = re.sub(r"<[^>]+>", " ", str(raw_rate)).strip()
    if not cleaned:
        return {"ad_valorem_rate": None, "is_additive": False, "specific_duty_text": None}
    low = cleaned.lower()
    if "no change" in low or low == "free":
        return {"ad_valorem_rate": Fraction(0), "is_additive": False, "specific_duty_text": None}
    m_plus = re.search(r"(?:\+|plus)\s*([0-9]+(?:\.[0-9]+)?)\s*%", cleaned, re.IGNORECASE)
    if m_plus:
        return {"ad_valorem_rate": Fraction(m_plus.group(1)) / 100, "is_additive": True, "specific_duty_text": None}
    m_pct = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", cleaned)
    if m_pct:
        return {"ad_valorem_rate": Fraction(m_pct.group(1)) / 100, "is_additive": False, "specific_duty_text": None}
    if "$" in cleaned or "cents" in low or "¢" in cleaned:
        return {"ad_valorem_rate": None, "is_additive": ("+" in cleaned or "plus" in low), "specific_duty_text": cleaned}
    return {"ad_valorem_rate": None, "is_additive": False, "specific_duty_text": None}


def parse_ch99_incremental_rate(raw_rate: Any) -> Fraction | None:
    return parse_ch99_rate_details(raw_rate)["ad_valorem_rate"]


def classify_ch99_entry(
    htsno: str,
    description: str,
    general_raw: Any,
    special_raw: Any = "",
    primary_hts8: str = "",
    *,
    exempt_countries: Sequence[str] = (),
    note_ref: str = "",
    effective_status: str = "active",
    conditional_end_use: bool = False,
    conditional_note: str = "",
    matches_primary_override: bool | None = None,
) -> dict[str, Any]:
    digits = normalize_hts(htsno)
    gen_det = parse_ch99_rate_details(general_raw)
    spec_det = parse_ch99_rate_details(special_raw)
    rate_frac = gen_det["ad_valorem_rate"]
    spec_rate = spec_det["ad_valorem_rate"]
    applies_to_special = bool((spec_rate is not None and spec_rate > 0) or spec_det["specific_duty_text"])

    p = normalize_hts(primary_hts8)
    if matches_primary_override is not None:
        matches_primary = bool(matches_primary_override)
    else:
        cited = [normalize_hts(t) for t in re.findall(r"\b\d{4}\.\d{2}(?:\.\d{2}(?:\.\d{2})?)?\b", description)]
        non_ch99_cited = [c for c in cited if not c.startswith("99")]
        matches_primary = True if (len(p) < 4 or not non_ch99_cited) else any(p.startswith(c) or c.startswith(p) for c in non_ch99_cited)

    named_iso2: set[str] = set()
    m_prod = re.search(r"\b(?:articles?\s+)?(?:that\s+are\s+)?(?:the\s+)?products?\s+of\s+([^;.\n]+)", description, re.I)
    if not m_prod:
        m_prod = re.search(r"\b(?:vehicles|trucks|parts|articles)\s+of\s+(?:the\s+)?([A-Z][^,;.\n]+)", description)
    if m_prod:
        clause = re.split(
            r"\b(?:as\s+provided|as\s+specified|with\s+an\s+ad\s+valorem|classified\s+in|except\b)",
            m_prod.group(1),
            maxsplit=1,
            flags=re.I,
        )[0]
        for pat, iso_set in _CH99_COUNTRY_PATTERNS:
            if pat.search(clause):
                named_iso2.update(iso_set)
        if "HK" in named_iso2 and re.search(r"\bhong\s+kong\s*,\s*china\b", clause, re.I) and not re.search(r"\bchina\s+and\s+hong\s+kong\b", clause, re.I):
            named_iso2.discard("CN")

    exempt_set = tuple(sorted({str(c).strip().upper() for c in exempt_countries if str(c).strip()}))
    is_9902 = digits.startswith("9902")
    is_301_88 = digits.startswith("990388")
    is_301_91 = digits.startswith(("990391", "990392"))
    is_301_note52 = digits.startswith("990305") and len(digits) >= 8 and 20 <= int(digits[6:8]) <= 84
    is_301_br50 = digits.startswith("990305") and len(digits) >= 8 and 1 <= int(digits[6:8]) <= 9
    is_232_note42 = digits.startswith("990345") and len(digits) >= 8 and 40 <= int(digits[6:8]) <= 53
    is_232_note40 = digits.startswith("990304") and len(digits) >= 8 and 60 <= int(digits[6:8]) <= 70
    is_232_note43 = digits.startswith("990308") and len(digits) >= 8 and 20 <= int(digits[6:8]) <= 26
    is_232 = (
        digits.startswith(("990380", "990381", "990382", "990385", "990394", "990374", "990376", "990379"))
        or is_232_note42
        or is_232_note40
        or is_232_note43
    )
    is_201 = digits.startswith("990345") and not is_232_note42
    is_jp5 = digits.startswith("990341")
    is_ru30 = digits.startswith("990390")
    is_ca51 = digits.startswith("990303") and len(digits) >= 8 and 12 <= int(digits[6:8]) <= 16
    is_ieepa = digits.startswith(("990301", "990302", "990303")) and not is_ca51
    has_duty = bool((rate_frac is not None and rate_frac > 0) or gen_det["specific_duty_text"])
    is_active = effective_status == "active"

    if is_9902:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = "MTB_9902_SUSPENSION", "NONE", "NONE", (), False, False, False
    elif is_301_88 or is_301_91:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = "SECTION_301_CHINA", "SECTION_301_CN", "CN_ONLY", ("CN",), True, True, has_duty and is_active
    elif is_301_note52:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SECTION_301_NOTE52_COUNTRY", "SECTION_301_NOTE52",
            "COUNTRY_SPECIFIC" if named_iso2 else "PROCLAMATION_SCOPED",
            tuple(sorted(named_iso2)), True, True, has_duty and is_active,
        )
    elif is_301_br50:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SECTION_301_BRAZIL_NOTE50", "SECTION_301_COUNTRY", "COUNTRY_SPECIFIC",
            tuple(sorted(named_iso2)) if named_iso2 else ("BR",), True, True, has_duty and is_active,
        )
    elif is_232:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SECTION_232_NATIONAL_SECURITY", "SECTION_232",
            "COUNTRY_SPECIFIC" if named_iso2 else "GLOBAL",
            tuple(sorted(named_iso2)), False, True, has_duty and is_active,
        )
    elif is_jp5:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SUBCHAPTER_III_NOTE5_JAPAN", "COUNTRY_SANCTION", "COUNTRY_SPECIFIC",
            tuple(sorted(named_iso2)) if named_iso2 else ("JP",), False, False, has_duty and is_active,
        )
    elif is_ru30:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "RUSSIA_COLUMN2_NOTE30", "COUNTRY_SANCTION", "COUNTRY_SPECIFIC",
            tuple(sorted(named_iso2)) if named_iso2 else ("RU",), False, True, has_duty and is_active,
        )
    elif is_ca51:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SECTION_338_CANADA_NOTE51", "COUNTRY_SANCTION", "COUNTRY_SPECIFIC",
            tuple(sorted(named_iso2)) if named_iso2 else ("CA",), False, True, has_duty and is_active,
        )
    elif is_201:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "SECTION_201_SAFEGUARD", "SECTION_201",
            "COUNTRY_SPECIFIC" if named_iso2 else "GLOBAL",
            tuple(sorted(named_iso2)), True, True, has_duty and is_active,
        )
    elif is_ieepa:
        pclass, sgroup, scope, scoped, db_elig, ftz_pf, is_surch = (
            "IEEPA_OR_RECIPROCAL_PROCLAMATION", "IEEPA_RECIPROCAL",
            "COUNTRY_SPECIFIC" if named_iso2 else "PROCLAMATION_SCOPED",
            tuple(sorted(named_iso2)), False, True, has_duty and is_active,
        )
    else:
        pclass, sgroup = "OTHER_CH99_PROCLAMATION", "OTHER_CH99"
        scope = "COUNTRY_SPECIFIC" if named_iso2 else ("GLOBAL" if applies_to_special else "PROCLAMATION_SCOPED")
        scoped, db_elig, ftz_pf, is_surch = tuple(sorted(named_iso2)), False, True, has_duty and is_active

    return {
        "htsno": htsno,
        "hts_digits": digits,
        "description": description[:220],
        "general_rate_raw": general_raw,
        "special_rate_raw": special_raw,
        "incremental_rate_pct": float(round(rate_frac * 100, 4)) if rate_frac is not None else None,
        "is_additive": gen_det["is_additive"],
        "specific_duty_text": gen_det["specific_duty_text"],
        "program_class": pclass,
        "stacking_group": sgroup,
        "country_scope": scope,
        "scoped_countries": list(scoped),
        "exempt_countries": list(exempt_set),
        "applies_to_special_fta": applies_to_special,
        "matches_primary_hts": matches_primary,
        "drawback_eligible": db_elig,
        "ftz_pf_mandatory": ftz_pf,
        "is_surcharge": is_surch,
        "is_sec301": bool(is_301_88 or is_301_91 or is_301_note52 or is_301_br50),
        "is_sec301_9903_88": is_301_88,
        "is_sec301_9903_91": is_301_91,
        "is_suspension_9902": is_9902,
        "note_ref": note_ref,
        "effective_status": effective_status,
        "conditional_end_use": bool(conditional_end_use),
        "conditional_note": conditional_note[:360] if conditional_note else "",
    }


def _infer_stacking_group(entry: Mapping[str, Any]) -> str:
    sg = str(entry.get("stacking_group") or "").strip()
    if sg:
        return sg
    pc = str(entry.get("program_class") or "")
    if pc == "SECTION_301_CHINA":
        return "SECTION_301_CN"
    if pc == "SECTION_301_NOTE52_COUNTRY":
        return "SECTION_301_NOTE52"
    if pc == "SECTION_232_NATIONAL_SECURITY":
        return "SECTION_232"
    if pc in ("SECTION_201_SAFEGUARD", "SECTION_201_OR_NOTE42_SAFEGUARD"):
        return "SECTION_201"
    if pc in ("SUBCHAPTER_III_NOTE5_JAPAN", "RUSSIA_COLUMN2_NOTE30", "SECTION_338_CANADA_NOTE51"):
        return "COUNTRY_SANCTION"
    if pc == "IEEPA_OR_RECIPROCAL_PROCLAMATION":
        return "IEEPA_RECIPROCAL"
    return "OTHER_CH99"


def compute_ch99_rate_for_hub(
    ch99_rows: Sequence[Mapping[str, Any]],
    base_rate: Fraction,
    hub_iso2: str,
    *,
    is_ftz_domestic: bool = False,
    fallback_cn_add: Fraction = Fraction(0),
) -> tuple[Fraction, list[str]]:
    h = hub_iso2.strip().upper()
    if not ch99_rows:
        return (fallback_cn_add, ["OBSERVED_CH99_FALLBACK"]) if (fallback_cn_add > 0 and (h == "CN" or is_ftz_domestic)) else (Fraction(0), [])
    group_country: dict[str, list[tuple[Fraction, str]]] = {}
    group_global: dict[str, list[tuple[Fraction, str]]] = {}
    active_non_note52: set[str] = set()
    for c in ch99_rows:
        if not isinstance(c, Mapping):
            continue
        if not c.get("is_surcharge", not c.get("is_suspension_9902", False)):
            continue
        if c.get("effective_status", "active") != "active":
            continue
        if c.get("conditional_end_use", False):
            continue
        if not c.get("matches_primary_hts", True):
            continue
        raw_pct = c.get("incremental_rate_pct")
        if raw_pct is None:
            continue
        r = Fraction(str(raw_pct)) / 100
        if r <= 0:
            continue
        eff_add = r if c.get("is_additive", True) else max(Fraction(0), r - base_rate)
        scope = str(c.get("country_scope") or "GLOBAL")
        scoped = set(c.get("scoped_countries") or ())
        exempt = {str(x).strip().upper() for x in (c.get("exempt_countries") or ())}
        sgroup = _infer_stacking_group(c)
        digits_c = normalize_hts(str(c.get("htsno") or c.get("hts_digits") or ""))
        tag = f"{c.get('htsno') or c.get('hts_digits')}:{c.get('program_class', 'CH99')}"
        if is_ftz_domestic:
            if c.get("ftz_pf_mandatory", True) and (scope == "GLOBAL" or "CN" in scoped):
                if scope in ("CN_ONLY", "COUNTRY_SPECIFIC") and "CN" in scoped:
                    group_country.setdefault(sgroup, []).append((eff_add, tag))
                else:
                    group_global.setdefault(sgroup, []).append((eff_add, tag))
                if sgroup == "SECTION_232":
                    active_non_note52.add(sgroup)
            continue
        if h in exempt:
            if sgroup == "SECTION_232" and digits_c.startswith(("990394", "990374")):
                active_non_note52.add(sgroup)
            continue
        matched_hub = False
        if scope in ("CN_ONLY", "COUNTRY_SPECIFIC"):
            if h in scoped:
                group_country.setdefault(sgroup, []).append((eff_add, tag))
                matched_hub = True
        elif scope == "GLOBAL":
            if h == "CN" or c.get("applies_to_special_fta", True):
                group_global.setdefault(sgroup, []).append((eff_add, tag))
                matched_hub = True
        elif scope == "PROCLAMATION_SCOPED" and h == "CN":
            group_global.setdefault(sgroup, []).append((eff_add, tag))
            matched_hub = True
        if matched_hub and sgroup == "SECTION_232":
            active_non_note52.add(sgroup)
    if active_non_note52:
        group_country.pop("SECTION_301_NOTE52", None)
        group_global.pop("SECTION_301_NOTE52", None)
        group_country.pop("SECTION_301_COUNTRY", None)
        group_global.pop("SECTION_301_COUNTRY", None)
    total_rate = Fraction(0)
    applied_tags: list[str] = []
    for sg in sorted(set(group_country.keys()) | set(group_global.keys())):
        chosen = group_country.get(sg) or group_global.get(sg)
        if not chosen:
            continue
        best_r = max(x[0] for x in chosen)
        total_rate += best_r
        for r_val, tag in sorted(set(chosen)):
            if r_val == best_r:
                applied_tags.append(tag)
                break
    return total_rate, sorted(set(applied_tags))


def compute_drawback_eligible_ch99_rate(
    ch99_rows: Sequence[Mapping[str, Any]],
    base_rate: Fraction,
) -> Fraction:
    if not ch99_rows:
        return Fraction(0)

    def _applies_sec232_cn(c: Any) -> bool:
        if not isinstance(c, Mapping):
            return False
        if not c.get("is_surcharge", not c.get("is_suspension_9902", False)):
            return False
        if c.get("effective_status", "active") != "active" or c.get("conditional_end_use", False):
            return False
        if not c.get("matches_primary_hts", True) or _infer_stacking_group(c) != "SECTION_232":
            return False
        if "CN" in {str(x).strip().upper() for x in (c.get("exempt_countries") or ())}:
            return False
        scope = str(c.get("country_scope") or "GLOBAL")
        return scope in ("GLOBAL", "PROCLAMATION_SCOPED") or "CN" in set(c.get("scoped_countries") or ())

    has_cn_sec232 = any(_applies_sec232_cn(c) for c in ch99_rows)
    elig_rows = [
        c
        for c in ch99_rows
        if isinstance(c, Mapping)
        and c.get("drawback_eligible", False)
        and not (has_cn_sec232 and _infer_stacking_group(c) in ("SECTION_301_NOTE52", "SECTION_301_COUNTRY"))
    ]
    if not elig_rows:
        return Fraction(0)
    rate, _ = compute_ch99_rate_for_hub(elig_rows, base_rate, "CN")
    return rate


def parse_usitc_special_fta_iso2(special_raw: str | None) -> frozenset[str]:
    if not special_raw:
        return frozenset()
    cleaned = re.sub(r"<[^>]+>", " ", str(special_raw)).strip()
    out: set[str] = set()
    for grp in re.findall(r"Free\s*\(([^)]+)\)", cleaned, re.IGNORECASE):
        for tok in grp.split(","):
            sym = tok.strip().upper().rstrip("*")
            if sym in USITC_SPECIAL_SYMBOL_TO_ISO2:
                out.update(USITC_SPECIAL_SYMBOL_TO_ISO2[sym])
    return frozenset(out)


def normalize_hts(raw: str) -> str:
    return re.sub(r"\D", "", (raw or "").strip())


def format_hts(digits: str) -> str:
    d = normalize_hts(digits)
    if len(d) >= 10:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}.{d[8:10]}"
    if len(d) >= 8:
        return f"{d[:4]}.{d[4:6]}.{d[6:8]}"
    return f"{d[:4]}.{d[4:6]}" if len(d) >= 6 else d


def http_fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in ALLOWLIST_HOSTS:
        return {"ok": False, "error": f"blocked_host:{host}"}
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        for info in infos:
            addr = ipaddress.ip_address(info[4][0].split("%", 1)[0])
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return {"ok": False, "error": f"blocked_ip:{addr}"}
    except OSError as exc:
        return {"ok": False, "error": f"dns_fail:{exc}"}

    hdrs = {"User-Agent": "SovereignTariffFleet/2.0 (ops@fastmesh.dev)", "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    req = Request(url, data=body, headers=hdrs, method=method)
    try:
        with closing(urlopen(req, timeout=timeout)) as resp:
            raw = resp.read()
            st = int(resp.status)
    except HTTPError as exc:
        with closing(exc):
            err_s = str(exc)[:220]
        return {"ok": False, "error": err_s}
    except (URLError, OSError) as exc:
        return {"ok": False, "error": str(exc)[:220]}

    txt = raw.decode("utf-8", errors="replace")
    for pat in CHALLENGE_PAGE_RES:
        if pat.search(txt[:4096]):
            return {"ok": False, "error": "challenge_interstitial"}
    return {"ok": 200 <= st < 300, "text": txt, "sha256": hashlib.sha256(raw).hexdigest()}


def http_fetch_bytes(url: str, *, timeout: float = 28.0) -> dict[str, Any]:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in ALLOWLIST_HOSTS:
        return {"ok": False, "error": f"blocked_host:{host}"}
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        for info in infos:
            addr = ipaddress.ip_address(info[4][0].split("%", 1)[0])
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return {"ok": False, "error": f"blocked_ip:{addr}"}
    except OSError as exc:
        return {"ok": False, "error": f"dns_fail:{exc}"}

    req = Request(
        url,
        headers={"User-Agent": "SovereignTariffFleet/2.1 (ops@fastmesh.dev)", "Accept": "application/pdf, application/octet-stream, */*"},
        method="GET",
    )
    try:
        with closing(urlopen(req, timeout=timeout)) as resp:
            raw = resp.read()
            st = int(resp.status)
    except HTTPError as exc:
        with closing(exc):
            err_s = str(exc)[:220]
        return {"ok": False, "error": err_s}
    except (URLError, OSError) as exc:
        return {"ok": False, "error": str(exc)[:220]}

    return {"ok": 200 <= st < 300, "bytes": raw, "sha256": hashlib.sha256(raw).hexdigest()}


def fetch_usitc(
    keyword_or_hts: str,
    *,
    include_ch99_notes: bool = True,
    candidate_hubs: Sequence[str] | None = None,
) -> dict[str, Any]:
    url = f"https://hts.usitc.gov/reststop/search?{urlencode({'keyword': keyword_or_hts})}"
    res = http_fetch(url)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "usitc_fail")}
    try:
        items = json.loads(res["text"])
    except Exception as exc:
        return {"ok": False, "error": f"usitc_bad_json:{exc}"}
    if not isinstance(items, list) or not items:
        return {"ok": False, "error": "no_usitc_matches"}

    q_digits = normalize_hts(keyword_or_hts)
    rows: list[dict[str, Any]] = []
    raw_ch99: list[tuple[str, str, Any, str]] = []
    primary: dict[str, Any] | None = None

    for row in items:
        if not isinstance(row, dict):
            continue
        htsno = str(row.get("htsno") or "").strip()
        digits = normalize_hts(htsno)
        g = row.get("general")
        spec = str(row.get("special") or "").strip()
        other = row.get("other")
        mfn_frac = parse_usitc_rate_fraction(g)
        col2_frac = parse_usitc_rate_fraction(other)
        fta_iso2 = sorted(parse_usitc_special_fta_iso2(spec))
        desc = re.sub(r"<[^>]+>", " ", str(row.get("description") or "")).strip()
        parsed = {
            "htsno": htsno,
            "hts_digits": digits,
            "description": desc,
            "general_mfn_rate": g,
            "general_mfn_pct": float(round(mfn_frac * 100, 4)) if mfn_frac is not None else None,
            "special_rate": spec,
            "special_fta_iso2": fta_iso2,
            "other_rate": other,
            "column2_other_pct": float(round(col2_frac * 100, 4)) if col2_frac is not None else None,
        }
        if digits.startswith("99"):
            raw_ch99.append((htsno, desc, g, spec))
        else:
            if len(rows) < 10:
                rows.append(parsed)
            if primary is None and len(digits) >= 8 and mfn_frac is not None:
                if not q_digits or digits.startswith(q_digits[: min(len(q_digits), 6)]):
                    primary = parsed

    if primary is None:
        for r in rows:
            if len(r["hts_digits"]) >= 8 and r["general_mfn_pct"] is not None:
                primary = r
                break

    p_hts8 = primary["hts_digits"][:8] if primary else ""

    notes_ch99: list[dict[str, Any]] = []
    exclusion_notices: list[str] = []
    conditional_notices: list[str] = []
    release_name = ""
    release_date = ""
    notes_status: dict[str, Any] = {"ok": False, "status": "skipped"}
    idx_headings: Mapping[str, Any] = {}

    if include_ch99_notes and p_hts8:
        try:
            from _usitc_ch99_notes import get_live_ch99_notes_index, lookup_ch99_from_index

            idx_res = get_live_ch99_notes_index(
                http_get_text=lambda u, t: http_fetch(u, timeout=t),
                http_get_bytes=lambda u, t: http_fetch_bytes(u, timeout=t),
                timeout=26.0,
            )
            if idx_res.get("ok") and isinstance(idx_res.get("index"), dict):
                idx_obj = idx_res["index"]
                idx_headings = idx_obj.get("headings") or {}
                release_name = str(idx_obj.get("release_name") or "")
                release_date = str(idx_obj.get("release_date") or "")
                if candidate_hubs is not None:
                    looked = lookup_ch99_from_index(idx_obj, p_hts8, candidate_hubs=candidate_hubs)
                else:
                    looked = lookup_ch99_from_index(idx_obj, p_hts8)
                notes_ch99 = looked.get("ch99_rows") or []
                exclusion_notices = looked.get("exclusion_notices") or []
                conditional_notices = looked.get("conditional_notices") or []
                notes_status = {
                    "ok": True,
                    "release_name": release_name,
                    "release_date": release_date,
                    "cache_hit": idx_res.get("cache_hit"),
                    "matched_note_rows": len(notes_ch99),
                }
            else:
                notes_status = {"ok": False, "error": idx_res.get("error", "ch99_notes_unavailable")}
        except Exception as exc:
            notes_status = {"ok": False, "error": f"ch99_notes_exception:{exc}"}

    search_ch99: list[dict[str, Any]] = []
    for h, d, g, sp in raw_ch99:
        meta = idx_headings.get(h) if isinstance(idx_headings, Mapping) else None
        eff_st = str(meta.get("status") or "active") if isinstance(meta, Mapping) else "active"
        if eff_st in ("suspended", "expired"):
            continue
        eff_d = str(meta.get("description") or d) if isinstance(meta, Mapping) else d
        search_ch99.append(classify_ch99_entry(h, eff_d, g, sp, primary_hts8=p_hts8, effective_status=eff_st))

    ch99_rows: list[dict[str, Any]] = []
    seen_ch99: set[tuple[str, bool]] = set()
    for c in notes_ch99 + search_ch99:
        rk = (str(c.get("hts_digits") or ""), bool(c.get("conditional_end_use", False)))
        if rk not in seen_ch99:
            seen_ch99.add(rk)
            ch99_rows.append(c)

    mfn_base = Fraction(str(primary["general_mfn_pct"])) / 100 if (primary and primary.get("general_mfn_pct") is not None) else Fraction(0)
    cn_ch99, _ = compute_ch99_rate_for_hub(ch99_rows, mfn_base, "CN")
    db_ch99 = compute_drawback_eligible_ch99_rate(ch99_rows, mfn_base)
    spec_notes: list[str] = []
    for c in ch99_rows:
        if c.get("is_surcharge") and not c.get("conditional_end_use", False) and c.get("matches_primary_hts", True) and c.get("specific_duty_text"):
            ns = f"{c['htsno']}: {c['specific_duty_text']}"
            if ns not in spec_notes:
                spec_notes.append(ns)
    sec301_detected = any(
        (c.get("is_sec301_9903_88") or c.get("is_sec301_9903_91"))
        and c.get("is_surcharge")
        and not c.get("conditional_end_use", False)
        and c.get("matches_primary_hts", True)
        for c in ch99_rows
    )

    return {
        "ok": True,
        "resolved_hts8": p_hts8 or None,
        "primary_row": primary,
        "rows": rows,
        "ch99_rows": ch99_rows[:48],
        "max_observed_ch99_add_pct": float(round(cn_ch99 * 100, 4)),
        "drawback_eligible_ch99_pct": float(round(db_ch99 * 100, 4)),
        "ch99_specific_duty_notes": spec_notes[:8],
        "ch99_exclusion_notices": exclusion_notices[:8],
        "ch99_conditional_notices": conditional_notices[:8],
        "ch99_release_name": release_name or None,
        "ch99_release_date": release_date or None,
        "ch99_notes_status": notes_status,
        "sec301_footnote_detected": sec301_detected,
        "raw_sha256": res["sha256"],
        "url": url,
    }


def _fetch_sec_xbrl_facts(cik: str) -> dict[str, Any]:
    url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
    res = http_fetch(url, timeout=10.0)
    if not res.get("ok"):
        return {}
    try:
        usgaap = (json.loads(res["text"]).get("facts") or {}).get("us-gaap") or {}
    except Exception:
        return {}

    def _is_fy_or_instant(row: Mapping[str, Any]) -> bool:
        s_str = str(row.get("start") or "").strip()[:10]
        e_str = str(row.get("end") or "").strip()[:10]
        if not s_str:
            return True
        try:
            return (date.fromisoformat(e_str) - date.fromisoformat(s_str)).days >= 300
        except ValueError:
            return False

    def _latest(tags: tuple[str, ...]) -> tuple[float | None, Any]:
        cands: list[tuple[tuple[str, int, str, int], float, Any]] = []
        for rank, t in enumerate(tags):
            node = usgaap.get(t)
            if not isinstance(node, dict):
                continue
            for r in ((node.get("units") or {}).get("USD") or []):
                if (
                    isinstance(r, dict)
                    and r.get("form") in ("10-K", "20-F", "10-K/A")
                    and isinstance(r.get("val"), (int, float))
                    and not isinstance(r.get("val"), bool)
                    and _is_fy_or_instant(r)
                ):
                    fp_b = 1 if str(r.get("fp") or "").upper() == "FY" else 0
                    cands.append(((str(r.get("end") or ""), fp_b, str(r.get("filed") or ""), -rank), float(r["val"]), r.get("fy")))
        if not cands:
            return None, None
        cands.sort(key=lambda x: x[0])
        return cands[-1][1], cands[-1][2]

    cogs, fy = _latest(("CostOfGoodsAndServicesSold", "CostOfRevenue", "CostOfGoodsSold"))
    rev, _ = _latest(("Revenues", "RevenueFromContractWithCustomerExcludingAssessedTax"))
    return {"xbrl_annual_cogs_usd": cogs, "xbrl_cogs_fy": fy, "xbrl_annual_revenue_usd": rev}


def fetch_sec_filers(query: str = '"Section 301" "tariff" "China"', limit: int = 5) -> dict[str, Any]:
    today_iso = datetime.now(timezone.utc).date().isoformat()
    url = "https://efts.sec.gov/LATEST/search-index?" + urlencode({
        "q": query, "forms": "10-K,10-Q", "dateRange": "custom", "startdt": "2025-01-01", "enddt": today_iso
    })
    res = http_fetch(url)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "sec_fail"), "filers": []}
    try:
        data = json.loads(res["text"])
    except Exception:
        return {"ok": False, "error": "sec_bad_json", "filers": []}
    hits = (data.get("hits") or {}).get("hits") or []
    filers = []
    seen: set[str] = set()
    for h in hits:
        src = h.get("_source") or {}
        ciks = src.get("ciks") or []
        cik = str(ciks[0]).zfill(10) if ciks else ""
        if not cik or cik in seen:
            continue
        seen.add(cik)
        names = src.get("display_names") or []
        filers.append({
            "cik": cik,
            "display_name": str(names[0]) if names else "",
            "form": src.get("form"),
            "file_date": src.get("file_date"),
            "xbrl_annual_cogs_usd": None,
            "xbrl_annual_revenue_usd": None,
        })
        if len(filers) >= limit:
            break
    for f in filers[:2]:
        f.update(_fetch_sec_xbrl_facts(f["cik"]))
    return {"ok": True, "filers": filers, "raw_sha256": res["sha256"]}


def _five_year_window_days(imp_dt: date) -> int:
    try:
        anniv = imp_dt.replace(year=imp_dt.year + 5)
    except ValueError:
        anniv = imp_dt.replace(year=imp_dt.year + 5, day=28)
    return (anniv - imp_dt).days


def _bipartite_max_weight_flow(
    n_imp: int,
    n_exp: int,
    imp_caps: Sequence[int],
    exp_caps: Sequence[int],
    edges: Sequence[tuple[int, int, int, Fraction]],
) -> dict[tuple[int, int], int]:
    if not edges:
        return {}
    common_den = math.lcm(*(rpu.denominator for _, _, _, rpu in edges))
    src = 0
    sink = 1 + n_imp + n_exp
    n_nodes = sink + 1
    adj: list[list[list[Any]]] = [[] for _ in range(n_nodes)]

    def _add(u: int, v: int, cap: int, cost: int) -> None:
        if cap <= 0:
            return
        adj[u].append([v, cap, cost, len(adj[v])])
        adj[v].append([u, 0, -cost, len(adj[u]) - 1])

    for i in range(n_imp):
        _add(src, 1 + i, max(0, int(imp_caps[i])), 0)
    for j in range(n_exp):
        _add(1 + n_imp + j, sink, max(0, int(exp_caps[j])), 0)
    refs: list[tuple[tuple[int, int], int, list[Any]]] = []
    for i, j, cap, rpu in edges:
        w = int(rpu * common_den)
        if cap > 0 and w > 0:
            u = 1 + i
            v = 1 + n_imp + j
            _add(u, v, cap, -w)
            refs.append(((i, j), cap, adj[u][-1]))

    inf = 10**30
    while True:
        dist = [inf] * n_nodes
        in_q = [False] * n_nodes
        pv = [-1] * n_nodes
        pe = [-1] * n_nodes
        dist[src] = 0
        q = [src]
        in_q[src] = True
        head = 0
        while head < len(q):
            u = q[head]
            head += 1
            in_q[u] = False
            du = dist[u]
            for ei, e in enumerate(adj[u]):
                if e[1] > 0:
                    nd = du + e[2]
                    v = e[0]
                    if nd < dist[v]:
                        dist[v] = nd
                        pv[v] = u
                        pe[v] = ei
                        if not in_q[v]:
                            q.append(v)
                            in_q[v] = True
        if dist[sink] >= 0:
            break
        push = inf
        cur = sink
        while cur != src:
            push = min(push, adj[pv[cur]][pe[cur]][1])
            cur = pv[cur]
        cur = sink
        while cur != src:
            e = adj[pv[cur]][pe[cur]]
            e[1] -= push
            adj[cur][e[3]][1] += push
            cur = pv[cur]
    return {pair: orig - e[1] for pair, orig, e in refs if orig - e[1] > 0}


def verify_drawback_pairs(
    imports: Sequence[Mapping[str, Any]],
    exports: Sequence[Mapping[str, Any]],
    contingency_bps: int = 2500,
) -> dict[str, Any]:
    eligible_edges: list[tuple[int, int, dict[str, Any]]] = []
    rejected_edges: list[dict[str, Any]] = []
    imp_caps = [max(0, int(imp["qty_units"])) for imp in imports]
    exp_caps = [max(0, int(exp["qty_units"])) for exp in exports]

    for imp_idx, imp in enumerate(imports):
        i_hts8 = normalize_hts(str(imp["hts_code"]))[:8]
        i_qty = int(imp["qty_units"])
        mfn_paid = to_fraction(imp.get("mfn_duty_paid_usd", 0))
        s301_paid = to_fraction(imp.get("sec301_duty_paid_usd", 0))
        mpf_paid = to_fraction(imp.get("mpf_hmt_paid_usd", 0))
        ad_paid = to_fraction(imp.get("ad_cvd_paid_usd", 0))
        s232_paid = to_fraction(imp.get("sec232_paid_usd", 0))
        neg_imp = any(x < 0 for x in (mfn_paid, s301_paid, mpf_paid, ad_paid, s232_paid))
        elig_duty = Fraction(0) if neg_imp else (mfn_paid + s301_paid + mpf_paid)
        excluded = max(Fraction(0), ad_paid) + max(Fraction(0), s232_paid)
        i_per_unit = (elig_duty / i_qty) if (i_qty > 0 and not neg_imp) else Fraction(0)
        for exp_idx, exp in enumerate(exports):
            e_hts8 = normalize_hts(str(exp["hts_code"]))[:8]
            date_ok = True
            days = -1
            max_days = 1826
            try:
                imp_dt = date.fromisoformat(str(imp["import_date"])[:10])
                exp_dt = date.fromisoformat(str(exp["export_date"])[:10])
                days = (exp_dt - imp_dt).days
                max_days = _five_year_window_days(imp_dt)
            except ValueError:
                date_ok = False
            unused = bool(exp.get("unused_in_us", True))
            auth = bool(exp.get("same_party_as_importer", False)) or (
                bool(exp.get("documented_possession_transfer_chain", False))
                and bool(exp.get("waiver_19cfr_190_82_signed", False))
            )
            e_hyp = to_fraction(exp["hypothetical_import_duty_per_unit_usd"])
            e_qty = int(exp["qty_units"])
            viol = []
            i_hts_valid = len(i_hts8) == 8 and i_hts8.isdigit() and int(i_hts8) >= 1_000_000
            if not (i_hts_valid and i_hts8 == e_hts8):
                viol.append("19_CFR_190_2_HTS8_MISMATCH")
            if not date_ok:
                viol.append("19_CFR_190_32A_INVALID_DATE")
            elif not (0 <= days <= max_days):
                viol.append("19_CFR_190_32A_5YR_WINDOW_BAR")
            if not unused:
                viol.append("19_CFR_190_32E_USED_IN_US_BAR")
            if not auth:
                viol.append("19_CFR_190_33B_NO_POSSESSION_OR_WAIVER")
            if i_per_unit <= 0 or e_hyp <= 0 or i_qty <= 0 or e_qty <= 0:
                viol.append("19_CFR_190_3B_NO_ELIGIBLE_DUTIES_OR_QTY")
            if viol:
                rejected_edges.append({
                    "eligible": False,
                    "import_lot_id": str(imp["lot_id"]),
                    "export_lot_id": str(exp["lot_id"]),
                    "violations": viol,
                    "excluded_non_drawback_usd": float(round(excluded, 2)),
                })
            else:
                rpu = Fraction(99, 100) * min(i_per_unit, e_hyp)
                eligible_edges.append((
                    imp_idx,
                    exp_idx,
                    {
                        "eligible": True,
                        "import_lot_id": str(imp["lot_id"]),
                        "export_lot_id": str(exp["lot_id"]),
                        "hts8": i_hts8,
                        "rpu": rpu,
                        "excluded_non_drawback_usd": float(round(excluded, 2)),
                    },
                ))

    flow_edges = [
        (ii, ei, min(imp_caps[ii], exp_caps[ei]), e["rpu"])
        for ii, ei, e in eligible_edges
    ]
    flow_map = _bipartite_max_weight_flow(len(imports), len(exports), imp_caps, exp_caps, flow_edges)
    allocs = []
    total_refund = Fraction(0)
    for ii, ei, e in eligible_edges:
        take = flow_map.get((ii, ei), 0)
        if take <= 0:
            continue
        amt = e["rpu"] * take
        total_refund += amt
        allocs.append({
            "import_lot_id": e["import_lot_id"],
            "export_lot_id": e["export_lot_id"],
            "hts8": e["hts8"],
            "matched_units": take,
            "refund_per_unit_usd": float(round(e["rpu"], 4)),
            "matched_refund_usd": float(round(amt, 2)),
        })
    fee = total_refund * Fraction(contingency_bps, 10000)
    return {
        "ok": True,
        "mode": "lot_verified_drawback_optimization",
        "solver_backend": "exact_min_cost_flow",
        "eligible_pairs_count": len(eligible_edges),
        "rejected_pairs_count": len(rejected_edges),
        "optimal_allocations": allocs,
        "total_recoverable_refund_usd": float(round(total_refund, 2)),
        "clearing_fee_usd": float(round(fee, 2)),
        "client_net_recovery_usd": float(round(total_refund - fee, 2)),
        "rejected_audit_log": rejected_edges[:8],
    }


def solve_hts_drawback_frontier(usitc: Mapping[str, Any]) -> dict[str, Any]:
    """Compute live USITC statutory drawback frontier without fabricating client CBP 7501 lots (excludes Sec.232/JP-only)."""
    primary = usitc.get("primary_row") or {}
    mfn_pct = primary.get("general_mfn_pct")
    mfn = Fraction(str(mfn_pct)) / 100 if mfn_pct is not None else Fraction(0)
    ch99_rows = usitc.get("ch99_rows") or []
    ch99_cn = Fraction(str(usitc.get("max_observed_ch99_add_pct") or 0)) / 100
    db_pct = usitc.get("drawback_eligible_ch99_pct")
    ch99_db = Fraction(str(db_pct)) / 100 if db_pct is not None else ch99_cn
    excluded_ch99 = [
        f"{c.get('htsno')}:{c.get('program_class')}"
        for c in ch99_rows
        if isinstance(c, Mapping)
        and c.get("is_surcharge", False)
        and not c.get("conditional_end_use", False)
        and c.get("matches_primary_hts", True)
        and not c.get("drawback_eligible", False)
    ]
    mfn_rec_bps = float(round(Fraction(99, 100) * mfn * 10000, 2))
    comb_rec_bps = float(round(Fraction(99, 100) * (mfn + ch99_db) * 10000, 2))
    return {
        "ok": True,
        "mode": "statutory_frontier_requires_cbp_7501_lots",
        "hts8": usitc.get("resolved_hts8"),
        "live_general_mfn_rate_pct": mfn_pct,
        "live_observed_ch99_max_add_pct": float(round(ch99_cn * 100, 4)),
        "live_drawback_eligible_ch99_pct": float(round(ch99_db * 100, 4)),
        "ch99_release_name": usitc.get("ch99_release_name"),
        "ch99_release_date": usitc.get("ch99_release_date"),
        "ch99_specific_duty_notes": list(usitc.get("ch99_specific_duty_notes") or []),
        "ch99_exclusion_notices": list(usitc.get("ch99_exclusion_notices") or []),
        "ch99_conditional_notices": list(usitc.get("ch99_conditional_notices") or []),
        "excluded_non_drawback_ch99_headings": excluded_ch99,
        "sec301_footnote_detected": bool(usitc.get("sec301_footnote_detected", False)),
        "statutory_mfn_drawback_recovery_bps_of_value": mfn_rec_bps,
        "statutory_combined_drawback_recovery_bps_of_value": comb_rec_bps,
        "total_recoverable_refund_usd": None,
        "clearing_fee_usd": None,
        "client_net_recovery_usd": None,
        "missing_inputs_for_usd_calculation": ["cbp_form_7501_import_lots", "export_bol_lots"],
    }


def solve_hts_rate_frontier(usitc: Mapping[str, Any]) -> dict[str, Any]:
    """Compute live USITC origin rate-inversion frontier honoring Ch.99 country scope & US FTZ PF mandates."""
    primary = usitc.get("primary_row") or {}
    mfn_pct = primary.get("general_mfn_pct")
    mfn = Fraction(str(mfn_pct)) / 100 if mfn_pct is not None else Fraction(0)
    ch99_rows = usitc.get("ch99_rows") or []
    fallback_cn = Fraction(str(usitc.get("max_observed_ch99_add_pct") or 0)) / 100
    cn_ch99, cn_tags = compute_ch99_rate_for_hub(ch99_rows, mfn, "CN", fallback_cn_add=fallback_cn)
    special_set = set(primary.get("special_fta_iso2") or [])
    base = mfn + cn_ch99
    routes = []
    for hub in ("CN", "MX", "CA", "SG", "KR", "PL", "US_FTZ"):
        if hub == "US_FTZ":
            ftz_ch99, tags = compute_ch99_rate_for_hub(ch99_rows, mfn, "US_FTZ", is_ftz_domestic=True, fallback_cn_add=fallback_cn)
            rate = mfn + ftz_ch99
            hub_ch99 = ftz_ch99
            prog = "19 CFR 146.65 US FTZ (Domestic Entry PF-Guarded; 0% Re-Export Share)"
            taa = True
            max_non_orig = 100.0
        elif hub == "CN":
            rate = base
            hub_ch99 = cn_ch99
            tags = cn_tags
            prog = "USITC_GENERAL_MFN_PLUS_APPLICABLE_CH99"
            taa = False
            max_non_orig = 100.0
        else:
            if mfn == 0:
                base_hub = Fraction(0)
                prog = FTA_ZERO_RATES.get(hub, "MFN_FREE")
            elif hub in FTA_ZERO_RATES and hub in special_set:
                base_hub = Fraction(0)
                prog = FTA_ZERO_RATES[hub]
            else:
                base_hub = mfn
                prog = "MFN_DEFAULT"
            hub_ch99, tags = compute_ch99_rate_for_hub(ch99_rows, base_hub, hub)
            rate = base_hub + hub_ch99
            taa = hub in TAA_DESIGNATED_ISO2
            max_non_orig = 65.0
        r_obj: dict[str, Any] = {
            "assembly_hub": hub,
            "program": prog,
            "effective_rate_pct": float(round(rate * 100, 4)),
            "applied_ch99_rate_pct": float(round(hub_ch99 * 100, 4)),
            "applied_ch99_headings": tags,
            "rate_reduction_vs_observed_baseline_bps": float(round((base - rate) * 10000, 2)),
            "max_non_originating_bom_share_pct": max_non_orig,
            "taa_compliant": taa,
            "listed_free_in_usitc_special": hub in special_set,
            "effective_duty_usd": None,
            "duty_savings_usd": None,
        }
        if hub == "US_FTZ":
            r_obj["reexport_effective_rate_pct"] = 0.0
        routes.append(r_obj)
    routes.sort(key=lambda r: (r["effective_rate_pct"], not r["taa_compliant"], r["assembly_hub"]))
    return {
        "ok": True,
        "mode": "live_usitc_rate_inversion_requires_bom_for_unit_usd",
        "finished_hts": format_hts(str(usitc.get("resolved_hts8") or "")),
        "live_general_mfn_rate_pct": mfn_pct,
        "live_observed_ch99_add_rate_pct": float(round(cn_ch99 * 100, 4)),
        "ch99_release_name": usitc.get("ch99_release_name"),
        "ch99_release_date": usitc.get("ch99_release_date"),
        "ch99_specific_duty_notes": list(usitc.get("ch99_specific_duty_notes") or []),
        "ch99_exclusion_notices": list(usitc.get("ch99_exclusion_notices") or []),
        "ch99_conditional_notices": list(usitc.get("ch99_conditional_notices") or []),
        "usitc_special_fta_iso2": sorted(special_set),
        "baseline_cn_direct_duty_usd": None,
        "best_lawful_route": routes[0] if routes else {},
        "all_routes": routes,
        "missing_inputs_for_usd_calculation": ["sku_bom_components", "total_retail_or_b2b_price_usd"],
    }


def invert_origin_and_ftz(
    *,
    finished_hts: str,
    finished_mfn_rate: Fraction,
    finished_sec301_rate: Fraction,
    total_price: Fraction,
    components: Sequence[Mapping[str, Any]],
    local_kwh: int = 6000,
    local_ftes: int = 10,
    standalone_hw: bool = True,
    optional_ai: bool = True,
    not_cond_sale: bool = True,
    ai_value: Fraction = Fraction(0),
    usitc_special_fta_iso2: frozenset[str] | None = None,
) -> dict[str, Any]:
    comp_sum = sum(to_fraction(c["unit_cost_usd"]) for c in components)
    non_taa_parts = [c for c in components if str(c.get("origin_iso2", "CN")).upper() in NON_TAA_RISK_ISO2]
    all_shift = all(bool(c.get("undergoes_tariff_shift", True)) for c in components)
    substance_ok = local_kwh >= 2000 and local_ftes >= 3
    baseline_duty = max(Fraction(0), total_price) * (finished_mfn_rate + finished_sec301_rate)
    hw_floor = comp_sum * Fraction(105, 100)
    proposed_hw = max(hw_floor, total_price - max(Fraction(0), ai_value))
    decouple_ok = standalone_hw and optional_ai and not_cond_sale and total_price > 0 and ai_value >= 0 and total_price >= hw_floor
    min_lawful_cv = min(total_price, proposed_hw) if decouple_ok else max(Fraction(0), total_price)

    routes = []
    direct_comp_duty = sum(
        to_fraction(c["unit_cost_usd"]) * (
            to_fraction(c.get("base_mfn_rate", 0))
            + to_fraction(c.get("sec301_rate", 0))
            + to_fraction(c.get("ad_cvd_rate", 0))
            + to_fraction(c.get("sec232_rate", 0))
        )
        for c in components
    )
    ftz_duty = Fraction(0)
    for c in components:
        uc = to_fraction(c["unit_cost_usd"])
        bmfn = to_fraction(c.get("base_mfn_rate", 0))
        s301 = to_fraction(c.get("sec301_rate", 0))
        ad = to_fraction(c.get("ad_cvd_rate", 0))
        s232 = to_fraction(c.get("sec232_rate", 0))
        pf_mand = (s301 > 0) or (ad > 0) or (s232 > 0)
        eff_mfn = bmfn if pf_mand else min(finished_mfn_rate, bmfn)
        ftz_duty += uc * (eff_mfn + s301 + ad + s232)
    ftz_non_orig = sum(to_fraction(c["unit_cost_usd"]) for c in components if str(c.get("origin_iso2", "CN")).upper() != "US")
    ftz_rvc = ((min_lawful_cv - ftz_non_orig) / min_lawful_cv) if min_lawful_cv > 0 else Fraction(0)
    routes.append({
        "assembly_hub": "US_FTZ",
        "program": "19 CFR 146.65 US FTZ (Sec.301/Sec.232/AD-CVD PF guarded)",
        "compliant": total_price > 0,
        "effective_duty_usd": float(round(ftz_duty, 2)),
        "duty_savings_usd": float(round(baseline_duty - ftz_duty, 2)),
        "taa_compliant": bool((all_shift and substance_ok) or len(non_taa_parts) == 0),
        "rvc_pct": float(round(max(Fraction(0), ftz_rvc) * 100, 2)),
        "direct_component_duty_usd": float(round(direct_comp_duty, 2)),
    })

    rvc_threshold = Fraction(35, 100)
    for hub in ("CN", "MX", "VN", "SG", "PL"):
        orig_terr = FTA_TERRITORIES.get(hub, frozenset({hub}))
        hub_non_orig = sum(
            to_fraction(c["unit_cost_usd"])
            for c in components
            if str(c.get("origin_iso2", "CN")).upper() not in orig_terr
        )
        rvc_floor_cv = hub_non_orig / (Fraction(1) - rvc_threshold)
        viol = []
        solved_cv = min_lawful_cv
        if hub != "CN":
            if not all_shift:
                viol.append("ROO_TARIFF_SHIFT_FAILED")
            if rvc_floor_cv > total_price:
                viol.append("ROO_RVC_BELOW_35PCT")
            else:
                solved_cv = max(min_lawful_cv, rvc_floor_cv)
            if not substance_ok:
                viol.append("CBP_AI_SUBSTANCE_SHAM")
        shift_ok = (hub != "CN") and not viol
        if hub == "CN" or not shift_ok:
            rate = finished_mfn_rate + finished_sec301_rate
            prog = "CN_SEC301_APPLIES"
            solved_cv = min_lawful_cv
        elif hub in FTA_ZERO_RATES and (finished_mfn_rate == 0 or usitc_special_fta_iso2 is None or hub in usitc_special_fta_iso2):
            rate = Fraction(0)
            prog = FTA_ZERO_RATES[hub]
        else:
            rate = finished_mfn_rate
            prog = "MFN_ORIGIN_SHIFT"
        rvc = ((solved_cv - hub_non_orig) / solved_cv) if solved_cv > 0 else Fraction(0)
        duty = solved_cv * rate
        routes.append({
            "assembly_hub": hub,
            "program": prog,
            "compliant": len(viol) == 0,
            "violations": viol,
            "customs_value_usd": float(round(solved_cv, 2)),
            "effective_duty_usd": float(round(duty, 2)),
            "duty_savings_usd": float(round(baseline_duty - duty, 2)),
            "taa_compliant": hub in TAA_DESIGNATED_ISO2 and shift_ok,
            "rvc_pct": float(round(rvc * 100, 2)),
        })
    compliant = [r for r in routes if r["compliant"]]
    best = min(compliant or routes, key=lambda r: (r["effective_duty_usd"], not r["taa_compliant"]))
    return {
        "mode": "bom_verified_origin_inversion",
        "finished_hts": format_hts(finished_hts),
        "baseline_cn_direct_duty_usd": float(round(baseline_duty, 2)),
        "software_decoupling_legal": decouple_ok,
        "customs_value_used_usd": float(round(best.get("customs_value_usd", min_lawful_cv), 2)),
        "best_lawful_route": best,
        "all_routes": sorted(routes, key=lambda r: (not r["compliant"], r["effective_duty_usd"])),
    }


def _fetch_usaspending_naics(naics_code: str) -> dict[str, Any]:
    clean = re.sub(r"\D", "", str(naics_code or ""))
    if not clean:
        return {}
    today_iso = datetime.now(timezone.utc).date().isoformat()
    body = json.dumps({
        "fields": ["Award ID", "Recipient Name", "Award Amount"],
        "filters": {
            "time_period": [{"start_date": "2024-01-01", "end_date": today_iso}],
            "award_type_codes": ["A", "B", "C", "D"],
            "naics_codes": [clean],
        },
        "limit": 5, "page": 1, "sort": "Award Amount", "order": "desc",
    }).encode()
    res = http_fetch(
        "https://api.usaspending.gov/api/v2/search/spending_by_award/",
        method="POST", body=body, headers={"Content-Type": "application/json"}, timeout=10.0,
    )
    if not res.get("ok"):
        return {}
    try:
        rows = json.loads(res["text"]).get("results") or []
    except Exception:
        return {}
    amts = [float(r["Award Amount"]) for r in rows if isinstance(r.get("Award Amount"), (int, float)) and r["Award Amount"] > 0]
    return {
        "usaspending_historical_median_award_usd": round(float(median(amts)), 2) if amts else None,
        "usaspending_award_count": len(amts),
        "usaspending_top_incumbent": rows[0].get("Recipient Name") if rows else None,
    }


def fetch_sam_and_ted(query: str) -> dict[str, Any]:
    sam_url = "https://sam.gov/api/prod/sgs/v1/search/?" + urlencode({
        "index": "opp", "page": "0", "size": "6", "mode": "search",
        "is_active": "true", "notice_type": "r,p,o", "q": query,
    })
    sam_res = http_fetch(sam_url)
    opps: list[dict[str, Any]] = []
    usa_cache: dict[str, dict[str, Any]] = {}
    if sam_res.get("ok"):
        try:
            sj = json.loads(sam_res["text"])
            for idx, r in enumerate((sj.get("_embedded") or {}).get("results") or []):
                if not isinstance(r, dict):
                    continue
                oid = str(r.get("_id") or "")
                rt = r.get("type")
                ntype = str(rt.get("value") or "") if isinstance(rt, dict) else str(rt or "")
                naics_code = ""
                psc_code = ""
                poc_email = ""
                if oid and idx < 3:
                    det = http_fetch(f"https://sam.gov/api/prod/opps/v2/opportunities/{quote(oid, safe='')}", timeout=8.0)
                    if det.get("ok"):
                        try:
                            d2 = json.loads(det["text"]).get("data2") or {}
                            nl = d2.get("naics") or []
                            if isinstance(nl, list) and nl and isinstance(nl[0], dict):
                                c = nl[0].get("code")
                                naics_code = str(c[0] if isinstance(c, list) and c else (c or ""))
                            psc_code = str(d2.get("classificationCode") or "")
                            pocs = d2.get("pointOfContact") or []
                            if isinstance(pocs, list) and pocs and isinstance(pocs[0], dict):
                                poc_email = str(pocs[0].get("email") or "")
                        except Exception:
                            pass
                usa_info: dict[str, Any] = {}
                if naics_code:
                    if naics_code not in usa_cache:
                        usa_cache[naics_code] = _fetch_usaspending_naics(naics_code)
                    usa_info = usa_cache[naics_code]
                opps.append({
                    "notice_id": oid,
                    "source": "SAM_GOV",
                    "notice_type": ntype,
                    "title": str(r.get("title") or "").strip(),
                    "naics_or_cpv": naics_code or None,
                    "psc_code": psc_code or None,
                    "point_of_contact_email": poc_email or None,
                    "published_value_native": None,
                    "published_currency": None,
                    "usaspending_historical_median_award_usd": usa_info.get("usaspending_historical_median_award_usd"),
                    "usaspending_top_incumbent": usa_info.get("usaspending_top_incumbent"),
                    "deadline": str(r.get("responseDate") or ""),
                    "is_rfi_capture": any(k in ntype.lower() for k in ("sources sought", "rfi", "presolicitation")),
                    "url": f"https://sam.gov/opp/{oid}/view" if oid else "https://sam.gov",
                })
        except Exception:
            pass

    ted_since = (datetime.now(timezone.utc).date() - timedelta(days=45)).strftime("%Y%m%d")
    ted_url = "https://api.ted.europa.eu/v3/notices/search"
    ted_res = http_fetch(
        ted_url,
        method="POST",
        body=json.dumps({
            "query": f"publication-date >= {ted_since} AND estimated-value-proc > 0",
            "fields": ["ND", "CY", "PD", "notice-title", "classification-cpv", "estimated-value-proc", "estimated-value-cur-proc", "buyer-name"],
            "limit": 4,
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    if ted_res.get("ok"):
        try:
            tj = json.loads(ted_res["text"])
            for n in tj.get("notices") or []:
                nt = n.get("notice-title") or {}
                title = str(nt.get("eng") or next(iter(nt.values()), "")) if isinstance(nt, dict) else str(nt)
                nd = str(n.get("ND") or "")
                cpv_raw = n.get("classification-cpv")
                cpv = str(cpv_raw[0]) if isinstance(cpv_raw, list) and cpv_raw else str(cpv_raw or "")
                val_raw = n.get("estimated-value-proc")
                if isinstance(val_raw, list) and val_raw:
                    val_raw = val_raw[0]
                pub_val = parse_optional_fraction(val_raw)
                cur_raw = n.get("estimated-value-cur-proc")
                cur = str(cur_raw[0] if isinstance(cur_raw, list) and cur_raw else (cur_raw or "")).strip().upper()
                opps.append({
                    "notice_id": nd,
                    "source": "EU_TED",
                    "notice_type": "EU Contract Notice",
                    "title": (title or f"EU TED Notice {nd}")[:200],
                    "naics_or_cpv": cpv or None,
                    "published_value_native": float(round(pub_val, 2)) if pub_val is not None else None,
                    "published_currency": cur or None,
                    "usaspending_historical_median_award_usd": None,
                    "usaspending_top_incumbent": None,
                    "deadline": str(n.get("PD") or ""),
                    "is_rfi_capture": False,
                    "url": f"https://ted.europa.eu/en/notice/-/detail/{nd}" if nd else "https://ted.europa.eu",
                })
        except Exception:
            pass

    fed_params = [
        ("per_page", "4"),
        ("conditions[term]", "Section 301 tariff"),
        ("fields[]", "document_number"),
        ("fields[]", "publication_date"),
        ("fields[]", "type"),
        ("fields[]", "title"),
        ("fields[]", "html_url"),
        ("fields[]", "agencies"),
        ("fields[]", "cfr_references"),
        ("fields[]", "page_length"),
    ]
    fed_res = http_fetch("https://www.federalregister.gov/api/v1/documents.json?" + urlencode(fed_params))
    alerts = []
    if fed_res.get("ok"):
        try:
            fj = json.loads(fed_res["text"])
            for d in fj.get("results") or []:
                alerts.append({
                    "document_number": d.get("document_number"),
                    "publication_date": d.get("publication_date"),
                    "document_type": d.get("type"),
                    "title": d.get("title"),
                    "agencies": [a.get("slug") for a in (d.get("agencies") or []) if isinstance(a, dict) and a.get("slug")],
                    "page_length": d.get("page_length"),
                    "html_url": d.get("html_url"),
                })
        except Exception:
            pass
    return {
        "ok": len(opps) > 0,
        "sam_ok": bool(sam_res.get("ok")),
        "ted_ok": bool(ted_res.get("ok")),
        "opportunities": opps,
        "loper_bright_alerts": alerts,
    }
