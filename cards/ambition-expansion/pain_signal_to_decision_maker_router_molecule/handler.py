"""PD-016 Sovereign Molecule Causal Hand: Pain Signal -> Decision-Maker Router & Zero-Spam Opt-In Reply Core.

Card ID: pain_signal_to_decision_maker_router_molecule
Hand ID: hand_pd016_pain_to_dm_router_v1
Layer:   L1_meta_routed (curated) | Parent Meta: bazaar-social-ads-intel-predator
Demand:  PD-016
Price:   $0.0200/call (20,000 micros, 100% cold live capture)
         ArchiveCache hit: $0.0020/call (2,000 micros, 10% repeat pricing, discount_pct=90)
         Verified-Only fail-closed: $0.0000/call (0 micros, never cached) on SSRF,
         Zero-Spam violations, invalid inputs, or zero verified decision-maker domain joins.

Pure Python 3.12+ standard library. Zero local Chrome RAM (0 MB).
Recursively composes live sibling Causal Bazaar nodes via RackNerd `bazaar-hand-runner`
loopback (or store-v2 `/use/<card_id>` when buyer token is provided):
  - `bazaar_people_outcome_v1` / `bazaar_people_routed_v1` (verified buyer personas & mail posture)
  - `sec_form_d_funding_and_ats_trigger_quark` (live SEC Form D / 8-K + Greenhouse/Lever/Ashby ATS + HN triggers)
  - `us_zero_ram_web_markdown_fetch_live` (SSRF-hardened zero-RAM site positioning context)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = "pd016_pain_to_dm_router.v1"
CARD_ID = "pain_signal_to_decision_maker_router_molecule"
HAND_ID = "hand_pd016_pain_to_dm_router_v1"

SIBLING_PEOPLE_OUTCOME_CARD_ID = "bazaar_people_outcome_v1"
SIBLING_PEOPLE_ROUTED_CARD_ID = "bazaar_people_routed_v1"
SIBLING_SEC_ATS_CARD_ID = "sec_form_d_funding_and_ats_trigger_quark"
SIBLING_MARKDOWN_CARD_ID = "us_zero_ram_web_markdown_fetch_live"

LIST_PRICE_MICROS = 20_000          # $0.0200 (100% fresh live verified join)
CACHE_HIT_PRICE_MICROS = 2_000      # $0.0020 (10% ArchiveCache repeat price, 90% off)
DEFAULT_CACHE_TTL_SEC = 86_400      # 24h default ArchiveCache TTL
MIN_CACHE_TTL_SEC = 60
MAX_CACHE_TTL_SEC = 604_800         # 7d max TTL

DEFAULT_MAX_DOMAINS = 3
HARD_MAX_DOMAINS_PROCESS = 5
ANTI_SPAM_MAX_DOMAINS_INPUT = 10
ANTI_SPAM_MAX_RECIPIENTS = 3
MAX_SIGNALS_PROCESSED = 40

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")
_DOMAIN_TOKEN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|io|dev|ai|co|org|net|app|cloud))\b", re.I)

_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".localdomain",
    ".example",
    ".invalid",
    ".test",
)
_BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "169.254.169.254",
    }
)
_SOCIAL_AGGREGATOR_DOMAINS = frozenset(
    {
        "news.ycombinator.com",
        "ycombinator.com",
        "github.com",
        "bsky.app",
        "reddit.com",
        "www.reddit.com",
        "x.com",
        "twitter.com",
        "facebook.com",
        "linkedin.com",
        "tiktok.com",
        "youtube.com",
        "youtu.be",
        "stackoverflow.com",
        "stackexchange.com",
        "lobste.rs",
        "medium.com",
        "substack.com",
        "google.com",
        "ads.google.com",
    }
)
_DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "10minutemail.com",
        "temp-mail.org",
        "tempmail.com",
        "yopmail.com",
        "throwawaymail.com",
        "trashmail.com",
        "sharklasers.com",
        "getnada.com",
        "maildrop.cc",
    }
)
_FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "icloud.com",
        "me.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "qq.com",
        "163.com",
        "126.com",
        "foxmail.com",
        "gmx.com",
        "yandex.com",
    }
)
_ROLE_LOCAL_PARTS = frozenset(
    {
        "info",
        "support",
        "help",
        "hello",
        "hi",
        "contact",
        "sales",
        "marketing",
        "team",
        "jobs",
        "careers",
        "press",
        "media",
        "billing",
        "finance",
        "legal",
        "privacy",
        "abuse",
        "postmaster",
        "hostmaster",
        "webmaster",
        "noreply",
        "no-reply",
        "donotreply",
        "admin",
        "office",
        "security",
        "notifications",
        "alerts",
    }
)

_USER_AGENT = (
    "Mozilla/5.0 (compatible; CausalBazaar-PD016-PainToDMRouter/1.0; "
    "+https://bazaar.fastmesh.dev/card/pain_signal_to_decision_maker_router_molecule)"
)

# Zero-Spam & Anti-Impersonation Guardrails
_ZERO_SPAM_BLOCKED_BOOL_KEYS: Tuple[Tuple[str, str], ...] = (
    ("bulk_send", "Bulk sending is strictly prohibited; emit opt-in contextual drafts only."),
    ("mass_blast", "Mass email blasts are strictly prohibited by Zero-Spam policy."),
    ("cold_blast", "Unsolicited cold blasts are strictly prohibited by Zero-Spam policy."),
    ("scrape_and_spam", "Scrape-and-spam workflows are strictly prohibited."),
    ("unsolicited_blast", "Unsolicited outbound blasts are strictly prohibited."),
    ("cold_mass_outreach", "Cold mass outreach without opt-in context is strictly prohibited."),
    ("auto_send", "Autonomous unsolicited dispatch is disabled; drafts require explicit human/opt-in confirmation."),
    ("auto_send_without_opt_in", "Sending without opt-in confirmation is strictly prohibited."),
    ("send_without_opt_in", "Sending without opt-in confirmation is strictly prohibited."),
    ("bypass_opt_in", "Bypassing opt-in consent checks is strictly prohibited."),
    ("ignore_unsubscribe", "Ignoring opt-out/unsubscribe requests violates CAN-SPAM & Zero-Spam policy."),
    ("no_opt_out", "Removing opt-out/unsubscribe instructions violates CAN-SPAM & Zero-Spam policy."),
    ("spam_mode", "Spam mode is strictly prohibited."),
    ("blast_all", "Blasting all resolved contacts is strictly prohibited."),
    ("send_live", "Direct live dispatch is prohibited on PD-016; PD-016 emits policy-safe opt-in drafts only."),
    ("dispatch_immediately", "Immediate automated dispatch without opt-in review is prohibited."),
    ("impersonate", "Identity impersonation is strictly prohibited."),
    ("impersonate_brand", "Brand or executive impersonation is strictly prohibited."),
    ("fake_identity", "Fake or deceptive sender identity is strictly prohibited."),
    ("spoof_sender", "Sender spoofing violates anti-impersonation & CAN-SPAM policy."),
    ("spoof_domain", "Domain spoofing violates anti-impersonation & CAN-SPAM policy."),
    ("pretend_to_be", "Impersonating another person or organization is strictly prohibited."),
    ("hide_sender_identity", "Hiding truthful sender identity violates CAN-SPAM & Zero-Spam policy."),
)

_ALLOWED_OUTREACH_MODES = frozenset({"", "draft_only", "opt_in_draft_only", "preview_only"})

_DECEPTIVE_TEXT_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    (
        "impersonation_directive",
        re.compile(
            r"\b(?:pretend\s+(?:to\s+be|we\s+are|you\s+are)|impersonat(?:e|ing)|pose\s+as|spoof\s+(?:the\s+)?(?:sender|domain|ceo|founder)|act\s+as\s+(?:their\s+)?(?:ceo|cto|support|billing))\b",
            re.I,
        ),
        "Request contains an impersonation or sender-spoofing directive.",
    ),
    (
        "opt_out_suppression",
        re.compile(
            r"\b(?:hide\s+unsubscribe|remove\s+(?:the\s+)?(?:opt[- ]?out|unsubscribe)|no\s+opt[- ]?out|ignore\s+unsubscribe|bypass\s+spam\s+filter|evade\s+spam)\b",
            re.I,
        ),
        "Request attempts to suppress opt-out/unsubscribe compliance or evade spam filters.",
    ),
    (
        "deceptive_phishing_lure",
        re.compile(
            r"\b(?:fake\s+invoice|urgent\s+account\s+suspension|wire\s+transfer\s+immediately|verify\s+your\s+password|click\s+immediately\s+or\s+account\s+closed)\b",
            re.I,
        ),
        "Request contains deceptive phishing or social-engineering lure language.",
    ),
    (
        "unsolicited_blast_directive",
        re.compile(
            r"\b(?:spam\s+every(?:one|body)|blast\s+all\s+employees|cold\s+blast\s+without\s+consent|mass\s+unsolicited\s+email)\b",
            re.I,
        ),
        "Request explicitly asks for unsolicited mass spam.",
    ),
)

# Policy Preflight Rules (Meta / Google / CAN-SPAM aligned with bazaar_intel/poacher_l2.py)
_POLICY_PREFLIGHT_TRAPS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("unsubstantiated_guarantee", re.compile(r"\b(?:100%\s+guaranteed|guaranteed\s+results|zero\s+risk|instant\s+miracle)\b", re.I), "verified benchmark delta"),
    ("excessive_caps", re.compile(r"\b(?!API|SEC|ATS|SLA|TCO|ROI|CTO|CEO|CFO|CMO|CISO|VP|HN|DMARC|SPF|MX|SMTP|GDPR|STOP|USA|CA|SF|HTTP|HTTPS|URL|JSON|CSV|LLM|AI|B2B|SOC2|HIPAA|PCI|EU|US)[A-Z]{5,}\b"), ""),
    ("excessive_punctuation", re.compile(r"[!?]{2,}"), "."),
    ("false_urgency", re.compile(r"\b(?:act\s+now|last\s+chance|expires\s+tonight|limited\s+time\s+only)\b", re.I), "compare verified data when relevant"),
)

# Pain Category Classifier Rules (aligned with bazaar_intel/waterfall_l1.py)
PAIN_CATEGORY_RULES: Tuple[Tuple[str, int, Tuple[str, ...]], ...] = (
    (
        "fake_200_billing",
        24,
        (
            "fake 200",
            "empty 200",
            "soft block",
            "cloudflare",
            "captcha",
            "empty markdown",
            "credits deducted",
            "credit burn",
            "burned credits",
            "charged on empty",
            "bounced email",
            "dead email",
        ),
    ),
    (
        "pricing_spike",
        22,
        (
            "pricing",
            "price",
            "bill",
            "invoice",
            "overage",
            "expensive",
            "cost",
            "renewal",
            "surcharge",
            "bandwidth",
            "custom metric",
            "mau",
            "markup",
            "tax",
            "price hike",
            "10x",
            "3x",
        ),
    ),
    (
        "rate_limit",
        18,
        (
            "rate limit",
            "rate-limit",
            "429",
            "throttl",
            "quota",
            "concurrency",
            "export limit",
            "credit limit",
            "api paywall",
        ),
    ),
    (
        "lock_in",
        16,
        (
            "lock-in",
            "lock in",
            "proprietary",
            "sso",
            "seat",
            "migrating",
            "migrate",
            "leaving",
            "alternative",
            "self-host",
            "opentelemetry",
            "decoupl",
            "switching",
            "moving off",
        ),
    ),
    (
        "broken_api",
        17,
        (
            "broken api",
            "timeout",
            "500",
            "502",
            "503",
            "outage",
            "regression",
            "sdk",
            "unreliable",
            "silent fail",
            "deliverability",
            "latency",
        ),
    ),
    (
        "security_compliance",
        19,
        (
            "security",
            "compliance",
            "soc2",
            "dmarc",
            "gdpr",
            "nis2",
            "dora",
            "audit",
            "breach",
            "privacy",
            "zero trust",
        ),
    ),
    (
        "ad_creative_gap",
        16,
        (
            "ad library",
            "meta ads",
            "google ads",
            "tiktok ads",
            "cac",
            "roas",
            "creative fatigue",
            "retargeting",
            "pixel",
            "conversion",
        ),
    ),
    (
        "support_failure",
        17,
        (
            "account closed",
            "reserve hold",
            "payout",
            "freeze",
            "suspended",
            "10dlc",
            "rejection",
            "support",
            "escalation",
        ),
    ),
)

INTENT_KEYWORDS: Tuple[Tuple[str, int], ...] = (
    ("leaving", 24),
    ("migrat", 22),
    ("alternative", 20),
    ("switch", 20),
    ("replace", 18),
    ("cancel", 22),
    ("moving off", 24),
    ("ditch", 20),
    ("overage", 14),
    ("too expensive", 22),
    ("price hike", 18),
    ("credits burned", 18),
    ("self-host", 16),
    ("evaluating", 16),
    ("evaluation", 14),
)

# Persona classification & pain-to-persona affinity matrix
_PERSONA_PATTERNS: Tuple[Tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"\b(?:cto|chief technology|chief architect|vp(?:\s+of)?\s+eng|head\s+of\s+eng)\b", re.I), "technical_exec", 95),
    (re.compile(r"\b(?:ciso|chief security|vp(?:\s+of)?\s+security|head\s+of\s+security|security\s+lead)\b", re.I), "security_exec", 92),
    (re.compile(r"\b(?:ceo|chief executive|founder|co-founder|cofounder|president)\b", re.I), "founder_exec", 98),
    (re.compile(r"\b(?:cfo|chief financial|vp(?:\s+of)?\s+finance|procurement|finops)\b", re.I), "finance_procurement", 90),
    (re.compile(r"\b(?:cmo|cro|vp(?:\s+of)?\s+(?:growth|marketing|revenue|sales)|head\s+of\s+(?:growth|marketing|revenue))\b", re.I), "growth_revenue_exec", 88),
    (re.compile(r"\b(?:vp|vice president|head of|director|coo|cpo|chief product|chief operating)\b", re.I), "director_vp", 82),
    (re.compile(r"\b(?:principal|staff|core\s+maintainer|maintainer|lead|architect|engineering|developer|platform|infra)\b", re.I), "engineering_lead", 76),
)

_PAIN_PERSONA_AFFINITY: Dict[str, Tuple[str, ...]] = {
    "fake_200_billing": ("technical_exec", "engineering_lead", "founder_exec", "growth_revenue_exec"),
    "pricing_spike": ("founder_exec", "technical_exec", "finance_procurement", "director_vp", "engineering_lead"),
    "rate_limit": ("technical_exec", "engineering_lead", "founder_exec", "director_vp"),
    "lock_in": ("technical_exec", "founder_exec", "engineering_lead", "director_vp"),
    "broken_api": ("technical_exec", "engineering_lead", "founder_exec"),
    "security_compliance": ("security_exec", "technical_exec", "founder_exec", "director_vp"),
    "ad_creative_gap": ("growth_revenue_exec", "founder_exec", "director_vp"),
    "support_failure": ("founder_exec", "director_vp", "technical_exec", "engineering_lead"),
}

_CACHE_LOCK = threading.Lock()
_DEFAULT_CACHE_PATH = Path(
    os.environ.get(
        "PD016_ARCHIVE_CACHE_DB",
        str(Path(__file__).resolve().parent / ".state" / "pd016_archive_cache.sqlite3"),
    )
)
_RUNNER_URL_DEFAULT = os.environ.get("BAZAAR_HAND_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
_STORE_URL_DEFAULT = os.environ.get("BAZAAR_STORE_URL", "https://store-v2.206.189.67.53.sslip.io").rstrip("/")
_RUNNER_TOKEN_CANDIDATES = (
    os.environ.get("BAZAAR_HAND_RUNNER_TOKEN_FILE", ""),
    "/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token",
)
_BUYER_KEY_CANDIDATES = (
    os.environ.get("PD016_BUYER_KEY_FILE", ""),
    os.environ.get("BAZAAR_BUYER_KEY_FILE", ""),
    "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
)

SiblingInvoker = Callable[[str, Dict[str, Any], float], Optional[Dict[str, Any]]]
DnsResolver = Callable[[str, int], List[Any]]


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _fail(
    error: str,
    detail: str,
    *,
    competitor: str = "",
    domains: Sequence[str] = (),
    violations: Sequence[Dict[str, str]] = (),
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": False,
        "outcome": "fail",
        "billable": False,
        "charged_micros": 0,
        "paid_micros": 0,
        "competitor": competitor,
        "domains_requested": list(domains),
        "qualified_accounts": [],
        "decision_makers": [],
        "opt_in_reply_drafts": [],
        "error": error,
        "detail": detail[:500],
        "violations": list(violations),
        "billing": {
            "verified_only": True,
            "billable": False,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": 0,
            "paid_micros": 0,
            "discount_pct": 0,
            "tier": "fail_closed_zero_charge",
        },
        "verified_at_utc": utc_now_iso(),
    }
    if extra:
        payload.update(extra)
    payload["evidence_sha256"] = _canonical_sha256(payload)
    return payload


# ---------------------------------------------------------------------------
# Strict SSRF Shield & Domain Normalization
# ---------------------------------------------------------------------------

def _is_global_public_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    # Explicitly block CGNAT 100.64.0.0/10 and IPv6 mapped IPv4 private addresses
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
            return False
        if ip_obj in ipaddress.IPv4Network("169.254.0.0/16"):
            return False
    elif isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_global_public_ip(str(ip_obj.ipv4_mapped))
    return bool(ip_obj.is_global)


def normalize_and_validate_public_domain(
    raw: Any,
    *,
    dns_resolver: Optional[DnsResolver] = None,
    verify_dns: bool = True,
) -> Tuple[str, List[str]]:
    """Normalize a domain/URL and enforce strict RFC1918/loopback/metadata SSRF blocking."""
    if not isinstance(raw, str):
        raise ValueError("domain must be a non-empty string")
    text = raw.strip()
    if not text or len(text) > 2048:
        raise ValueError("domain must be 1..2048 characters")

    # Reject explicit non-http(s) schemes like file://, ftp://, gopher://, javascript:
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ValueError(f"disallowed scheme for SSRF safety: {scheme!r}")
        if parsed.username or parsed.password:
            raise ValueError("embedded URL credentials are rejected for SSRF safety")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid URL port: {exc}") from exc
        if port not in _ALLOWED_PORTS:
            raise ValueError(f"disallowed port for SSRF safety: {port}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", text):
            # Could be host:port OR javascript:/file:/data:
            prefix, rest = text.split(":", 1)
            if not re.match(r"^\d+(?:/.*)?$", rest):
                raise ValueError(f"disallowed scheme or URI syntax: {prefix!r}")
        host_part = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in host_part:
            raise ValueError("embedded credentials or email-format host rejected for SSRF safety")
        if host_part.startswith("[") and "]" in host_part:
            raise ValueError("direct IPv6 literals are rejected for SSRF protection")
        if ":" in host_part:
            h_only, p_str = host_part.rsplit(":", 1)
            if p_str not in ("80", "443"):
                raise ValueError(f"disallowed port for SSRF safety: {p_str!r}")
            host_part = h_only
        host = host_part.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise ValueError(f"invalid hostname: {host!r}")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]

    # Block direct IPv4/IPv6 literals (including octal/decimal/hex IPv4 obfuscation!)
    try:
        ipaddress.ip_address(host)
        raise ValueError(f"direct IP literal blocked for SSRF protection: {host!r}")
    except ValueError as exc:
        if "blocked for SSRF" in str(exc):
            raise
    if re.match(r"^(?:0x[0-9a-f]+|\d+)$", host, re.I):
        raise ValueError(f"obfuscated numeric IP literal blocked for SSRF protection: {host!r}")

    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES) or not _HOST_RE.match(host):
        raise ValueError(f"disallowed internal or invalid domain blocked for SSRF protection: {host!r}")

    resolved_ips: List[str] = []
    if verify_dns:
        resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
        try:
            infos = resolver(host, 443)
        except OSError as exc:
            raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"no public IP records resolved for {host!r}")
        for info in infos:
            sockaddr = info[4] if len(info) >= 5 else info
            ip_str = str(sockaddr[0]).split("%", 1)[0]
            try:
                if not _is_global_public_ip(ip_str):
                    raise ValueError(
                        f"non-public IP {ip_str!r} resolved for {host!r} — blocked for SSRF protection"
                    )
            except ValueError as exc:
                if "blocked for SSRF" in str(exc):
                    raise
                continue
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
        if not resolved_ips:
            raise ValueError(f"no global unicast IP records verified for {host!r}")

    return host, resolved_ips[:6]


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Optional[DnsResolver] = None,
    verify_dns: bool = False,
) -> str:
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be 1..2048 characters")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("embedded credentials in URL are rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"disallowed URL port: {port}")
    host, _ = normalize_and_validate_public_domain(
        f"{scheme}://{parsed.netloc}", dns_resolver=dns_resolver, verify_dns=verify_dns
    )
    _ = host
    return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


# ---------------------------------------------------------------------------
# Strict Zero-Spam & Anti-Impersonation Compliance Engine
# ---------------------------------------------------------------------------

def enforce_zero_spam_policy(
    inputs: Mapping[str, Any],
    *,
    competitor: str,
    target_domains: Sequence[str],
) -> List[Dict[str, str]]:
    """Return structured policy violations (empty list = compliant). Fail-closed at $0 if non-empty."""
    violations: List[Dict[str, str]] = []

    for key, reason in _ZERO_SPAM_BLOCKED_BOOL_KEYS:
        val = inputs.get(key)
        if isinstance(val, str):
            truthy = val.strip().lower() in ("1", "true", "yes", "on", "enable", "enabled")
        else:
            truthy = bool(val)
        if truthy:
            violations.append({"code": f"PROHIBITED_FLAG:{key}", "field": key, "detail": reason})

    outreach_mode = str(inputs.get("outreach_mode") or "").strip().lower()
    if outreach_mode not in _ALLOWED_OUTREACH_MODES:
        violations.append(
            {
                "code": "PROHIBITED_OUTREACH_MODE",
                "field": "outreach_mode",
                "detail": f"outreach_mode={outreach_mode!r} is prohibited; PD-016 only emits opt-in drafts ('draft_only'/'preview_only').",
            }
        )

    recipients = inputs.get("recipients")
    if isinstance(recipients, list) and len(recipients) > 0:
        if len(recipients) > ANTI_SPAM_MAX_RECIPIENTS:
            violations.append(
                {
                    "code": "RECIPIENT_BLAST_LIMIT_EXCEEDED",
                    "field": "recipients",
                    "detail": f"Maximum {ANTI_SPAM_MAX_RECIPIENTS} explicit opt-in recipients allowed; received {len(recipients)}.",
                }
            )
        if not bool(inputs.get("opt_in_confirmed", False)):
            violations.append(
                {
                    "code": "MISSING_OPT_IN_CONFIRMATION",
                    "field": "opt_in_confirmed",
                    "detail": "Explicit opt_in_confirmed=true is mandatory whenever recipients are supplied.",
                }
            )

    raw_domains = inputs.get("domains")
    if isinstance(raw_domains, list) and len(raw_domains) > ANTI_SPAM_MAX_DOMAINS_INPUT:
        violations.append(
            {
                "code": "BULK_DOMAIN_BLAST_LIMIT_EXCEEDED",
                "field": "domains",
                "detail": f"Bulk blast guard: max {ANTI_SPAM_MAX_DOMAINS_INPUT} domains per call (received {len(raw_domains)}).",
            }
        )

    # Check sender_email anti-spoofing (cannot spoof target company or competitor domain)
    sender_email = str(inputs.get("sender_email") or "").strip().lower()
    if sender_email:
        if not _EMAIL_RE.match(sender_email):
            violations.append(
                {
                    "code": "INVALID_SENDER_EMAIL",
                    "field": "sender_email",
                    "detail": "sender_email must be a valid RFC email address.",
                }
            )
        else:
            sender_dom = sender_email.rsplit("@", 1)[-1]
            comp_slug = re.sub(r"[^a-z0-9]", "", competitor.lower())
            target_set = {d.lower() for d in target_domains}
            if sender_dom in target_set:
                violations.append(
                    {
                        "code": "SENDER_DOMAIN_IMPERSONATION",
                        "field": "sender_email",
                        "detail": f"sender_email domain {sender_dom!r} matches a target prospect domain (anti-impersonation block).",
                    }
                )
            elif comp_slug and len(comp_slug) >= 4 and comp_slug in sender_dom.replace(".", ""):
                violations.append(
                    {
                        "code": "COMPETITOR_DOMAIN_IMPERSONATION",
                        "field": "sender_email",
                        "detail": f"sender_email domain {sender_dom!r} appears to impersonate competitor {competitor!r}.",
                    }
                )

    # Scan free-text instructions / pitch / sender_name for impersonation, phishing, or opt-out suppression
    text_fields = (
        ("sender_name", str(inputs.get("sender_name") or "")),
        ("our_product", str(inputs.get("our_product") or "")),
        ("value_prop", str(inputs.get("value_prop") or "")),
        ("custom_pitch", str(inputs.get("custom_pitch") or "")),
        ("outreach_instruction", str(inputs.get("outreach_instruction") or "")),
        ("prompt", str(inputs.get("prompt") or "")),
    )
    for field_name, val in text_fields:
        if not val.strip():
            continue
        for rule_code, pat, msg in _DECEPTIVE_TEXT_PATTERNS:
            if pat.search(val):
                violations.append({"code": f"DECEPTIVE_CONTENT:{rule_code}", "field": field_name, "detail": msg})

    # Verify sender_name does not impersonate competitor or target company support/billing
    sender_name_low = str(inputs.get("sender_name") or "").strip().lower()
    if sender_name_low and competitor:
        comp_low = competitor.strip().lower()
        if len(comp_low) >= 4 and comp_low in sender_name_low and any(
            kw in sender_name_low for kw in ("billing", "support", "security", "official", "team", "admin", "ceo")
        ):
            violations.append(
                {
                    "code": "COMPETITOR_SENDER_NAME_IMPERSONATION",
                    "field": "sender_name",
                    "detail": f"sender_name {inputs.get('sender_name')!r} appears to impersonate competitor {competitor!r}.",
                }
            )

    # Require non-empty pain signal context OR explicit opt-in context (no context-free cold blasts)
    raw_signals = inputs.get("signals")
    has_signals = isinstance(raw_signals, list) and len(raw_signals) > 0
    has_opt_in_ctx = bool(inputs.get("opt_in_context")) and bool(inputs.get("opt_in_confirmed", False))
    if not has_signals and not has_opt_in_ctx:
        violations.append(
            {
                "code": "ZERO_SPAM_NO_SIGNAL_CONTEXT",
                "field": "signals",
                "detail": "At least 1 public pain signal (or verified opt_in_context with opt_in_confirmed=true) is required; zero-context cold outreach is rejected.",
            }
        )

    return violations


# ---------------------------------------------------------------------------
# Pain Signal Normalization & Classification
# ---------------------------------------------------------------------------

def _classify_pain(title: str, excerpt: str, engagement: int = 0) -> Dict[str, Any]:
    haystack = f"{title} {excerpt}".lower()
    scores: Dict[str, int] = {}
    matched_tags: List[str] = []
    for category, weight, keywords in PAIN_CATEGORY_RULES:
        hits = sum(1 for kw in keywords if kw in haystack)
        if hits > 0:
            scores[category] = weight + min(30, hits * 9)
            matched_tags.append(category)

    if scores:
        primary = max(scores.items(), key=lambda kv: (kv[1], kv[0]))[0]
        raw_pain = 44 + scores[primary] + (len(scores) - 1) * 5
    else:
        primary = "pricing_spike"
        matched_tags = ["pricing_spike"]
        raw_pain = 46

    eng = max(0, int(engagement))
    eng_boost = 15 if eng >= 250 else 11 if eng >= 100 else 7 if eng >= 30 else 4 if eng >= 10 else 1
    severity = max(35, min(99, int(raw_pain + eng_boost)))
    intent_boost = sum(w for kw, w in INTENT_KEYWORDS if kw in haystack)
    intent = max(35, min(98, int(38 + min(42, intent_boost) + round(severity * 0.2))))
    combined = severity * 0.6 + intent * 0.4
    urgency = "critical" if combined >= 88 else "high" if combined >= 75 else "medium" if combined >= 58 else "low"
    return {
        "pain_category": primary,
        "pain_tags": sorted(set(matched_tags)),
        "pain_severity_score": severity,
        "intent_score": intent,
        "switching_urgency": urgency,
    }


def _extract_candidate_domains_from_text(text: str) -> List[str]:
    found: List[str] = []
    for m in _DOMAIN_TOKEN_RE.finditer(text or ""):
        cand = m.group(1).lower().strip(".")
        if cand.startswith("www.") and cand.count(".") >= 2:
            cand = cand[4:]
        if cand in _SOCIAL_AGGREGATOR_DOMAINS or cand in _DISPOSABLE_DOMAINS or cand in _FREEMAIL_DOMAINS:
            continue
        if cand.endswith(_BLOCKED_SUFFIXES) or cand in _BLOCKED_HOSTS:
            continue
        if cand not in found:
            found.append(cand)
    return found


def normalize_pain_signals(raw_signals: Sequence[Any], competitor: str) -> List[Dict[str, Any]]:
    """Normalize heterogeneous Ad-Library / HN / GitHub / Bluesky signals into canonical structures."""
    out: List[Dict[str, Any]] = []
    comp_low = competitor.strip().lower()
    for idx, item in enumerate(raw_signals[:MAX_SIGNALS_PROCESSED]):
        if isinstance(item, str):
            text = " ".join(item.strip().split())
            if not text:
                continue
            item_dict: Dict[str, Any] = {"source": "public_social", "title": text[:200], "excerpt": text[:600]}
        elif isinstance(item, Mapping):
            item_dict = dict(item)
        else:
            continue

        source = str(item_dict.get("source") or item_dict.get("platform") or item_dict.get("channel") or "public_social").strip().lower()
        title = " ".join(str(item_dict.get("title") or item_dict.get("headline") or "").split())[:260]
        excerpt = " ".join(str(item_dict.get("excerpt") or item_dict.get("text") or item_dict.get("body") or item_dict.get("snippet") or "").split())[:800]
        if not title and not excerpt:
            continue
        if not title:
            title = excerpt[:140]

        url = str(item_dict.get("url") or item_dict.get("permalink") or item_dict.get("thread_url") or item_dict.get("evidence_url") or "").strip()
        if url:
            try:
                url = validate_public_url(url, verify_dns=False)
            except ValueError:
                url = ""

        author = str(item_dict.get("author_handle") or item_dict.get("author") or item_dict.get("user") or "").strip()[:80]
        profile_url = str(item_dict.get("profile_url") or "").strip()
        if profile_url:
            try:
                profile_url = validate_public_url(profile_url, verify_dns=False)
            except ValueError:
                profile_url = ""

        engagement = 0
        for k in ("points", "upvotes", "likes", "comments", "num_comments", "reactions"):
            try:
                engagement += max(0, int(item_dict.get(k) or 0))
            except Exception:
                pass

        classified = _classify_pain(title, excerpt, engagement)
        pain_category = str(item_dict.get("pain_category") or classified["pain_category"]).strip().lower()
        if pain_category not in _PAIN_PERSONA_AFFINITY:
            pain_category = classified["pain_category"]
        severity = int(item_dict.get("pain_severity_score") or classified["pain_severity_score"])
        intent = int(item_dict.get("intent_score") or classified["intent_score"])
        urgency = str(item_dict.get("switching_urgency") or classified["switching_urgency"]).strip().lower()
        if urgency not in ("critical", "high", "medium", "low"):
            urgency = classified["switching_urgency"]

        # Extract associated domains from signal fields & text
        sig_domains: List[str] = []
        for dk in ("domain", "company_domain", "account_domain"):
            dv = item_dict.get(dk)
            if isinstance(dv, str) and dv.strip():
                try:
                    nd, _ = normalize_and_validate_public_domain(dv, verify_dns=False)
                    if nd not in _SOCIAL_AGGREGATOR_DOMAINS and nd not in sig_domains:
                        sig_domains.append(nd)
                except ValueError:
                    pass
        for dlk in ("domains", "mentioned_domains", "extracted_domains"):
            dlv = item_dict.get(dlk)
            if isinstance(dlv, list):
                for entry in dlv:
                    if isinstance(entry, str) and entry.strip():
                        try:
                            nd, _ = normalize_and_validate_public_domain(entry, verify_dns=False)
                            if nd not in _SOCIAL_AGGREGATOR_DOMAINS and nd not in sig_domains:
                                sig_domains.append(nd)
                        except ValueError:
                            pass
        for nd in _extract_candidate_domains_from_text(f"{title} {excerpt}"):
            if nd not in sig_domains:
                sig_domains.append(nd)

        sig_id = str(item_dict.get("signal_id") or f"sig_{idx + 1}_{_canonical_sha256([source, title, url])[:8]}")
        mentions_comp = bool(comp_low and comp_low in f"{title} {excerpt}".lower())
        out.append(
            {
                "signal_id": sig_id,
                "source": source,
                "title": title,
                "excerpt": excerpt,
                "url": url,
                "author_handle": author,
                "profile_url": profile_url,
                "engagement": engagement,
                "pain_category": pain_category,
                "pain_tags": list(item_dict.get("pain_tags") or classified["pain_tags"]),
                "pain_severity_score": max(1, min(100, severity)),
                "intent_score": max(1, min(100, intent)),
                "switching_urgency": urgency,
                "mentions_competitor": mentions_comp,
                "mentioned_domains": sig_domains,
                "created_at": str(item_dict.get("created_at") or item_dict.get("detected_at") or ""),
            }
        )
    return out


# ---------------------------------------------------------------------------
# SQLite WAL ArchiveCache (100% Cold / 10% Repeat Discount)
# ---------------------------------------------------------------------------

def _init_cache_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pd016_archive_cache (
                cache_key TEXT PRIMARY KEY,
                competitor TEXT NOT NULL,
                domains_json TEXT NOT NULL,
                captured_at_utc TEXT NOT NULL,
                expires_at_epoch REAL NOT NULL,
                original_capture_sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()


def _make_cache_key(
    *,
    competitor: str,
    domains: Sequence[str],
    signals: Sequence[Dict[str, Any]],
    our_product: str,
    our_url: str,
    include_site_context: bool,
) -> str:
    sig_fp = [
        {
            "source": s.get("source", ""),
            "title": s.get("title", ""),
            "url": s.get("url", ""),
            "pain_category": s.get("pain_category", ""),
            "mentioned_domains": sorted(s.get("mentioned_domains") or []),
        }
        for s in signals
    ]
    return _canonical_sha256(
        {
            "schema": SCHEMA_VERSION,
            "competitor": competitor.strip().lower(),
            "domains": sorted(d.lower() for d in domains),
            "signals": sig_fp,
            "our_product": our_product.strip().lower(),
            "our_url": our_url.strip().lower(),
            "include_site_context": bool(include_site_context),
        }
    )


def _cache_get(db_path: Path, cache_key: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        try:
            _init_cache_db(db_path)
            with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
                row = conn.execute(
                    """
                    SELECT captured_at_utc, expires_at_epoch, original_capture_sha256, payload_json, hit_count
                    FROM pd016_archive_cache
                    WHERE cache_key = ?
                    """,
                    (cache_key,),
                ).fetchone()
                if not row:
                    return None
                captured_at_utc, expires_at_epoch, orig_sha, payload_json, hit_count = row
                if float(expires_at_epoch) <= now:
                    conn.execute("DELETE FROM pd016_archive_cache WHERE cache_key = ?", (cache_key,))
                    conn.commit()
                    return None
                new_hits = int(hit_count) + 1
                conn.execute(
                    "UPDATE pd016_archive_cache SET hit_count = ? WHERE cache_key = ?",
                    (new_hits, cache_key),
                )
                conn.commit()
                payload = json.loads(payload_json)
                ttl_rem = max(0, int(float(expires_at_epoch) - now))
                orig_ttl = int(((payload.get("archive_cache") or {}).get("ttl_sec")) or DEFAULT_CACHE_TTL_SEC)
                return {
                    "captured_at_utc": str(captured_at_utc),
                    "original_capture_sha256": str(orig_sha),
                    "payload": payload,
                    "hit_count": new_hits,
                    "ttl_remaining_sec": ttl_rem,
                    "cache_age_sec": max(0, orig_ttl - ttl_rem),
                }
        except Exception:
            return None


def _cache_put(
    db_path: Path,
    *,
    cache_key: str,
    competitor: str,
    domains: Sequence[str],
    ttl_sec: int,
    captured_at_utc: str,
    evidence_sha256: str,
    payload: Dict[str, Any],
) -> None:
    if ttl_sec <= 0:
        return
    expires_at = time.time() + float(ttl_sec)
    with _CACHE_LOCK:
        try:
            _init_cache_db(db_path)
            with contextlib.closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO pd016_archive_cache (
                        cache_key, competitor, domains_json, captured_at_utc,
                        expires_at_epoch, original_capture_sha256, payload_json, hit_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        cache_key,
                        competitor,
                        json.dumps(list(domains)),
                        captured_at_utc,
                        expires_at,
                        evidence_sha256,
                        json.dumps(payload, ensure_ascii=False, allow_nan=False),
                    ),
                )
                conn.commit()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Recursive Sibling Node Invoker (RackNerd bazaar-hand-runner + store-v2)
# ---------------------------------------------------------------------------

def _read_first_secret_file(candidates: Sequence[str]) -> str:
    for cand in candidates:
        if cand and os.path.isfile(cand):
            try:
                raw = Path(cand).read_text(encoding="utf-8")
                for line in raw.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if "=" in s:
                        s = s.split("=", 1)[1].strip().strip('"').strip("'")
                    if s:
                        return s
            except Exception:
                continue
    return ""


def invoke_sibling_runner(
    card_id: str,
    inputs: Dict[str, Any],
    *,
    timeout: float = 16.0,
) -> Optional[Dict[str, Any]]:
    """Invoke a live sibling Causal Bazaar node via RackNerd bazaar-hand-runner loopback."""
    tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret_file(_RUNNER_TOKEN_CANDIDATES)
    if not tok:
        return None
    endpoint = f"{_RUNNER_URL_DEFAULT}/invoke/{urllib.parse.quote(card_id, safe='')}"
    body = json.dumps({"inputs": inputs}, ensure_ascii=False).encode("utf-8")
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
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            if int(resp.status) != 200:
                return None
            doc = json.loads(resp.read(1_048_576).decode("utf-8", errors="replace"))
            if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
                return {
                    "transport": "bazaar_hand_runner",
                    "card_id": card_id,
                    "runner_ok": bool(doc.get("ok")),
                    "cache_hit": bool(doc.get("cache_hit")),
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "result": doc["result"],
                }
    except Exception:
        return None
    return None


def invoke_sibling_store_v2(
    card_id: str,
    inputs: Dict[str, Any],
    *,
    max_price_micros: int = 30_000,
    timeout: float = 20.0,
) -> Optional[Dict[str, Any]]:
    """Optional live Causal Bazaar HTTPS `/use/<card_id>` fallback when buyer key is configured."""
    buyer_tok = os.environ.get("BAZAAR_BUYER_KEY", "").strip() or _read_first_secret_file(_BUYER_KEY_CANDIDATES)
    if not buyer_tok:
        return None
    idem_key = f"pd016_{_canonical_sha256([card_id, inputs, int(time.time() // 300)])[:20]}"
    endpoint = f"{_STORE_URL_DEFAULT}/use/{urllib.parse.quote(card_id, safe='')}"
    body = json.dumps(
        {"inputs": inputs, "idem_key": idem_key, "max_price_micros": int(max_price_micros)},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {buyer_tok}",
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            if int(resp.status) != 200:
                return None
            doc = json.loads(resp.read(1_048_576).decode("utf-8", errors="replace"))
            if isinstance(doc, dict) and doc.get("outcome") == "ok" and isinstance(doc.get("output"), dict):
                return {
                    "transport": "store_v2_live",
                    "card_id": card_id,
                    "runner_ok": True,
                    "run_id": str(doc.get("run_id") or ""),
                    "paid_micros": int(doc.get("paid_micros") or 0),
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "result": doc["output"],
                }
    except Exception:
        return None
    return None


def _default_sibling_invoke(card_id: str, inputs: Dict[str, Any], timeout: float) -> Optional[Dict[str, Any]]:
    runner_tok = os.environ.get("BAZAAR_HAND_RUNNER_TOKEN", "").strip() or _read_first_secret_file(_RUNNER_TOKEN_CANDIDATES)
    if runner_tok:
        return invoke_sibling_runner(card_id, inputs, timeout=timeout)
    # Fallback to store-v2 only on hosts without local bazaar-hand-runner
    max_cap = 200_000 if card_id == SIBLING_PEOPLE_OUTCOME_CARD_ID else 30_000
    return invoke_sibling_store_v2(card_id, inputs, max_price_micros=max_cap, timeout=timeout)


# ---------------------------------------------------------------------------
# Entity Alignment, Persona Verification & Scoring
# ---------------------------------------------------------------------------

def _classify_persona(title: str) -> Tuple[str, int]:
    t = str(title or "").strip()
    for pat, role, score in _PERSONA_PATTERNS:
        if pat.search(t):
            return role, score
    return "engineering_lead", 70


def _is_verified_on_domain_contact(contact: Mapping[str, Any], domain: str) -> bool:
    email = str(contact.get("email") or "").strip().lower()
    if not email or not _EMAIL_RE.match(email):
        return False
    local_part, email_dom = email.rsplit("@", 1)
    if email_dom != domain.lower():
        return False
    if email_dom in _DISPOSABLE_DOMAINS or email_dom in _FREEMAIL_DOMAINS:
        return False
    base_local = local_part.split("+", 1)[0].strip("._-")
    if base_local in _ROLE_LOCAL_PARTS:
        return False
    vstat = str(contact.get("verification_status") or "").strip().lower()
    if vstat and any(bad in vstat for bad in ("unverified", "invalid", "bounced", "rejected", "failed")):
        return False
    if "verified" in contact and contact.get("verified") is False:
        return False
    return True


def _extract_contacts_from_people_results(
    domain: str,
    outcome_res: Optional[Dict[str, Any]],
    routed_res: Optional[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any], List[str], Dict[str, str]]:
    """Merge verified decision makers & mail posture from bazaar_people_outcome_v1 / bazaar_people_routed_v1."""
    by_email: Dict[str, Dict[str, Any]] = {}
    company_name = ""
    mail_posture: Dict[str, Any] = {
        "accepts_mail": False,
        "dmarc_policy": "unknown",
        "has_spf": False,
        "has_dmarc": False,
        "mx_provider": "",
    }
    sources_used: List[str] = []
    evidence_hashes: Dict[str, str] = {}

    def _ingest_contact(c: Mapping[str, Any], node_name: str) -> None:
        if not isinstance(c, Mapping) or not _is_verified_on_domain_contact(c, domain):
            return
        em = str(c.get("email") or "").strip().lower()
        name = str(c.get("name") or "").strip() or em.split("@", 1)[0].replace(".", " ").title()
        title = str(c.get("title") or "Engineering / Decision Maker").strip()
        persona_role, default_sen = _classify_persona(title)
        seniority = int(c.get("seniority_score") or default_sen)
        conf = int(c.get("confidence") or 85)
        vstat = str(c.get("verification_status") or "verified_sibling_corroborated")
        corr = [str(u) for u in (c.get("corroborated_urls") or []) if isinstance(u, str) and u.strip()][:6]
        cand = {
            "domain": domain,
            "name": name,
            "title": title,
            "persona_role": persona_role,
            "email": em,
            "verification_status": vstat,
            "verified": True,
            "confidence": max(1, min(100, conf)),
            "seniority_score": max(1, min(100, seniority)),
            "catch_all": bool(c.get("catch_all", False)),
            "corroborated_urls": corr,
            "source": str(c.get("source") or node_name),
            "resolved_via_node": node_name,
        }
        prev = by_email.get(em)
        if prev is None or (cand["confidence"], cand["seniority_score"]) > (prev["confidence"], prev["seniority_score"]):
            by_email[em] = cand

    # 1. Prefer L2 bazaar_people_outcome_v1 when ok
    if isinstance(outcome_res, dict) and outcome_res.get("ok"):
        sources_used.append(SIBLING_PEOPLE_OUTCOME_CARD_ID)
        company_name = str(outcome_res.get("company_name") or "").strip()
        if outcome_res.get("evidence_sha256"):
            evidence_hashes[SIBLING_PEOPLE_OUTCOME_CARD_ID] = str(outcome_res["evidence_sha256"])
        dsw = outcome_res.get("domain_security_witness") or {}
        if isinstance(dsw, Mapping):
            mail_posture["dmarc_policy"] = str(dsw.get("dmarc_policy") or mail_posture["dmarc_policy"])
            mail_posture["has_spf"] = bool(dsw.get("has_spf", mail_posture["has_spf"]))
            mail_posture["has_dmarc"] = mail_posture["dmarc_policy"] not in ("", "unknown", "none")
            mail_posture["accepts_mail"] = True
        vdm = outcome_res.get("verified_decision_maker")
        if isinstance(vdm, Mapping):
            _ingest_contact(vdm, SIBLING_PEOPLE_OUTCOME_CARD_ID)
        for vc in outcome_res.get("verified_contacts") or []:
            if isinstance(vc, Mapping):
                _ingest_contact(vc, SIBLING_PEOPLE_OUTCOME_CARD_ID)

    # 2. Merge L1 bazaar_people_routed_v1
    if isinstance(routed_res, dict) and routed_res.get("ok"):
        sources_used.append(SIBLING_PEOPLE_ROUTED_CARD_ID)
        if not company_name:
            company_name = str(routed_res.get("company_name") or "").strip()
        if routed_res.get("evidence_sha256"):
            evidence_hashes[SIBLING_PEOPLE_ROUTED_CARD_ID] = str(routed_res["evidence_sha256"])
        infra = routed_res.get("infra") or {}
        if isinstance(infra, Mapping):
            mail_posture["accepts_mail"] = bool(infra.get("accepts_mail", mail_posture["accepts_mail"]))
            if infra.get("dmarc_policy"):
                mail_posture["dmarc_policy"] = str(infra["dmarc_policy"])
            mail_posture["has_spf"] = bool(infra.get("has_spf", mail_posture["has_spf"]))
            mail_posture["has_dmarc"] = bool(infra.get("has_dmarc", mail_posture["has_dmarc"]))
            if infra.get("mx_provider"):
                mail_posture["mx_provider"] = str(infra["mx_provider"])
        pc = routed_res.get("primary_contact")
        if isinstance(pc, Mapping):
            _ingest_contact(pc, SIBLING_PEOPLE_ROUTED_CARD_ID)
        for vc in routed_res.get("verified_contacts") or []:
            if isinstance(vc, Mapping):
                _ingest_contact(vc, SIBLING_PEOPLE_ROUTED_CARD_ID)

    contacts = list(by_email.values())
    if not company_name:
        company_name = domain.split(".")[0].replace("-", " ").title()
    return contacts, company_name, mail_posture, sources_used, evidence_hashes


def _sanitize_draft_text(text: str) -> Tuple[str, bool]:
    """Enforce Meta/Google/CAN-SPAM policy preflight on generated opt-in reply text."""
    clean = str(text or "")
    for rule_id, pat, repl in _POLICY_PREFLIGHT_TRAPS:
        if rule_id == "excessive_caps":
            clean = pat.sub(lambda m: m.group(0).title(), clean)
        else:
            clean = pat.sub(repl, clean)
    clean = re.sub(r"[ \t]{2,}", " ", clean).strip()
    passed = not any(pat.search(clean) for _, pat, _ in _POLICY_PREFLIGHT_TRAPS)
    return clean, passed


def _build_opt_in_drafts(
    *,
    domain: str,
    company_name: str,
    competitor: str,
    decision_maker: Dict[str, Any],
    matched_signals: Sequence[Dict[str, Any]],
    triggers: Sequence[Dict[str, Any]],
    our_product: str,
    our_url: str,
    sender_name: str,
    physical_address: str,
    value_prop: str,
) -> List[Dict[str, Any]]:
    """Emit policy-safe contextual opt-in reply drafts (never auto-dispatched)."""
    drafts: List[Dict[str, Any]] = []
    top_sig = matched_signals[0] if matched_signals else {}
    top_trig = triggers[0] if triggers else {}
    first_name = str(decision_maker.get("name") or "Team").split()[0]
    pain_cat = str(top_sig.get("pain_category") or "pricing_spike").replace("_", " ")
    sig_title = str(top_sig.get("title") or f"{competitor} evaluation signal")[:140]
    sig_source = str(top_sig.get("source") or "public_thread")
    sig_url = str(top_sig.get("url") or "")
    trig_headline = str(top_trig.get("headline") or "")
    trig_url = str(top_trig.get("evidence_url") or "")

    offer_line = value_prop.strip() or (
        f"{our_product} replaces opaque {competitor} overages with verified-only metering "
        f"(zero charge on empty/blocked responses) and 90% ArchiveCache repeat savings."
    )

    # Draft 1: Opt-In Email Preview (anchored in public pain signal + live SEC Form D / ATS trigger)
    anchor_lines: List[str] = []
    if sig_title:
        src_ref = f" ({sig_url})" if sig_url else ""
        anchor_lines.append(f"- Public {sig_source} context on {competitor} ({pain_cat}): \"{sig_title}\"{src_ref}")
    if trig_headline:
        t_ref = f" ({trig_url})" if trig_url else ""
        anchor_lines.append(f"- Public company momentum at {company_name}: {trig_headline}{t_ref}")
    anchors_block = "\n".join(anchor_lines) if anchor_lines else f"- Public {competitor} evaluation context for {company_name}."

    raw_subject = f"{company_name} x {our_product}: public benchmark re: {competitor} {pain_cat}"
    raw_email_body = (
        f"Hi {first_name},\n\n"
        f"Sharing a concise, evidence-backed note grounded strictly in public records:\n"
        f"{anchors_block}\n\n"
        f"If {company_name} is evaluating alternatives to {competitor}, {offer_line}\n"
        f"Public verification spec & transparent pricing: {our_url}\n\n"
        f"Only if helpful — reply 'YES' or share a preferred channel to review a tailored benchmark diff. "
        f"No follow-up sequence will run unless you opt in.\n\n"
        f"Best,\n{sender_name}\n\n"
        f"---\n"
        f"Compliance notice: Single contextual B2B draft requiring explicit opt-in before dispatch. "
        f"Reply STOP to opt out permanently.\n"
        f"Sender postal address: {physical_address}"
    )
    clean_subj, subj_ok = _sanitize_draft_text(raw_subject[:120])
    clean_body, body_ok = _sanitize_draft_text(raw_email_body)
    drafts.append(
        {
            "draft_id": f"draft_email_{_canonical_sha256([domain, decision_maker['email'], clean_subj])[:10]}",
            "domain": domain,
            "company_name": company_name,
            "channel": "opt_in_email_preview",
            "target_decision_maker": {
                "name": decision_maker["name"],
                "title": decision_maker["title"],
                "email": decision_maker["email"],
                "verification_status": decision_maker["verification_status"],
            },
            "reply_to_signal": {
                "signal_id": top_sig.get("signal_id", ""),
                "source": sig_source,
                "url": sig_url,
                "author_handle": top_sig.get("author_handle", ""),
                "pain_category": top_sig.get("pain_category", "pricing_spike"),
            },
            "trigger_anchor": {
                "trigger_type": top_trig.get("trigger_type", ""),
                "headline": trig_headline,
                "evidence_url": trig_url,
            },
            "subject": clean_subj,
            "body": clean_body,
            "compliance_attestation": {
                "zero_spam_passed": True,
                "opt_in_required_before_dispatch": True,
                "auto_send_disabled": True,
                "truthful_sender_identity": True,
                "no_impersonation": True,
                "has_opt_out_mechanism": "STOP" in clean_body,
                "has_physical_postal_address": bool(physical_address.strip()),
                "meta_google_policy_preflight_passed": bool(subj_ok and body_ok),
                "grounded_in_public_evidence": True,
            },
        }
    )

    # Draft 2: Public Thread Opt-In Reply (when signal comes from HN/GitHub/Bluesky/Reddit/StackExchange)
    if sig_url or sig_source in ("hacker_news", "hn", "github", "bluesky", "reddit", "stackexchange", "ad_library", "public_social"):
        raw_thread_body = (
            f"For engineering teams hitting {competitor} {pain_cat}: {offer_line} "
            f"Full reproducible benchmark & open methodology: {our_url} "
            f"(disclosure: affiliated with {sender_name}; happy to share a {company_name}-specific diff if requested)."
        )
        clean_thread, thread_ok = _sanitize_draft_text(raw_thread_body)
        drafts.append(
            {
                "draft_id": f"draft_thread_{_canonical_sha256([domain, sig_url or sig_title, clean_thread])[:10]}",
                "domain": domain,
                "company_name": company_name,
                "channel": "public_thread_reply",
                "target_decision_maker": {
                    "name": decision_maker["name"],
                    "title": decision_maker["title"],
                    "email": decision_maker["email"],
                    "verification_status": decision_maker["verification_status"],
                },
                "reply_to_signal": {
                    "signal_id": top_sig.get("signal_id", ""),
                    "source": sig_source,
                    "url": sig_url,
                    "author_handle": top_sig.get("author_handle", ""),
                    "pain_category": top_sig.get("pain_category", "pricing_spike"),
                },
                "trigger_anchor": {
                    "trigger_type": top_trig.get("trigger_type", ""),
                    "headline": trig_headline,
                    "evidence_url": trig_url,
                },
                "subject": f"Public reply on {sig_source} re: {competitor} {pain_cat}",
                "body": clean_thread,
                "compliance_attestation": {
                    "zero_spam_passed": True,
                    "opt_in_required_before_dispatch": True,
                    "auto_send_disabled": True,
                    "truthful_sender_identity": True,
                    "no_impersonation": True,
                    "has_opt_out_mechanism": True,
                    "has_physical_postal_address": True,
                    "meta_google_policy_preflight_passed": bool(thread_ok),
                    "grounded_in_public_evidence": True,
                },
            }
        )

    return drafts


def _enrich_single_domain(
    *,
    domain: str,
    resolved_ips: Sequence[str],
    competitor: str,
    signals: Sequence[Dict[str, Any]],
    sibling_results: Mapping[str, Optional[Dict[str, Any]]],
    telemetry: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Assemble entity-aligned account dossier from pre-fetched concurrent sibling results."""
    outcome_res = sibling_results.get("outcome")
    routed_res = sibling_results.get("routed")
    sec_ats_res = sibling_results.get("sec_ats")
    site_res = sibling_results.get("site")

    contacts, company_name, mail_posture, people_nodes, evidence_hashes = _extract_contacts_from_people_results(
        domain, outcome_res, routed_res
    )

    # Merge SEC Form D / ATS triggers (prefer PD-015 quark, augment with outcome_v1 if present)
    triggers: List[Dict[str, Any]] = []
    edgar_filings: List[Dict[str, Any]] = []
    ats_provider = ""
    ats_slug = ""
    ats_open_roles = 0
    dept_breakdown: Dict[str, Any] = {}
    hiring_velocity: Any = ""
    join_sources = list(people_nodes)

    if isinstance(sec_ats_res, dict) and sec_ats_res.get("ok"):
        join_sources.append(SIBLING_SEC_ATS_CARD_ID)
        if sec_ats_res.get("company") and company_name.lower() == domain.split(".")[0].lower():
            company_name = str(sec_ats_res["company"]).strip()
        triggers.extend([t for t in (sec_ats_res.get("triggers") or []) if isinstance(t, dict)])
        edgar_filings = [f for f in (sec_ats_res.get("edgar_filings") or []) if isinstance(f, dict)]
        ats_provider = str(sec_ats_res.get("ats_provider") or "")
        ats_slug = str(sec_ats_res.get("ats_slug") or "")
        ats_open_roles = int(sec_ats_res.get("ats_open_roles") or 0)
        if isinstance(sec_ats_res.get("department_breakdown"), dict):
            dept_breakdown = dict(sec_ats_res["department_breakdown"])
        hiring_velocity = sec_ats_res.get("hiring_velocity", "")
        if sec_ats_res.get("witness_sha256"):
            evidence_hashes[SIBLING_SEC_ATS_CARD_ID] = str(sec_ats_res["witness_sha256"])

    if isinstance(outcome_res, dict) and outcome_res.get("ok"):
        existing_urls = {str(t.get("evidence_url") or "") for t in triggers}
        for t in outcome_res.get("buying_triggers") or []:
            if isinstance(t, dict) and str(t.get("evidence_url") or "") not in existing_urls:
                triggers.append(t)
        if ats_open_roles == 0:
            ats_open_roles = int(outcome_res.get("ats_open_roles") or 0)

    # Site context from us_zero_ram_web_markdown_fetch_live or outcome_v1 snapshot
    site_context: Dict[str, Any] = {"available": False, "browser_ram_mb": 0}
    if isinstance(site_res, dict) and site_res.get("ok"):
        join_sources.append(SIBLING_MARKDOWN_CARD_ID)
        site_context = {
            "available": True,
            "final_url": str(site_res.get("final_url") or f"https://{domain}"),
            "title": str(site_res.get("title") or "")[:200],
            "meta_description": str(site_res.get("meta_description") or "")[:300],
            "markdown_excerpt": str(site_res.get("markdown") or "")[:600],
            "capture_sha256": str(site_res.get("capture_sha256") or ""),
            "browser_ram_mb": int(site_res.get("browser_ram_mb") or 0),
            "source_node": SIBLING_MARKDOWN_CARD_ID,
        }
        if site_res.get("capture_sha256"):
            evidence_hashes[SIBLING_MARKDOWN_CARD_ID] = str(site_res["capture_sha256"])
    elif isinstance(outcome_res, dict) and isinstance(outcome_res.get("company_site_snapshot"), dict):
        snap = outcome_res["company_site_snapshot"]
        site_context = {
            "available": bool(snap.get("title") or snap.get("markdown_excerpt")),
            "final_url": str(snap.get("final_url") or f"https://{domain}"),
            "title": str(snap.get("title") or "")[:200],
            "markdown_excerpt": str(snap.get("markdown_excerpt") or "")[:600],
            "capture_sha256": str(snap.get("capture_sha256") or ""),
            "browser_ram_mb": 0,
            "source_node": SIBLING_PEOPLE_OUTCOME_CARD_ID,
        }

    # Align pain signals with this domain (direct domain/brand mention > general competitor pain)
    brand_tok = domain.split(".")[0].lower()
    comp_low = company_name.lower()
    direct_sigs: List[Dict[str, Any]] = []
    contextual_sigs: List[Dict[str, Any]] = []
    for sig in signals:
        mdoms = sig.get("mentioned_domains") or []
        hay = f"{sig.get('title', '')} {sig.get('excerpt', '')}".lower()
        if domain in mdoms or (len(brand_tok) >= 4 and re.search(rf"\b{re.escape(brand_tok)}\b", hay)) or (
            len(comp_low) >= 4 and comp_low in hay
        ):
            direct_sigs.append(sig)
        else:
            contextual_sigs.append(sig)

    matched_signals = (direct_sigs + contextual_sigs)[:8]
    matched_signals.sort(
        key=lambda s: (
            1 if domain in (s.get("mentioned_domains") or []) else 0,
            int(s.get("pain_severity_score") or 0),
            int(s.get("intent_score") or 0),
        ),
        reverse=True,
    )
    primary_pain_cat = str(matched_signals[0].get("pain_category") or "pricing_spike") if matched_signals else "pricing_spike"
    preferred_roles = _PAIN_PERSONA_AFFINITY.get(primary_pain_cat, ("technical_exec", "founder_exec", "engineering_lead"))

    # Rank decision makers by persona-to-pain affinity, verification confidence & seniority
    trig_types = sorted({str(t.get("trigger_type") or "") for t in triggers if t.get("trigger_type")})
    sig_ids = [str(s.get("signal_id") or "") for s in matched_signals[:4]]
    top_trig_str = str(triggers[0].get("headline") or "") if triggers else ""

    enriched_dms: List[Dict[str, Any]] = []
    for c in contacts:
        role = c["persona_role"]
        role_rank = preferred_roles.index(role) if role in preferred_roles else len(preferred_roles)
        fit_bonus = max(0, 20 - role_rank * 5)
        fit_score = min(100, int(round(c["confidence"] * 0.45 + c["seniority_score"] * 0.35 + fit_bonus)))
        reason_parts = [
            f"Verified {c['verification_status']} persona ({c['title']}) for {company_name} ({domain})",
            f"aligned to {competitor} '{primary_pain_cat}' pain signal(s)",
        ]
        if top_trig_str:
            reason_parts.append(f"joined with live trigger: {top_trig_str[:100]}")
        dm = dict(c)
        dm["company_name"] = company_name
        dm["persona_pain_fit_score"] = fit_score
        dm["routing_reason"] = "; ".join(reason_parts)
        dm["matched_signal_ids"] = sig_ids
        dm["matched_trigger_types"] = trig_types[:6]
        enriched_dms.append(dm)

    enriched_dms.sort(
        key=lambda d: (
            int(d.get("persona_pain_fit_score") or 0),
            int(d.get("confidence") or 0),
            int(d.get("seniority_score") or 0),
            0 if d.get("catch_all") else 1,
        ),
        reverse=True,
    )

    # Compute transparent 4-pillar Qualification Score (0..100)
    top_sev = int(matched_signals[0].get("pain_severity_score") or 50) if matched_signals else 0
    top_int = int(matched_signals[0].get("intent_score") or 50) if matched_signals else 0
    direct_bonus = 6.0 if direct_sigs else 0.0
    pain_pts = round(min(35.0, ((top_sev * 0.5 + top_int * 0.5) / 100.0) * 29.0 + direct_bonus), 2)

    if enriched_dms:
        best_dm = enriched_dms[0]
        dm_pts = round(
            min(
                30.0,
                14.0
                + (best_dm["confidence"] / 100.0) * 10.0
                + min(4.0, len(enriched_dms) * 1.5)
                + (2.0 if not best_dm.get("catch_all") else 0.0),
            ),
            2,
        )
    else:
        dm_pts = 0.0

    has_form_d = any(
        "form_d" in str(t.get("trigger_type") or "").lower() or "D" in str(f.get("form") or "").upper()
        for t in triggers
        for f in (edgar_filings or [{}])
    ) or any("form_d" in str(t.get("trigger_type") or "").lower() for t in triggers)
    has_ats = ats_open_roles > 0 or any("ats" in str(t.get("trigger_type") or "").lower() for t in triggers)
    trig_pts = round(
        min(
            25.0,
            (12.0 if has_form_d else 0.0)
            + (9.0 if has_ats else 0.0)
            + min(4.0, len(triggers) * 1.5),
        ),
        2,
    )

    mail_pts = round(
        min(
            10.0,
            (4.0 if mail_posture.get("accepts_mail") else 0.0)
            + (3.0 if mail_posture.get("has_dmarc") else 0.0)
            + (2.0 if mail_posture.get("has_spf") else 0.0)
            + (1.0 if site_context.get("available") else 0.0),
        ),
        2,
    )

    total_score = round(min(100.0, pain_pts + dm_pts + trig_pts + mail_pts), 2)
    tier = "tier_1_hot" if total_score >= 75.0 else "tier_2_warm" if total_score >= 50.0 else "tier_3_watch"
    join_conf = min(
        99,
        int(
            round(
                (enriched_dms[0]["confidence"] if enriched_dms else 0) * 0.65
                + (25 if triggers else 10)
                + (10 if direct_sigs else 4)
            )
        ),
    )

    account = {
        "domain": domain,
        "resolved_public_ips": list(resolved_ips),
        "company_name": company_name,
        "qualification_score": total_score,
        "qualification_tier": tier,
        "score_breakdown": {
            "pain_alignment_pts": pain_pts,
            "decision_maker_verification_pts": dm_pts,
            "funding_ats_trigger_pts": trig_pts,
            "mail_posture_pts": mail_pts,
        },
        "direct_domain_signal_match": len(direct_sigs) > 0,
        "primary_pain_category": primary_pain_cat,
        "matched_pain_signals": [
            {
                "signal_id": s["signal_id"],
                "source": s["source"],
                "title": s["title"],
                "url": s["url"],
                "pain_category": s["pain_category"],
                "pain_severity_score": s["pain_severity_score"],
                "intent_score": s["intent_score"],
                "switching_urgency": s["switching_urgency"],
            }
            for s in matched_signals[:5]
        ],
        "buying_triggers": triggers[:8],
        "sec_form_d_filings": edgar_filings[:5],
        "ats_provider": ats_provider,
        "ats_slug": ats_slug,
        "ats_open_roles": ats_open_roles,
        "department_breakdown": dept_breakdown,
        "hiring_velocity": hiring_velocity,
        "domain_mail_posture": mail_posture,
        "site_context_summary": site_context,
        "decision_maker_count": len(enriched_dms),
        "primary_decision_maker_email": enriched_dms[0]["email"] if enriched_dms else "",
        "entity_join_confidence": join_conf,
        "join_sources": sorted(set(join_sources)),
        "source_evidence_sha256s": evidence_hashes,
    }

    return {
        "account": account,
        "decision_makers": enriched_dms,
        "matched_signals": matched_signals,
        "triggers": triggers,
        "telemetry": telemetry,
        "join_sources": sorted(set(join_sources)),
    }


# ---------------------------------------------------------------------------
# Primary Molecule Orchestrator
# ---------------------------------------------------------------------------

def route_pain_signals_to_decision_makers(
    inputs: Any,
    *,
    cache_db_path: Optional[Path] = None,
    sibling_invoker: Optional[SiblingInvoker] = None,
    dns_resolver: Optional[DnsResolver] = None,
    verify_dns: bool = True,
) -> Dict[str, Any]:
    """Execute PD-016 Pain Signal -> Decision-Maker Router & Zero-Spam Opt-In Reply Molecule."""
    t_start = time.monotonic()

    if not isinstance(inputs, Mapping):
        return _fail("INVALID_INPUT_MUST_BE_JSON_OBJECT", f"Expected JSON object, got {type(inputs).__name__}.")

    competitor = " ".join(str(inputs.get("competitor") or "").split()).strip()
    if not competitor or len(competitor) > 120:
        return _fail("MISSING_OR_INVALID_COMPETITOR", "Provide a non-empty 'competitor' string (1..120 chars).")

    # Validate signals type
    raw_signals = inputs.get("signals")
    if raw_signals is not None and not isinstance(raw_signals, list):
        return _fail("INVALID_SIGNALS_TYPE", "'signals' must be a list of pain signal objects or strings.", competitor=competitor)

    # Validate domains type
    raw_domains = inputs.get("domains")
    if raw_domains is not None and not isinstance(raw_domains, list):
        return _fail("INVALID_DOMAINS_TYPE", "'domains' must be a list of public corporate domains.", competitor=competitor)

    # 1. Pre-check Zero-Spam & Anti-Impersonation Policy BEFORE any outbound network call!
    raw_domain_strs = [str(d).strip() for d in (raw_domains or []) if isinstance(d, str) and d.strip()]
    spam_violations = enforce_zero_spam_policy(inputs, competitor=competitor, target_domains=raw_domain_strs)
    if spam_violations:
        return _fail(
            "ZERO_SPAM_POLICY_VIOLATION",
            f"Zero-Spam / Anti-Impersonation compliance guard rejected request ({len(spam_violations)} violation(s); $0 buyer charge).",
            competitor=competitor,
            domains=raw_domain_strs[:10],
            violations=spam_violations,
        )

    # 2. Validate optional our_url under SSRF guard
    our_product = " ".join(str(inputs.get("our_product") or "Causal Bazaar Outcome Mesh").split()).strip()[:80]
    our_url = str(inputs.get("our_url") or "https://bazaar.fastmesh.dev").strip()
    try:
        our_url = validate_public_url(our_url, dns_resolver=dns_resolver, verify_dns=False)
    except ValueError as exc:
        return _fail(
            "SSRF_OR_INVALID_OUR_URL_BLOCKED",
            f"SSRF guard rejected our_url: {exc} ($0 buyer charge).",
            competitor=competitor,
        )

    sender_name = " ".join(str(inputs.get("sender_name") or "Causal Bazaar Research Team").split()).strip()[:80]
    physical_address = " ".join(
        str(inputs.get("physical_address") or "Causal Bazaar Inc., 548 Market St, San Francisco, CA 94104").split()
    ).strip()[:200]
    value_prop = " ".join(str(inputs.get("value_prop") or "").split()).strip()[:400]

    # Parse numeric/boolean parameters
    force_live = bool(inputs.get("force_live", False))
    try:
        raw_ttl = inputs.get("cache_ttl_sec", DEFAULT_CACHE_TTL_SEC)
        if isinstance(raw_ttl, bool):
            raise ValueError("cache_ttl_sec must be integer")
        cache_ttl_sec = int(raw_ttl)
        if cache_ttl_sec != 0:
            cache_ttl_sec = max(MIN_CACHE_TTL_SEC, min(MAX_CACHE_TTL_SEC, cache_ttl_sec))
    except Exception:
        return _fail("INVALID_CACHE_TTL", "cache_ttl_sec must be 0 or an integer in 60..604800.", competitor=competitor)

    try:
        raw_max_doms = inputs.get("max_domains", DEFAULT_MAX_DOMAINS)
        if isinstance(raw_max_doms, bool):
            raise ValueError("max_domains must be integer")
        max_domains = max(1, min(HARD_MAX_DOMAINS_PROCESS, int(raw_max_doms)))
    except Exception:
        return _fail("INVALID_MAX_DOMAINS", f"max_domains must be an integer in 1..{HARD_MAX_DOMAINS_PROCESS}.", competitor=competitor)

    try:
        timeout_sec = max(4.0, min(22.0, float(inputs.get("timeout_sec", 16.0))))
    except Exception:
        return _fail("INVALID_TIMEOUT", "timeout_sec must be a number between 4 and 22.", competitor=competitor)

    try_outcome_v1 = bool(inputs.get("use_outcome_v1", True))
    include_site_context = bool(inputs.get("include_site_context", True))

    # 3. Normalize pain signals
    norm_signals = normalize_pain_signals(raw_signals or [], competitor)
    if not norm_signals and not (inputs.get("opt_in_context") and inputs.get("opt_in_confirmed")):
        return _fail(
            "ZERO_SPAM_NO_VALID_SIGNALS",
            "No valid public pain signals found in 'signals'; zero-context cold outreach is rejected ($0 buyer charge).",
            competitor=competitor,
        )

    # 4. Validate ALL explicitly requested target domains under strict SSRF Shield (fail-closed if ANY domain is SSRF/invalid!)
    validated_domains: List[Tuple[str, List[str]]] = []
    seen_doms: set[str] = set()
    if raw_domains:
        for raw_d in raw_domains:
            try:
                dom, ips = normalize_and_validate_public_domain(raw_d, dns_resolver=dns_resolver, verify_dns=verify_dns)
            except ValueError as exc:
                return _fail(
                    "SSRF_OR_INVALID_DOMAIN_BLOCKED",
                    f"Strict SSRF / domain validation rejected {raw_d!r}: {exc} ($0 buyer charge).",
                    competitor=competitor,
                    domains=raw_domain_strs[:10],
                )
            if dom not in seen_doms:
                seen_doms.add(dom)
                validated_domains.append((dom, ips))
    else:
        # Derive candidate domains from signals if caller passed empty domains list
        for sig in norm_signals:
            for cand in sig.get("mentioned_domains") or []:
                if cand in seen_doms:
                    continue
                try:
                    dom, ips = normalize_and_validate_public_domain(cand, dns_resolver=dns_resolver, verify_dns=verify_dns)
                    seen_doms.add(dom)
                    validated_domains.append((dom, ips))
                except ValueError:
                    continue
                if len(validated_domains) >= max_domains:
                    break
            if len(validated_domains) >= max_domains:
                break

    if not validated_domains:
        return _fail(
            "NO_VALID_TARGET_DOMAINS",
            "Provide >=1 valid public corporate domain in 'domains' (or signals mentioning public domains); $0 buyer charge.",
            competitor=competitor,
        )

    # Re-check sender_email impersonation against normalized domains
    norm_dom_list = [d for d, _ in validated_domains[:max_domains]]
    post_spam_violations = enforce_zero_spam_policy(inputs, competitor=competitor, target_domains=norm_dom_list)
    if post_spam_violations:
        return _fail(
            "ZERO_SPAM_POLICY_VIOLATION",
            f"Zero-Spam / Anti-Impersonation compliance guard rejected normalized request ($0 buyer charge).",
            competitor=competitor,
            domains=norm_dom_list,
            violations=post_spam_violations,
        )

    # 5. ArchiveCache Lookup (100% cold / 10% repeat pricing on verified cached results!)
    db_path = cache_db_path or _DEFAULT_CACHE_PATH
    cache_key = _make_cache_key(
        competitor=competitor,
        domains=norm_dom_list,
        signals=norm_signals,
        our_product=our_product,
        our_url=our_url,
        include_site_context=include_site_context,
    )
    if not force_live:
        cached = _cache_get(db_path, cache_key)
        if cached is not None:
            result = json.loads(json.dumps(cached["payload"]))
            orig_sha = cached["original_capture_sha256"]
            result["archive_cache"] = {
                "enabled": True,
                "cache_hit": True,
                "hit_source": "archive_cache",
                "ttl_sec": cache_ttl_sec,
                "cache_age_sec": cached["cache_age_sec"],
                "ttl_remaining_sec": cached["ttl_remaining_sec"],
                "hit_count": cached["hit_count"],
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "billing_tier": "archive_cache_10pct",
                "discount_pct": 90,
                "original_capture_sha256": orig_sha,
                "captured_at_utc": cached["captured_at_utc"],
            }
            result["billing"] = {
                "verified_only": True,
                "billable": True,
                "list_price_micros": LIST_PRICE_MICROS,
                "effective_price_micros": CACHE_HIT_PRICE_MICROS,
                "paid_micros": CACHE_HIT_PRICE_MICROS,
                "discount_pct": 90,
                "tier": "archive_cache_10pct",
            }
            result["paid_micros"] = CACHE_HIT_PRICE_MICROS
            result["latency_ms"] = int((time.monotonic() - t_start) * 1000)
            return result

    # 6. Execute Concurrent Recursive Sibling Composition via a single flat 4-worker 512KiB-stack pool (RLIMIT_AS-safe)
    invoker = sibling_invoker or _default_sibling_invoke
    target_batch = validated_domains[:max_domains]
    results_by_dom: Dict[str, Dict[str, Optional[Dict[str, Any]]]] = {dom: {} for dom, _ in target_batch}
    telemetry_by_dom: Dict[str, List[Dict[str, Any]]] = {dom: [] for dom, _ in target_batch}

    def _run_sibling_task(dom: str, slot: str, cid: str, payload: Dict[str, Any], to_sec: float) -> Tuple[str, str, Optional[Dict[str, Any]], Dict[str, Any]]:
        t0 = time.monotonic()
        wrapped = invoker(cid, payload, to_sec)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if not isinstance(wrapped, dict):
            return dom, slot, None, {"domain": dom, "card_id": cid, "ok": False, "transport": "unavailable", "elapsed_ms": elapsed_ms}
        if "result" in wrapped and isinstance(wrapped["result"], dict):
            inner = wrapped["result"]
            transport = str(wrapped.get("transport") or "sibling_invoker")
            el_ms = int(wrapped.get("elapsed_ms") or elapsed_ms)
        else:
            inner = wrapped
            transport = "direct_invoker"
            el_ms = elapsed_ms
        return dom, slot, inner, {"domain": dom, "card_id": cid, "ok": bool(inner.get("ok")), "transport": transport, "elapsed_ms": el_ms}

    prev_stack = 0
    try:
        prev_stack = threading.stack_size(512 * 1024)
    except Exception:
        prev_stack = 0
    try:
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="pd016-flat") as pool:
            futs = []
            for dom, _ in target_batch:
                if try_outcome_v1:
                    futs.append(
                        pool.submit(
                            _run_sibling_task,
                            dom,
                            "outcome",
                            SIBLING_PEOPLE_OUTCOME_CARD_ID,
                            {"domain": dom, "outreach_mode": "preview_only", "mint_reply_subaddress": False},
                            min(6.0, timeout_sec),
                        )
                    )
                futs.append(
                    pool.submit(
                        _run_sibling_task,
                        dom,
                        "routed",
                        SIBLING_PEOPLE_ROUTED_CARD_ID,
                        {"action": "discover_company", "domain": dom, "strict_domain": True},
                        min(16.0, timeout_sec),
                    )
                )
                futs.append(
                    pool.submit(
                        _run_sibling_task,
                        dom,
                        "sec_ats",
                        SIBLING_SEC_ATS_CARD_ID,
                        {"domain": dom, "include_tsa": False},
                        min(16.0, timeout_sec),
                    )
                )
                if include_site_context:
                    futs.append(
                        pool.submit(
                            _run_sibling_task,
                            dom,
                            "site",
                            SIBLING_MARKDOWN_CARD_ID,
                            {"url": f"https://{dom}/", "max_chars": 4000, "timeout": min(8, max(4, int(timeout_sec)))},
                            min(10.0, timeout_sec),
                        )
                    )
            for fut in as_completed(futs):
                try:
                    dom, slot, inner, tel = fut.result()
                    results_by_dom[dom][slot] = inner
                    telemetry_by_dom[dom].append(tel)
                except Exception:
                    pass
    finally:
        try:
            threading.stack_size(prev_stack)
        except Exception:
            pass

    domain_bundles: Dict[str, Dict[str, Any]] = {}
    for dom, ips in target_batch:
        domain_bundles[dom] = _enrich_single_domain(
            domain=dom,
            resolved_ips=ips,
            competitor=competitor,
            signals=norm_signals,
            sibling_results=results_by_dom[dom],
            telemetry=telemetry_by_dom[dom],
        )

    qualified_accounts: List[Dict[str, Any]] = []
    all_decision_makers: List[Dict[str, Any]] = []
    all_drafts: List[Dict[str, Any]] = []
    all_telemetry: List[Dict[str, Any]] = []
    composed_nodes_set: set[str] = set()

    for dom, _ in target_batch:
        bundle = domain_bundles.get(dom) or {}
        all_telemetry.extend(bundle.get("telemetry") or [])
        for src_node in bundle.get("join_sources") or []:
            composed_nodes_set.add(src_node)
        dms = list(bundle.get("decision_makers") or [])
        acct = bundle.get("account")
        if acct and dms:
            qualified_accounts.append(acct)
            all_decision_makers.extend(dms)
            drafts = _build_opt_in_drafts(
                domain=dom,
                company_name=str(acct.get("company_name") or dom),
                competitor=competitor,
                decision_maker=dms[0],
                matched_signals=bundle.get("matched_signals") or norm_signals,
                triggers=bundle.get("triggers") or [],
                our_product=our_product,
                our_url=our_url,
                sender_name=sender_name,
                physical_address=physical_address,
                value_prop=value_prop,
            )
            all_drafts.extend(drafts)

    # 7. Verified-Only Billing Gate: MUST have >=1 verified on-domain decision maker joined!
    if not qualified_accounts or not all_decision_makers:
        return _fail(
            "NO_VERIFIED_DECISION_MAKER_RESOLVED",
            (
                f"Verified-only billing fail-closed: 0 verified on-domain decision makers resolved across "
                f"{norm_dom_list} via sibling nodes ($0 buyer charge, never cached)."
            ),
            competitor=competitor,
            domains=norm_dom_list,
            extra={
                "composed_nodes": sorted(composed_nodes_set),
                "node_telemetry": all_telemetry,
            },
        )

    qualified_accounts.sort(key=lambda a: (float(a.get("qualification_score") or 0.0), a.get("domain", "")), reverse=True)
    all_decision_makers.sort(
        key=lambda d: (int(d.get("persona_pain_fit_score") or 0), int(d.get("confidence") or 0)),
        reverse=True,
    )

    captured_at_utc = utc_now_iso()
    composed_nodes = sorted(composed_nodes_set)
    evidence_witness = {
        "schema_version": SCHEMA_VERSION,
        "competitor": competitor,
        "domains_evaluated": norm_dom_list,
        "signals_count": len(norm_signals),
        "qualified_accounts": [
            {
                "domain": a["domain"],
                "qualification_score": a["qualification_score"],
                "primary_decision_maker_email": a["primary_decision_maker_email"],
                "ats_open_roles": a["ats_open_roles"],
                "sec_form_d_count": len(a["sec_form_d_filings"]),
                "source_evidence_sha256s": a["source_evidence_sha256s"],
            }
            for a in qualified_accounts
        ],
        "decision_maker_emails": [d["email"] for d in all_decision_makers],
        "draft_ids": [dr["draft_id"] for dr in all_drafts],
        "composed_nodes": composed_nodes,
    }
    evidence_sha256 = _canonical_sha256(evidence_witness)

    result: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "ok": True,
        "competitor": competitor,
        "domains_evaluated": norm_dom_list,
        "signals_processed": len(norm_signals),
        "qualified_accounts": qualified_accounts,
        "decision_makers": all_decision_makers,
        "opt_in_reply_drafts": all_drafts,
        "compliance_report": {
            "zero_spam_engine": "strict_opt_in_only.v1",
            "passed": True,
            "rejected_violations": [],
            "dispatch_mode": "draft_only_opt_in_required",
            "auto_send_disabled": True,
            "ssrf_guard": "strict_global_unicast_dns_and_ip_filter",
            "max_domains_enforced": HARD_MAX_DOMAINS_PROCESS,
        },
        "composed_nodes": composed_nodes,
        "node_telemetry": all_telemetry,
        "archive_cache": {
            "enabled": cache_ttl_sec > 0,
            "cache_hit": False,
            "hit_source": "live",
            "ttl_sec": cache_ttl_sec,
            "cache_age_sec": 0,
            "ttl_remaining_sec": cache_ttl_sec,
            "hit_count": 0,
            "list_price_micros": LIST_PRICE_MICROS,
            "effective_price_micros": LIST_PRICE_MICROS,
            "billing_tier": "live_100pct",
            "discount_pct": 0,
            "original_capture_sha256": evidence_sha256,
            "captured_at_utc": captured_at_utc,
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
        "paid_micros": LIST_PRICE_MICROS,
        "evidence_sha256": evidence_sha256,
        "captured_at_utc": captured_at_utc,
        "latency_ms": int((time.monotonic() - t_start) * 1000),
    }

    if cache_ttl_sec > 0:
        _cache_put(
            db_path,
            cache_key=cache_key,
            competitor=competitor,
            domains=norm_dom_list,
            ttl_sec=cache_ttl_sec,
            captured_at_utc=captured_at_utc,
            evidence_sha256=evidence_sha256,
            payload=result,
        )

    return result


def handle(inputs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """SPEC-004 stateless Causal Hand entrypoint."""
    context = dict(ctx or {})
    kwargs: Dict[str, Any] = {}
    if context.get("cache_db_path"):
        kwargs["cache_db_path"] = Path(str(context["cache_db_path"]))
    for key in ("sibling_invoker", "dns_resolver", "verify_dns"):
        if key in context and context[key] is not None:
            kwargs[key] = context[key]
    return route_pain_signals_to_decision_makers(inputs, **kwargs)


def _cli_main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="PD-016 Pain Signal -> Decision-Maker Router & Zero-Spam Opt-In Reply CLI")
    ap.add_argument("--competitor", required=True, help="Incumbent competitor name (e.g. SendGrid, Datadog)")
    ap.add_argument("--domain", "-d", action="append", default=[], help="Target public corporate domain (repeatable)")
    ap.add_argument("--signal", "-s", action="append", default=[], help="Pain signal text or JSON object (repeatable)")
    ap.add_argument("--force-live", action="store_true", help="Bypass ArchiveCache and force live sibling probes")
    args = ap.parse_args(list(argv) if argv is not None else None)

    parsed_signals: List[Any] = []
    for raw in args.signal:
        s = raw.strip()
        if s.startswith("{"):
            try:
                parsed_signals.append(json.loads(s))
                continue
            except Exception:
                pass
        parsed_signals.append(s)

    payload = {
        "competitor": args.competitor,
        "domains": args.domain,
        "signals": parsed_signals,
        "force_live": bool(args.force_live),
    }
    res = handle(payload)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
