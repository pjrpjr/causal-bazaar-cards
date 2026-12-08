"""Input validation, SSRF guards, telemetry PII scrubbing, and verified-only billing."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import urllib.parse
from datetime import datetime, timezone
from typing import Any

_ETH_ADDR_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_APIFY_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,50}[/~][a-zA-Z0-9][a-zA-Z0-9_.-]{1,80}$")
_STATE_RE = re.compile(r"^[A-Z]{2}$")
_COIN_RE = re.compile(r"^[A-Za-z0-9_:-]{1,24}$")
_TICKER_RE = re.compile(r"^[A-Za-z]{1,6}(?:[.-][A-Za-z0-9]{1,2})?$")

_BLOCKED_HOST_LITERALS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "ip6-localhost",
    "ip6-loopback",
})

_SUSPICIOUS_URL_TOKENS = ("http://", "https://", "file://", "127.0.0.1", "169.254.", "10.", "192.168.", "::1", "localhost")

_SYNTHETIC_CALLER_PREFIXES = (
    "test",
    "deployer-verifier",
    "deployer",
    "audit",
    "ruthless-auditor",
    "verifier",
    "pytest",
    "unittest",
    "smoke",
    "ci-",
    "ci_",
    "eval",
    "sanity",
    "benchmark",
    "mock",
    "dummy",
    "synthetic",
)


def is_synthetic_caller_session(caller: Any) -> bool:
    """Return True for test/audit/verifier synthetic caller slugs that must never pollute live hypergraph logs."""
    raw = str(caller or "").strip().lower()
    if not raw:
        return False
    norm = re.sub(r"^session:", "", raw).strip()
    if not norm:
        return True
    for pref in _SYNTHETIC_CALLER_PREFIXES:
        if norm == pref or norm.startswith(pref):
            return True
    if any(tok in norm for tok in ("deployer-verifier", "ruthless-auditor", "smoke-test", "unit-test", "dry-run")):
        return True
    return False


_BANNED_GENERIC_HUB_MARKERS: tuple[str, ...] = (
    "extreme cash/employee",
    "media silence",
    "high idiot-index",
    "sec form adv/d micro-team",
    "contractual oem ddp factory payable",
    "concept_hub",
    "generic_hub",
)


def is_polluted_collision(
    *,
    title: str = "",
    summary: str = "",
    path_nodes: list[Any] | None = None,
    causal_chain: list[Any] | None = None,
    evidence: dict[str, Any] | None = None,
) -> bool:
    """Reject legacy/polluted collisions containing synthetic test sessions, generic concept hubs, or self-loops."""
    nodes = list(path_nodes or [])
    ev = evidence if isinstance(evidence, dict) else {}
    blob_parts = [str(title or ""), str(summary or "")]
    for n in nodes:
        if isinstance(n, dict):
            blob_parts.append(str(n.get("label") or n.get("node_id") or ""))
        else:
            blob_parts.append(str(n or ""))
    for hop in list(causal_chain or []):
        if isinstance(hop, dict):
            blob_parts.append(str(hop.get("explanation") or hop.get("bridge") or hop.get("rel_type") or ""))
        else:
            blob_parts.append(str(hop or ""))
    blob = " | ".join(blob_parts).lower()

    # 1. Synthetic test/audit/deployer session pollution
    for m in re.finditer(r"session:([a-z0-9_.-]+)", blob):
        if is_synthetic_caller_session(m.group(1)):
            return True
    if any(tok in blob for tok in ("deployer-verifier", "ruthless-auditor", "session:test", "session:audit")):
        return True

    # 2. Banned generic concept-hub bridges
    for marker in _BANNED_GENERIC_HUB_MARKERS:
        if marker in blob:
            return True

    # 3. Self-loops, repeated canonical labels, or intermediate Gaze:* transit hubs
    seen_labels: set[str] = set()
    prev_norm = ""
    n_len = len(nodes)
    for idx, n in enumerate(nodes):
        raw_lbl = str(n.get("label") or n.get("node_id") or "") if isinstance(n, dict) else str(n or "")
        norm_lbl = re.sub(r"\s+", " ", raw_lbl.strip().lower())
        if not norm_lbl:
            continue
        # Gaze:* nodes may only be endpoints (leaf telemetry triggers), never cross-domain transit bridges
        if 0 < idx < n_len - 1 and (norm_lbl.startswith("gaze:") or (isinstance(n, dict) and str(n.get("node_type") or "") == "gaze_bucket")):
            return True
        # Canonicalize domain suffix so 'polymarket.com' and 'polymarket' collide as duplicates
        stem_lbl = re.sub(r"\.(?:com|io|app|ai|xyz|org|net|co|dev)$", "", norm_lbl)
        if norm_lbl == prev_norm or norm_lbl in seen_labels or (stem_lbl and stem_lbl in seen_labels):
            return True
        seen_labels.add(norm_lbl)
        if stem_lbl:
            seen_labels.add(stem_lbl)
        prev_norm = norm_lbl

    # Check explicit flag if hypergraph annotated pollution
    if ev.get("polluted") or ev.get("has_self_loop") or ev.get("has_generic_hub"):
        return True
    return False


def extract_verified_matched_tier_diffs(wayback: dict[str, Any] | None) -> tuple[bool, float | None, list[dict[str, Any]]]:
    """Extract verified named-tier Wayback price diffs, rejecting unmatched absurd hikes."""
    wb = wayback if isinstance(wayback, dict) else {}
    pdiff = wb.get("price_diff") if isinstance(wb.get("price_diff"), dict) else {}

    has_matched_key = ("matched_tier_diffs" in wb) or ("matched_tier_diffs" in pdiff)
    raw_diffs = wb.get("matched_tier_diffs")
    if raw_diffs is None:
        raw_diffs = pdiff.get("matched_tier_diffs")

    normalized: list[dict[str, Any]] = []
    if isinstance(raw_diffs, list):
        for item in raw_diffs:
            if not isinstance(item, dict):
                continue
            tier = str(item.get("tier_name") or item.get("tier") or "").strip().lower()
            cadence = str(item.get("billing_period") or item.get("cadence") or "monthly").strip().lower()
            old_p = item.get("old_price_usd", item.get("old_usd", item.get("old_price")))
            new_p = item.get("new_price_usd", item.get("new_usd", item.get("new_price")))
            pct = item.get("pct_change", item.get("hike_pct", item.get("price_hike_pct")))
            try:
                old_f = float(old_p) if old_p is not None else None
                new_f = float(new_p) if new_p is not None else None
            except (TypeError, ValueError):
                continue
            if old_f is None or new_f is None or old_f <= 0:
                continue
            if pct is None:
                pct_f = round((new_f - old_f) / old_f * 100.0, 2)
            else:
                try:
                    pct_f = round(float(pct), 2)
                except (TypeError, ValueError):
                    pct_f = round((new_f - old_f) / old_f * 100.0, 2)
            # Reject anonymous/generic pseudo-tiers, feature-matrix SSO add-on rows, and absurd >300% mismatches
            if not tier or tier in ("entry", "median", "unknown") or tier.startswith("tier_"):
                continue
            snip_blob = f"{item.get('old_snippet') or ''} {item.get('new_snippet') or ''}".lower()
            if any(tok in snip_blob for tok in ("single sign-on", "saml", "scim", "audit logs", "directory sync", "— | —")):
                continue
            if pct_f > 300.0 and not bool(item.get("verbatim_tier_match") or item.get("verbatim_match")):
                continue
            normalized.append({
                "tier_name": tier,
                "billing_period": cadence,
                "old_price_usd": old_f,
                "new_price_usd": new_f,
                "pct_change": pct_f,
                "old_snippet": str(item.get("old_snippet") or wb.get("old_snippet") or pdiff.get("old_snippet") or "")[:240],
                "new_snippet": str(item.get("new_snippet") or wb.get("new_snippet") or pdiff.get("new_snippet") or "")[:240],
                "oldest_archive_url": str(item.get("oldest_archive_url") or wb.get("oldest_archive_url") or pdiff.get("oldest_archive_url") or ""),
                "newest_archive_url": str(item.get("newest_archive_url") or wb.get("newest_archive_url") or pdiff.get("newest_archive_url") or ""),
            })

    if has_matched_key:
        hikes = [d for d in normalized if float(d["pct_change"]) >= 25.0]
        if not hikes:
            max_any = max((float(d["pct_change"]) for d in normalized), default=None)
            return False, max_any, normalized
        best_pct = max(float(d["pct_change"]) for d in hikes)
        return True, round(best_pct, 2), normalized

    # Legacy snapshot record without matched_tier_diffs: strictly cap absurd >300% mismatches
    hpct_raw = wb.get("price_hike_pct")
    try:
        hpct = round(float(hpct_raw), 2) if hpct_raw is not None else None
    except (TypeError, ValueError):
        hpct = None
    if bool(wb.get("price_hike_detected")) and hpct is not None and 25.0 <= hpct <= 300.0:
        return True, hpct, []
    return False, (hpct if (hpct is not None and hpct <= 300.0) else None), []


def extract_wasm_exports(wasm_analysis: Any) -> list[str]:
    """Flatten deduplicated exported symbol names from parsed WASM binary metadata."""
    if not isinstance(wasm_analysis, list):
        return []
    exports: list[str] = []
    seen: set[str] = set()
    for mod in wasm_analysis:
        if not isinstance(mod, dict):
            continue
        raw_exps = mod.get("exports") or []
        if not isinstance(raw_exps, list):
            continue
        for item in raw_exps:
            name = str(item.get("name") or "") if isinstance(item, dict) else str(item or "")
            name = name.strip()
            if name and name not in seen:
                seen.add(name)
                exports.append(name)
    return exports[:120]


class ValidationInputError(ValueError):
    """Raised when an input fails schema, SSRF, or address safety rules."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(obj: Any) -> str:
    return sha256_text(canonical_json(obj))


def check_no_ssrf_injection(value: Any, field_name: str = "input") -> str:
    """Reject URL/SSRF payloads inside identifier or filter fields."""
    s = str(value or "").strip()
    if len(s) > 160:
        raise ValidationInputError(f"Field '{field_name}' exceeds max length 160")
    low = s.lower()
    for tok in _SUSPICIOUS_URL_TOKENS:
        if tok in low:
            raise ValidationInputError(f"Blocked URL/internal network payload in '{field_name}'")
    try:
        ip_obj = ipaddress.ip_address(s.strip("[]"))
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            raise ValidationInputError(f"Blocked IP literal in '{field_name}'")
    except ValueError:
        pass
    return s


def validate_public_https_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        raise ValidationInputError("Empty URL is not allowed")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise ValidationInputError("Only public HTTPS URLs are permitted")
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host or host in _BLOCKED_HOST_LITERALS or host.endswith((".local", ".internal", ".localhost")):
        raise ValidationInputError(f"Blocked internal host '{host}'")
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            raise ValidationInputError(f"Blocked non-public IP '{ip_obj}'")
    except ValueError:
        pass
    return raw


def _is_blocked_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        # Allow FlClash Fake-IP benchmark range 198.18.0.0/15 on local workstation while blocking RFC1918/CGNAT/loopback
        if ip_obj in ipaddress.ip_network("198.18.0.0/15"):
            return False
    return bool(ip_obj.is_private or ip_obj.is_reserved)


def safe_public_https_url(url: Any, *, resolve_dns: bool = False) -> str:
    """Validate public HTTPS URL and guard against DNS-rebinding to private/reserved IPs."""
    raw = str(url or "").strip()
    if len(raw) > 512:
        raise ValidationInputError("URL exceeds max length 512")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValidationInputError("Invalid whitespace or control character in URL")
    validated = validate_public_https_url(raw)
    parsed = urllib.parse.urlparse(validated)
    host = (parsed.hostname or "").strip().lower()
    if resolve_dns and host:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for info in infos:
                addr = info[4][0].split("%", 1)[0]
                ip_obj = ipaddress.ip_address(addr)
                if _is_blocked_private_ip(ip_obj):
                    raise ValidationInputError(f"Blocked host '{host}' resolving to non-public IP")
        except OSError:
            pass
    return validated


def validate_ticker(raw: Any) -> str:
    s = check_no_ssrf_injection(raw, "ticker").upper()
    if not _TICKER_RE.match(s):
        raise ValidationInputError("Invalid stock/asset ticker")
    return s


def validate_eth_address(addr: Any) -> str:
    raw = check_no_ssrf_injection(addr, "address")
    if not _ETH_ADDR_RE.match(raw):
        raise ValidationInputError("Invalid 0x 40-hex wallet address")
    return raw.lower()


def validate_apify_slug(slug: Any) -> str:
    raw = check_no_ssrf_injection(slug, "actor_slug")
    if not _APIFY_SLUG_RE.match(raw):
        raise ValidationInputError("Invalid Apify actor_slug; expected 'username/actor-name'")
    return raw.replace("/", "~", 1).lower()


def validate_state_code(state: Any) -> str:
    raw = check_no_ssrf_injection(state, "state").upper()
    if not raw:
        return ""
    if not _STATE_RE.match(raw):
        raise ValidationInputError("Invalid US 2-letter state code")
    return raw


def clamp_limit(limit: Any, *, default: int = 10, minimum: int = 1, maximum: int = 50) -> int:
    try:
        val = int(limit if limit is not None else default)
    except (TypeError, ValueError) as exc:
        raise ValidationInputError("Invalid integer 'limit'") from exc
    return max(minimum, min(maximum, val))


def make_billing(*, price_micros: int, verified: bool, cache_hit: bool, void_reason: str = "") -> dict[str, Any]:
    if not verified:
        return {
            "verified": False,
            "cache_hit": False,
            "charge_factor": 0.0,
            "price_micros_effective": 0,
            "charge_status": "zero_charge_voided",
            "void_reason": void_reason or "unverified_or_empty_result",
        }
    if cache_hit:
        return {
            "verified": True,
            "cache_hit": True,
            "charge_factor": 0.1,
            "price_micros_effective": int(round(price_micros * 0.1)),
            "charge_status": "archive_cache_10pct",
            "void_reason": "",
        }
    return {
        "verified": True,
        "cache_hit": False,
        "charge_factor": 1.0,
        "price_micros_effective": int(price_micros),
        "charge_status": "verified_100pct",
        "void_reason": "",
    }


def sanitize_telemetry_bucket(card_id: str, mode: str, params: dict[str, Any]) -> str:
    """Distill strictly anonymized coarse topic bucket (ZERO addresses, keys, PII, or free text)."""
    safe_card = re.sub(r"[^a-z0-9_]", "", str(card_id or "").lower())[:48] or "unknown"
    safe_mode = re.sub(r"[^a-z0-9_]", "", str(mode or "").lower())[:32] or "unknown"

    if safe_card == "hyperliquid_apex_wallet_dna_live":
        if safe_mode == "top_gods":
            tier = str(params.get("tier") or "all").lower()
            tier_bucket = tier if tier in ("all", "mega", "small_cap") else "other"
            return f"hl:top_gods:{tier_bucket}"
        if safe_mode == "wallet_dna":
            return "hl:wallet_dna:custom_probe"
        return f"hl:{safe_mode}"

    if safe_card == "us_regulatory_cliff_and_grid_radar_live":
        if safe_mode == "retiring_substations":
            st = str(params.get("state") or "ALL").upper()
            st_bucket = st if _STATE_RE.match(st) else "ALL"
            return f"us_grid:substations:{st_bucket}"
        if safe_mode == "imminent_rules":
            ag = re.sub(r"[^a-z0-9_-]", "", str(params.get("agency") or "all").lower())[:24] or "all"
            return f"us_reg:rules:{ag}"
        return f"us_state:{safe_mode}"

    if safe_card == "ghost_tollbooth_revenue_xray_live":
        if safe_mode == "apify_ghost_xray":
            slug = str(params.get("actor_slug") or "").strip().lower()
            if slug and "/" in slug.replace("~", "/"):
                vendor = re.sub(r"[^a-z0-9_-]", "", slug.replace("~", "/").split("/", 1)[0])[:24]
                return f"ghost:apify_vendor:{vendor or 'custom'}"
            return "ghost:apify_leaderboard"
        if safe_mode == "onchain_net_printers":
            cat = re.sub(r"[^a-z0-9_-]", "", str(params.get("category") or "all").lower())[:24] or "all"
            return f"ghost:onchain:{cat}"
        return f"ghost:{safe_mode}"

    if safe_card == "live_saas_js_api_autopsy_live":
        raw_url = str(params.get("url") or "").strip()
        if raw_url and safe_mode != "cached_catalog":
            try:
                host = (urllib.parse.urlparse(raw_url).hostname or "").strip().lower()
            except ValueError:
                host = ""
            if host:
                tld = re.sub(r"[^a-z0-9]", "", host.rsplit(".", 1)[-1])[:12] or "web"
                dom_h = sha256_text(host)[:8]
                return f"autopsy:{safe_mode}:{tld}:dom_{dom_h}"
        return f"autopsy:{safe_mode}"

    if safe_card == "dark_matter_residual_and_redteam_radar_live":
        if safe_mode == "redteam_verify":
            tkr = str(params.get("ticker") or "").strip()
            if tkr and _TICKER_RE.match(tkr):
                return f"darkmatter:redteam_verify:{tkr.upper()}"
            raw_url = str(params.get("url") or "").strip()
            if raw_url:
                try:
                    host = (urllib.parse.urlparse(raw_url).hostname or "").strip().lower()
                except ValueError:
                    host = ""
                if host:
                    return f"darkmatter:redteam_verify:dom_{sha256_text(host)[:8]}"
            return "darkmatter:redteam_verify:other"
        if safe_mode == "japan_ma_undervalued":
            try:
                mx = float(params.get("max_multiple") or 0)
            except (TypeError, ValueError):
                mx = 0.0
            if 0 < mx <= 2.5:
                return "darkmatter:japan_ma:le_2_5x"
            if mx > 2.5:
                return "darkmatter:japan_ma:le_4x"
            return "darkmatter:japan_ma:all"
        if safe_mode == "polymarket_anomalies":
            ak = re.sub(r"[^a-z0-9_-]", "", str(params.get("anomaly_kind") or "all").lower())[:24] or "all"
            return f"darkmatter:polymarket:{ak}"
        if safe_mode == "verified_price_hikes":
            try:
                mp = max(0, min(500, int(float(params.get("min_hike_pct") or 25))))
            except (TypeError, ValueError):
                mp = 25
            return f"darkmatter:verified_price_hikes:ge_{mp}pct"
        return f"darkmatter:{safe_mode}"

    coin = str(params.get("coin") or "").strip()
    if coin and _COIN_RE.match(coin):
        return f"{safe_card}:{safe_mode}:{coin.upper()}"
    return f"{safe_card}:{safe_mode}"
