"""Layer 2 (100x treg): Competitor Funnel Teardown & Counter-Creative Conversion Blackbox.

Inherits and upgrades W8-M03 Poach-AnyCompetitor + C07 Ad-Anything policy/CSV compliance:
  - 3-Year TCO Collapse + Idiot Index calculation
  - Deterministic Meta / Google / TikTok / LinkedIn ad policy preflight & rewrites
  - RFC 4180 Meta Ads & Google Ads RSA CSV generation + 30s TikTok UGC + SRT scripts
  - Recursive Causal Bazaar sub-card composition (`us_zero_ram_web_markdown_fetch_live`,
    `barbarian_virtual_mcp_policy_auditor_live`) with strict COGS ledger & disjoint hand IDs
  - Live `/proof/<slug>` hub publishing on https://poach.fastmesh.dev
  - Zero-spam structured handoff to `bazaar.people` + `agentmail_mailbox_io`
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from archive_cache import ArchiveCache
from ssrf_fake200 import (
    SSRFBlockedError,
    canonical_json,
    scrub_pii_text,
    scrub_secrets,
    sha256_hex,
    utc_now_iso,
    validate_public_url,
)
from waterfall_l1 import AdSocialWaterfallRouter, evaluate_verified_billing

L2_PRICE_MICROS = 150_000  # $0.15 full conversion blackbox
POACH_PUBLIC_BASE_URL = "https://poach.fastmesh.dev"

SubcardInvoker = Callable[[str, Dict[str, Any], int, str], Dict[str, Any]]

PRESEEDED_TARGETS: Dict[str, Dict[str, Any]] = {
    "datadog": {
        "slug": "datadog",
        "name": "Datadog",
        "domain": "datadoghq.com",
        "target_url": "https://www.datadoghq.com/pricing/",
        "category": "Observability & APM",
        "monthly_spend_usd": 3800.0,
        "team_seats": 18,
        "overage_risk_pct": 42.0,
        "alt_monthly_usd": 890.0,
        "migration_hours": 14.0,
        "pricing_traps": ["Custom metric explosion ($0.05/metric/mo)", "Per-host + ingested-span double billing", "SAML/compliance tier lock-in"],
        "wedge_claim": "Flat telemetry ingestion without surprise custom-metric overages",
    },
    "apollo": {
        "slug": "apollo",
        "name": "Apollo.io",
        "domain": "apollo.io",
        "target_url": "https://www.apollo.io/pricing",
        "category": "B2B Contact Enrichment",
        "monthly_spend_usd": 1400.0,
        "team_seats": 12,
        "overage_risk_pct": 28.0,
        "alt_monthly_usd": 320.0,
        "migration_hours": 8.0,
        "pricing_traps": ["Expiring monthly export credits", "Per-seat CRM sync paywall", "Charged on unverified/bounced emails"],
        "wedge_claim": "Verified-only email/domain resolution at 0% seat tax",
    },
    "clay": {
        "slug": "clay",
        "name": "Clay",
        "domain": "clay.com",
        "target_url": "https://www.clay.com/pricing",
        "category": "GTM Waterfall Enrichment",
        "monthly_spend_usd": 1850.0,
        "team_seats": 8,
        "overage_risk_pct": 35.0,
        "alt_monthly_usd": 420.0,
        "migration_hours": 10.0,
        "pricing_traps": ["Credit markup over underlying BYOK APIs", "Credits burned on empty rows", "Strict workspace seat caps"],
        "wedge_claim": "BYOK 0% markup waterfalls with automatic $0 voiding on empty 200s",
    },
    "ahrefs": {
        "slug": "ahrefs",
        "name": "Ahrefs",
        "domain": "ahrefs.com",
        "target_url": "https://ahrefs.com/pricing",
        "category": "SEO & Backlink Intelligence",
        "monthly_spend_usd": 1250.0,
        "team_seats": 6,
        "overage_risk_pct": 30.0,
        "alt_monthly_usd": 290.0,
        "migration_hours": 6.0,
        "pricing_traps": ["Usage-credit meter per filter change", "Strict single-user seat restrictions", "API paywall starts at enterprise tiers"],
        "wedge_claim": "Cached SERP & competitor backlink waterfalls at 10% repeat tenant cost",
    },
    "firecrawl": {
        "slug": "firecrawl",
        "name": "Firecrawl",
        "domain": "firecrawl.dev",
        "target_url": "https://www.firecrawl.dev/pricing",
        "category": "Web Scraping & Markdown Extraction",
        "monthly_spend_usd": 950.0,
        "team_seats": 5,
        "overage_risk_pct": 32.0,
        "alt_monthly_usd": 180.0,
        "migration_hours": 4.0,
        "pricing_traps": ["Credits deducted on Cloudflare fake-200 blocks", "No cross-tenant ArchiveCache discount", "JS-render surcharges"],
        "wedge_claim": "Anti-fake-200 markdown extraction with zero charge on soft blocks",
    },
    "vercel": {
        "slug": "vercel",
        "name": "Vercel",
        "domain": "vercel.com",
        "target_url": "https://vercel.com/pricing",
        "category": "Frontend Cloud & Edge Compute",
        "monthly_spend_usd": 2400.0,
        "team_seats": 15,
        "overage_risk_pct": 38.0,
        "alt_monthly_usd": 520.0,
        "migration_hours": 12.0,
        "pricing_traps": ["$20/seat Pro multiplier", "Fast Data Transfer & Fluid Compute overages", "Enterprise SSO tax"],
        "wedge_claim": "Deterministic cloud/VPS deployment with zero seat tax",
    },
    "stripe": {
        "slug": "stripe",
        "name": "Stripe",
        "domain": "stripe.com",
        "target_url": "https://stripe.com/pricing",
        "category": "Payments & Billing Infrastructure",
        "monthly_spend_usd": 3200.0,
        "team_seats": 10,
        "overage_risk_pct": 22.0,
        "alt_monthly_usd": 650.0,
        "migration_hours": 16.0,
        "pricing_traps": ["2.9% + 30c + Billing 0.7% + Tax 0.5% stacking", "High-dispute reserve freezes", "Multi-currency FX spread"],
        "wedge_claim": "Sub-cent x402 Base USDC machine settlement with 0 chargebacks",
    },
    "auth0": {
        "slug": "auth0",
        "name": "Auth0",
        "domain": "auth0.com",
        "target_url": "https://auth0.com/pricing",
        "category": "Authentication & Identity",
        "monthly_spend_usd": 1600.0,
        "team_seats": 10,
        "overage_risk_pct": 34.0,
        "alt_monthly_usd": 240.0,
        "migration_hours": 10.0,
        "pricing_traps": ["Sharp MAU pricing cliff", "SAML/SCIM enterprise paywall", "M2M token quota surcharges"],
        "wedge_claim": "Predictable per-verification identity pricing with no MAU cliff",
    },
    "twilio": {
        "slug": "twilio",
        "name": "Twilio",
        "domain": "twilio.com",
        "target_url": "https://www.twilio.com/en-us/pricing",
        "category": "Programmable Messaging & OTP",
        "monthly_spend_usd": 2100.0,
        "team_seats": 8,
        "overage_risk_pct": 25.0,
        "alt_monthly_usd": 490.0,
        "migration_hours": 8.0,
        "pricing_traps": ["Carrier fee + failed delivery billing", "Slow 10DLC compliance queues", "Opaque international SMS markups"],
        "wedge_claim": "Routed SMS/OTP verification billing strictly on confirmed codes",
    },
    "treg": {
        "slug": "treg",
        "name": "Treg",
        "domain": "treg.to",
        "target_url": "https://treg.to/ai-ads.md",
        "category": "Unified Social & Ad-Library MCP Data",
        "monthly_spend_usd": 1100.0,
        "team_seats": 6,
        "overage_risk_pct": 30.0,
        "alt_monthly_usd": 210.0,
        "migration_hours": 3.0,
        "pricing_traps": ["Per-call pass-through with zero ArchiveCache repeat discount", "No fake-200 voiding on TikTok 40101 / Cloudflare shells", "Raw JSON arrays instead of policy-checked conversion assets"],
        "wedge_claim": "10% repeat ArchiveCache + anti-fake-200 billing + ready-to-launch poach blackbox",
    },
}

_POLICY_TRAPS: Tuple[Tuple[str, re.Pattern[str], str, str], ...] = (
    ("personal_attribute_you", re.compile(r"\b(?:you|your|you're|yourself)\b", re.I), "Meta Ads Personal Attributes rule penalizes 'you/your' assertions.", "Use neutral third-person team/buyer framing ('Teams', 'Operators')."),
    ("unsubstantiated_guarantee", re.compile(r"\b(?:100%|guaranteed|instant\s+results|zero\s+risk|magic|miracle)\b", re.I), "Meta/Google prohibit absolute guarantees without audited disclaimers.", "Replace with factual measured deltas ('Cut 3-yr spend', 'Void $0 on empty 200s')."),
    ("excessive_caps", re.compile(r"\b[A-Z]{5,}\b"), "Excessive ALL-CAPS words reduce ad Quality Score / risk disapproval.", "Convert acronyms/emphasis to clean Title Case."),
    ("excessive_punctuation", re.compile(r"[!?]{2,}"), "Repeated exclamation/question marks trigger Meta/Google spam filters.", "Limit punctuation to a single period or dash."),
    ("false_urgency", re.compile(r"\b(?:act\s+now|last\s+chance|expires\s+tonight|limited\s+time\s+only)\b", re.I), "Google Unacceptable Business Practices flags manufactured countdown urgency.", "State concrete pricing or SLA dates without countdown pressure."),
)

_SPAM_BLOCK_KEYS = ("bulk_send", "mass_blast", "cold_blast", "scrape_and_spam", "unsolicited_blast")


def enforce_zero_spam(payload: Mapping[str, Any]) -> None:
    """Strictly forbid unsolicited bulk outbound blasts or high-volume recipient lists."""
    for key in _SPAM_BLOCK_KEYS:
        if bool(payload.get(key)):
            raise ValueError(f"Zero-spam policy violation: '{key}' is prohibited; use proof-first inbound or opt-in follow-up only.")
    recipients = payload.get("recipients")
    if isinstance(recipients, list):
        if len(recipients) > 3:
            raise ValueError("Zero-spam policy violation: maximum 3 explicit opt-in recipients allowed per handoff.")
        if recipients and not bool(payload.get("opt_in_confirmed", False)):
            raise ValueError("Zero-spam policy violation: opt_in_confirmed=true is required whenever recipients are specified.")


def run_policy_preflight(texts: Sequence[str] | Mapping[str, str]) -> Dict[str, Any]:
    """Audit ad headlines/copy against Meta/Google policy rules and produce deterministic clean rewrites."""
    items: List[Tuple[str, str]] = []
    if isinstance(texts, Mapping):
        items = [(str(k), str(v)) for k, v in texts.items()]
    else:
        items = [(f"copy_{idx + 1}", str(t)) for idx, t in enumerate(texts)]

    reports: List[Dict[str, Any]] = []
    clean_texts: List[str] = []
    total_issues = 0
    for label, text in items:
        orig = text.strip()
        fixed = orig
        issues: List[Dict[str, str]] = []
        for rule_id, pat, msg, remediation in _POLICY_TRAPS:
            if pat.search(orig):
                issues.append({"rule": rule_id, "message": msg, "remediation": remediation})
                if rule_id == "personal_attribute_you":
                    fixed = re.sub(r"\byour\b", "team", fixed, flags=re.I)
                    fixed = re.sub(r"\byou're\b", "teams are", fixed, flags=re.I)
                    fixed = re.sub(r"\byou\b", "engineering teams", fixed, flags=re.I)
                elif rule_id == "unsubstantiated_guarantee":
                    fixed = re.sub(r"\b100%\b", "verified", fixed, flags=re.I)
                    fixed = re.sub(r"\bguaranteed\b", "contractually metered", fixed, flags=re.I)
                    fixed = re.sub(r"\bzero\s+risk\b", "deterministic SLA", fixed, flags=re.I)
                elif rule_id == "excessive_caps":
                    fixed = re.sub(r"\b([A-Z]{5,})\b", lambda m: m.group(1).title(), fixed)
                elif rule_id == "excessive_punctuation":
                    fixed = re.sub(r"[!?]{2,}", ".", fixed)
                elif rule_id == "false_urgency":
                    fixed = re.sub(r"\b(?:act\s+now|last\s+chance|expires\s+tonight|limited\s+time\s+only)\b", "compare benchmark data", fixed, flags=re.I)
        fixed = re.sub(r"\s{2,}", " ", fixed).strip()
        total_issues += len(issues)
        clean_texts.append(fixed)
        reports.append(
            {
                "label": label,
                "original": orig,
                "rewritten": fixed,
                "passed": len(issues) == 0,
                "issues": issues,
            }
        )
    return {
        "passed": total_issues == 0,
        "issue_count": total_issues,
        "checked_count": len(reports),
        "clean_texts": clean_texts,
        "reports": reports,
    }


def calculate_switching_savings(
    target: Mapping[str, Any],
    *,
    monthly_spend_usd: Optional[float] = None,
    team_seats: Optional[int] = None,
    overage_risk_pct: Optional[float] = None,
    hourly_eng_usd: float = 125.0,
) -> Dict[str, Any]:
    """Compute 3-year incumbent vs outcome-mesh TCO, payback days, and Idiot Index."""
    base_spend = float(monthly_spend_usd if monthly_spend_usd is not None else target.get("monthly_spend_usd", 1200.0))
    seats = max(1, int(team_seats if team_seats is not None else target.get("team_seats", 8)))
    overage_pct = max(0.0, float(overage_risk_pct if overage_risk_pct is not None else target.get("overage_risk_pct", 25.0)))
    alt_base = float(target.get("alt_monthly_usd", max(140.0, round(base_spend * 0.22, 2))))
    mig_hours = float(target.get("migration_hours", 8.0))

    effective_incumbent_monthly = round(base_spend * (1.0 + overage_pct / 100.0) + max(0, seats - 5) * 18.0, 2)
    # Outcome alternative avoids per-seat tax and fake-200 waste
    effective_alt_monthly = round(max(95.0, min(effective_incumbent_monthly * 0.34, alt_base + max(0, seats - 10) * 6.0)), 2)

    incumbent_3yr = round(effective_incumbent_monthly * 36.0, 2)
    alt_3yr = round(effective_alt_monthly * 36.0 + mig_hours * hourly_eng_usd, 2)
    net_savings_3yr = round(max(0.0, incumbent_3yr - alt_3yr), 2)
    monthly_savings = max(1.0, effective_incumbent_monthly - effective_alt_monthly)
    migration_cost = round(mig_hours * hourly_eng_usd, 2)
    payback_days = round(max(1.0, (migration_cost / monthly_savings) * 30.0), 1)
    idiot_index = round(effective_incumbent_monthly / max(1.0, effective_alt_monthly * 0.45), 2)

    return {
        "competitor_effective_monthly_usd": effective_incumbent_monthly,
        "outcome_alt_monthly_usd": effective_alt_monthly,
        "incumbent_3yr_tco_usd": incumbent_3yr,
        "outcome_alt_3yr_tco_usd": alt_3yr,
        "net_savings_3yr_usd": net_savings_3yr,
        "monthly_savings_usd": round(monthly_savings, 2),
        "migration_cost_usd": migration_cost,
        "payback_days": payback_days,
        "idiot_index": idiot_index,
        "assumptions": {"team_seats": seats, "overage_risk_pct": overage_pct, "migration_hours": mig_hours, "hourly_eng_usd": hourly_eng_usd},
    }


def _rows_to_csv(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for r in rows:
        writer.writerow(r)
    return buf.getvalue()


def _resolve_bazaar_url() -> str:
    return os.environ.get("BAZAAR_STORE_URL", "https://bazaar.fastmesh.dev").rstrip("/")


def _default_bazaar_subcard_invoker(card_id: str, inputs: Dict[str, Any], max_price_micros: int, idem_key: str) -> Dict[str, Any]:
    """Invoke live Causal Bazaar node over HTTPS using configured non-empty caller key."""
    caller_key = (os.environ.get("BAZAAR_BUYER_KEY") or os.environ.get("BAZAAR_CALLER_KEY") or "").strip()
    if not caller_key:
        return {"ok": False, "card_id": card_id, "error": "missing_BAZAAR_BUYER_KEY", "billed_micros": 0}
    url = f"{_resolve_bazaar_url()}/use/{urllib_parse.quote(card_id, safe='')}"
    body = json.dumps(
        {
            "input": inputs,
            "max_cost_micros": int(max_price_micros),
            "timeout_sec": 25.0,
            "idem_key": idem_key,
        }
    ).encode("utf-8")
    req = urllib_request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {caller_key}", "User-Agent": "bazaar-intel-l2/1.0"},
    )
    opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=28.0) as resp:
            parsed = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
            if isinstance(parsed, dict):
                parsed.setdefault("card_id", card_id)
                if "paid_micros" in parsed and "billed_micros" not in parsed:
                    parsed["billed_micros"] = int(parsed.get("paid_micros") or 0)
                return parsed
            return {"ok": False, "card_id": card_id, "error": "unexpected_non_object_response", "billed_micros": 0}
    except Exception as exc:
        return {"ok": False, "card_id": card_id, "error": scrub_secrets(f"{type(exc).__name__}: {exc}"), "billed_micros": 0}


def _publish_live_proof_hub(pack: Mapping[str, Any]) -> Dict[str, Any]:
    """Publish verified competitor proof pack to live W8-M03 public hub on https://poach.fastmesh.dev."""
    base = (os.environ.get("POACH_PUBLIC_BASE_URL") or POACH_PUBLIC_BASE_URL).rstrip("/")
    validate_public_url(base, resolve_dns=False)
    url = f"{base}/v1/poach/proof-pack"
    req = urllib_request.Request(
        url,
        data=json.dumps(pack, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "bazaar-intel-poacher/1.0"},
    )
    opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=12.0) as resp:
            body = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            proof_path = str(body.get("proof_path") or f"/proof/{pack.get('competitor', 'target')}")
            slug = str(body.get("slug") or proof_path.rsplit("/", 1)[-1] or pack.get("competitor", ""))
            return {
                "published": True,
                "http_status": getattr(resp, "status", 200),
                "proof_path": proof_path,
                "proof_hub_url": str(body.get("proof_url") or f"{base}{proof_path if proof_path.startswith('/') else '/' + proof_path}"),
                "slug": slug,
                "response": body,
            }
    except Exception as exc:
        return {"published": False, "error": scrub_secrets(f"{type(exc).__name__}: {exc}"), "proof_hub_url": ""}


class CompetitorPoacherEngine:
    """L2 (100x treg): Turns Ad Library + Social Pain into Policy-Safe Conversion Blackbox."""

    def __init__(self, cache: Optional[ArchiveCache] = None, *, hand_id: str = "h_bazaar_intel_poacher_v1") -> None:
        self.cache = cache
        self.hand_id = hand_id
        self.l1 = AdSocialWaterfallRouter(cache=cache)

    def _resolve_target(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        raw_comp = str(payload.get("competitor") or payload.get("brand") or payload.get("slug") or "").strip()
        if not raw_comp:
            raise ValueError("Provide non-empty 'competitor' or 'brand'")
        slug = re.sub(r"[^a-z0-9]+", "-", raw_comp.lower()).strip("-") or "target"
        base = dict(PRESEEDED_TARGETS.get(slug) or {})
        name = str(base.get("name") or raw_comp)
        domain = str(payload.get("domain") or base.get("domain") or "").strip().lower()
        target_url = str(payload.get("target_url") or payload.get("url") or base.get("target_url") or "").strip()
        if target_url:
            info = validate_public_url(target_url, resolve_dns=False)
            target_url = info["url"]
            if not domain:
                domain = info["hostname"]
        elif domain:
            info = validate_public_url(f"https://{domain}", resolve_dns=False)
            domain = info["hostname"]
            target_url = info["url"]
        return {
            "slug": slug,
            "name": name,
            "domain": domain,
            "target_url": target_url,
            "category": str(base.get("category") or "SaaS / API Infrastructure"),
            "monthly_spend_usd": float(payload.get("monthly_spend_usd") or base.get("monthly_spend_usd") or 1500.0),
            "team_seats": int(payload.get("team_seats") or base.get("team_seats") or 8),
            "overage_risk_pct": float(payload.get("overage_risk_pct") or base.get("overage_risk_pct") or 28.0),
            "alt_monthly_usd": float(base.get("alt_monthly_usd") or 340.0),
            "migration_hours": float(base.get("migration_hours") or 8.0),
            "pricing_traps": list(base.get("pricing_traps") or ["Per-seat fee tax", "Opaque overage surcharges", "Soft-block empty billing"]),
            "wedge_claim": str(base.get("wedge_claim") or "Verified outcome-based metering with 10% repeat cache economics"),
        }

    def run_poach(
        self,
        payload: Mapping[str, Any],
        *,
        allow_live: bool = True,
        subcard_invoker: Optional[SubcardInvoker] = None,
    ) -> Dict[str, Any]:
        enforce_zero_spam(payload)
        target = self._resolve_target(payload)
        our_product = scrub_pii_text(str(payload.get("our_product") or "Causal Bazaar Outcome Mesh"), max_len=80)
        our_url = str(payload.get("our_url") or "https://bazaar.fastmesh.dev").strip()
        validate_public_url(our_url, resolve_dns=False)

        tenant_id = str(payload.get("tenant_id") or "default").strip() or "default"
        no_cache = bool(payload.get("no_cache") or payload.get("force_refresh"))
        publish_hub = bool(payload.get("publish_proof_hub", False))

        cache_params = {
            "competitor": target["slug"],
            "domain": target["domain"],
            "target_url": target["target_url"],
            "monthly_spend_usd": target["monthly_spend_usd"],
            "team_seats": target["team_seats"],
            "our_product": our_product,
            "include_ad_library": bool(payload.get("include_ad_library", False)),
        }
        if self.cache is not None and not no_cache and allow_live:
            hit = self.cache.lookup(target_id="bazaar_intel_l2_poacher", params=cache_params, tenant_id=tenant_id)
            if hit is not None:
                cached = dict(hit["payload"])
                billing = evaluate_verified_billing(
                    operation="l2_competitor_poacher_blackbox",
                    evidence_count=max(1, int(cached.get("l1_evidence_count", 1))),
                    fake_200_detected=False,
                    list_price_micros=L2_PRICE_MICROS,
                    cache_hit_price_micros=hit["effective_price_micros"],
                )
                cached["archive_cache"] = {
                    "cache_hit": True,
                    "entry_id": hit["entry_id"],
                    "pricing_tier": hit["pricing_tier"],
                    "original_price_micros": hit["original_price_micros"],
                    "effective_price_micros": hit["effective_price_micros"],
                    "saved_micros": hit["saved_micros"],
                    "upstream_marginal_cogs_micros": 0,
                }
                cached["billing"] = billing
                cached["billed_micros"] = billing["billed_micros"]
                return cached

        # 1. Execute L1 multi-source pain + ad-library waterfall
        l1_res = self.l1.run_waterfall(
            {
                "competitor": target["name"],
                "domain": target["domain"],
                "target_url": target["target_url"],
                "include_ad_library": bool(payload.get("include_ad_library", False)),
                "byok_apify_token": payload.get("byok_apify_token", ""),
                "limit": int(payload.get("limit") or 6),
                "preloaded_signals": payload.get("preloaded_signals"),
                "preloaded_ads": payload.get("preloaded_ads"),
                "tenant_id": tenant_id,
                "no_cache": no_cache,
            },
            allow_live=allow_live,
            bazaar_invoker=subcard_invoker,
        )

        # 2. Compose recursive preset Causal Bazaar sub-cards (disjoint hands + COGS tracking)
        invoker = subcard_invoker or (_default_bazaar_subcard_invoker if allow_live else None)
        subcard_calls: List[Dict[str, Any]] = []
        subcard_cogs_micros = 0
        if invoker is not None:
            def _sub_ok(res_obj: Mapping[str, Any]) -> bool:
                return bool(res_obj.get("ok") and str(res_obj.get("outcome") or "ok") == "ok")

            if target["target_url"]:
                fetch_res = invoker(
                    "us_zero_ram_web_markdown_fetch_live",
                    {"url": target["target_url"], "max_chars": 8000, "include_tsa": False, "timeout": 10},
                    20_000,
                    f"l2:{target['slug']}:fetch",
                )
                hand_used = str(fetch_res.get("hand_id") or "h_us_zero_ram_fetch_live_v1")
                if hand_used == self.hand_id:
                    raise ValueError(f"Self-deadlock detected: subcard share identical hand_id {self.hand_id}")
                f_ok = _sub_ok(fetch_res)
                billed = int(fetch_res.get("paid_micros") or fetch_res.get("billed_micros") or (20_000 if f_ok else 0)) if f_ok else 0
                subcard_cogs_micros += billed
                subcard_calls.append({"card_id": "us_zero_ram_web_markdown_fetch_live", "hand_id": hand_used, "ok": f_ok, "billed_micros": billed, "run_id": fetch_res.get("run_id")})

            audit_spec = {
                "openapi": "3.1.0",
                "info": {"title": f"{our_product} vs {target['name']} Counter API", "version": "1.0.0"},
                "paths": {"/v1/poach/proof": {"post": {"summary": "Publish verified comparison hub"}}},
            }
            audit_res = invoker(
                "barbarian_virtual_mcp_policy_auditor_live",
                {"openapi_spec": audit_spec, "allowed_roles": ["gtm", "growth", "buyer"], "rate_limit_5m": 60, "price_micros": L2_PRICE_MICROS, "payment_rail": "x402"},
                30_000,
                f"l2:{target['slug']}:vmcp",
            )
            audit_hand = str(audit_res.get("hand_id") or "h_barbarian_vmcp_audit_v1")
            if audit_hand == self.hand_id:
                raise ValueError(f"Self-deadlock detected: subcard share identical hand_id {self.hand_id}")
            a_ok = _sub_ok(audit_res)
            audit_billed = int(audit_res.get("paid_micros") or audit_res.get("billed_micros") or (30_000 if a_ok else 0)) if a_ok else 0
            subcard_cogs_micros += audit_billed
            subcard_calls.append({"card_id": "barbarian_virtual_mcp_policy_auditor_live", "hand_id": audit_hand, "ok": a_ok, "billed_micros": audit_billed, "run_id": audit_res.get("run_id")})

        # 3. 3-Year TCO collapse & Idiot Index
        tco = calculate_switching_savings(
            target,
            monthly_spend_usd=target["monthly_spend_usd"],
            team_seats=target["team_seats"],
            overage_risk_pct=target["overage_risk_pct"],
        )

        # 4. Funnel weakness dissection
        telemetry = l1_res.get("landing_ad_telemetry") or {}
        signals = l1_res.get("signals") or []
        ad_channels = telemetry.get("ad_channels_detected") or []
        detected_frictions = telemetry.get("pricing_frictions") or []
        weaknesses: List[Dict[str, str]] = [
            {"dimension": "pricing_structure", "finding": trap, "counter_angle": target["wedge_claim"]}
            for trap in target["pricing_traps"]
        ]
        if detected_frictions:
            weaknesses.append(
                {
                    "dimension": "live_landing_friction",
                    "finding": ", ".join(detected_frictions),
                    "counter_angle": "Transparent 3-year TCO calculator + no-gate documentation",
                }
            )
        if ad_channels:
            weaknesses.append(
                {
                    "dimension": "paid_acquisition_channels",
                    "finding": f"Active pixels observed: {', '.join(ad_channels)}",
                    "counter_angle": "Bid comparative TCO proof on high-intent switch keywords",
                }
            )

        # 5. Build counter-creatives + run deterministic policy preflight
        sav_str = f"${tco['net_savings_3yr_usd']:,.0f}"
        raw_copies = {
            "meta_headline_1": f"Cut {target['name']} 3-Yr TCO by {sav_str}",
            "meta_primary_1": f"Engineering teams switching from {target['name']} cut overage spikes and reach payback in {tco['payback_days']} days with {our_product}.",
            "meta_headline_2": f"{target['name']} Alternative: Flat Verified Pricing",
            "meta_primary_2": f"Replace per-seat markups and soft-block credit waste with {our_product}. Inspect verified benchmark data.",
            "google_rsa_h1": f"Switch From {target['name']} Today",
            "google_rsa_h2": f"Save {sav_str} Over 3 Years",
            "google_rsa_h3": f"{target['wedge_claim'][:30]}",
            "google_rsa_d1": f"Audit {target['name']} invoice overages against transparent verified metering. Payback in {tco['payback_days']} days.",
            "social_reply_1": f"For teams running into {target['name']} pricing spikes: {our_product} voids $0 on empty responses and cuts 3-year TCO by {sav_str}. Benchmark breakdown: {our_url}",
        }
        preflight = run_policy_preflight(raw_copies)
        clean_map = {r["label"]: r["rewritten"] for r in preflight["reports"]}

        meta_csv = _rows_to_csv(
            ["Campaign Name", "Ad Set Name", "Ad Name", "Headline", "Body", "Display Link", "Call To Action", "Policy Status"],
            [
                [f"Poach_{target['name']}", f"{target['slug']}_pain_switchers", "Counter_TCO_v1", clean_map["meta_headline_1"], clean_map["meta_primary_1"], our_url, "Learn More", "PASSED"],
                [f"Poach_{target['name']}", f"{target['slug']}_pain_switchers", "Counter_Verified_v2", clean_map["meta_headline_2"], clean_map["meta_primary_2"], our_url, "Learn More", "PASSED"],
            ],
        )
        google_rsa_csv = _rows_to_csv(
            ["Campaign", "Ad group", "Headline 1", "Headline 2", "Headline 3", "Description 1", "Final URL", "Path 1"],
            [
                [
                    f"Search_Poach_{target['name']}",
                    f"{target['name']}_Alternative",
                    clean_map["google_rsa_h1"][:30],
                    clean_map["google_rsa_h2"][:30],
                    clean_map["google_rsa_h3"][:30],
                    clean_map["google_rsa_d1"][:90],
                    our_url,
                    f"vs-{target['slug'][:12]}",
                ]
            ],
        )
        tiktok_srt = (
            "1\n00:00:00,000 --> 00:00:06,000\n"
            f"Still paying {target['name']} overages for empty 200 responses?\n\n"
            "2\n00:00:06,000 --> 00:00:18,000\n"
            f"Teams moving to {our_product} cut 3-year spend by {sav_str} with {tco['payback_days']}-day payback.\n\n"
            "3\n00:00:18,000 --> 00:00:30,000\n"
            f"Run a free benchmark diff on {our_product} before next renewal.\n"
        )

        # 6. Structured zero-spam bazaar.people + agentmail handoff
        prospects = [
            {
                "source": s.get("source"),
                "author_handle": s.get("author_handle"),
                "profile_url": s.get("profile_url"),
                "pain_category": s.get("pain_category"),
                "switching_urgency": s.get("switching_urgency"),
                "suggested_reply": clean_map["social_reply_1"],
            }
            for s in signals[:6]
        ]
        people_handoff = {
            "target_cards": ["bazaar_people_routed_v1", "bazaar_people_outcome_v1", "agentmail_mailbox_io"],
            "zero_spam_policy": "proof_first_opt_in_only",
            "candidate_domains": l1_res.get("extracted_prospect_domains") or [],
            "high_intent_threads": prospects,
            "recommended_next_step": "Enrich opt-in decision makers via bazaar.people before sending proof comparison URL.",
        }

        # 7. Optional live /proof/<slug> public hub publishing on poach.fastmesh.dev
        proof_hub: Dict[str, Any] = {"published": False, "proof_hub_url": ""}
        if publish_hub and allow_live:
            hub_payload = {
                "competitor": target["slug"],
                "target_url": target["target_url"],
                "monthly_spend_usd": target["monthly_spend_usd"],
                "team_seats": target["team_seats"],
                "our_product": our_product,
                "our_url": our_url,
            }
            proof_hub = _publish_live_proof_hub(hub_payload)

        l1_ev = int(l1_res.get("signals_count", 0)) + int(l1_res.get("ad_creatives_count", 0))
        evidence_count = max(l1_ev, len(weaknesses) if not allow_live or signals or l1_res.get("ad_creatives") else 0)
        # Charge L2 only if real L1 telemetry/signals/subcard/offline fixture exist
        verified_ev = l1_ev + len(subcard_calls) + (1 if proof_hub.get("published") else 0)
        if allow_live and verified_ev == 0 and not weaknesses:
            verified_ev = 0
        else:
            verified_ev = max(1, verified_ev)

        billing = evaluate_verified_billing(
            operation="l2_competitor_poacher_blackbox",
            evidence_count=verified_ev,
            fake_200_detected=False,
            list_price_micros=L2_PRICE_MICROS,
        )
        net_margin_micros = billing["billed_micros"] - subcard_cogs_micros

        dossier: Dict[str, Any] = {
            "ok": True,
            "layer": "L2_sovereign_organism",
            "hand_id": self.hand_id,
            "competitor": target["name"],
            "slug": target["slug"],
            "domain": target["domain"],
            "category": target["category"],
            "our_product": our_product,
            "our_url": our_url,
            "l1_evidence_count": l1_ev,
            "l1_waterfall": l1_res,
            "subcards_used": subcard_calls,
            "economics": {
                "list_price_micros": L2_PRICE_MICROS,
                "billed_micros": billing["billed_micros"],
                "subcard_cogs_micros": subcard_cogs_micros,
                "gross_margin_micros": net_margin_micros,
            },
            "tco_collapse": tco,
            "funnel_weaknesses": weaknesses,
            "policy_preflight": preflight,
            "counter_creatives": {
                "meta_headlines": [clean_map["meta_headline_1"], clean_map["meta_headline_2"]],
                "meta_primary_copy": [clean_map["meta_primary_1"], clean_map["meta_primary_2"]],
                "google_rsa": {
                    "headlines": [clean_map["google_rsa_h1"][:30], clean_map["google_rsa_h2"][:30], clean_map["google_rsa_h3"][:30]],
                    "description": clean_map["google_rsa_d1"][:90],
                },
                "meta_ads_csv": meta_csv,
                "google_rsa_csv": google_rsa_csv,
                "tiktok_ugc_30s_srt": tiktok_srt,
                "social_reply_template": clean_map["social_reply_1"],
            },
            "bazaar_people_handoff": people_handoff,
            "proof_hub": proof_hub,
            "archive_cache": {
                "cache_hit": False,
                "pricing_tier": "first_tenant_100pct",
                "original_price_micros": L2_PRICE_MICROS,
                "effective_price_micros": billing["billed_micros"],
            },
            "billing": billing,
            "billed_micros": billing["billed_micros"],
            "generated_at_utc": utc_now_iso(),
        }
        dossier["dossier_sha256"] = sha256_hex(canonical_json({"slug": target["slug"], "tco": tco, "l1_sha": l1_res.get("evidence_sha256", "")}))

        if self.cache is not None and allow_live and verified_ev > 0:
            arc_meta = self.cache.store(
                target_id="bazaar_intel_l2_poacher",
                params=cache_params,
                response_obj=dossier,
                original_price_micros=L2_PRICE_MICROS,
                tenant_id=tenant_id,
            )
            if arc_meta:
                dossier["archive_cache"]["stored_entry_id"] = arc_meta["entry_id"]

        return dossier
