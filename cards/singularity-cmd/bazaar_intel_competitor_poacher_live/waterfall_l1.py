"""Layer 1 (10x treg): Multi-Source Competitor Ad Library & Social Pain Waterfall Router.

Surpasses raw treg pass-through calls across 4 structural wedges:
  1. Multi-provider waterfall (Free US-direct HN/GitHub/Bluesky/StackExchange/Lobsters/Reddit-ArcticShift
     + optional Apify/Treg/Monid wholesale bridges) with ZERO charge on misses or fake-200s.
  2. Live Competitor Ad-Pixel, Funnel & Pricing Telemetry (Meta/Google/TikTok/LinkedIn Ad Library URLs,
     detected retargeting pixels, contact-sales gates, per-seat/overage traps).
  3. Deterministic 6-category pain-signal scoring (pain_severity_score, intent_score, switching_urgency).
  4. Steel-Core ArchiveCache (100% new-tenant / 10% repeat-tenant) + BYOK 0% markup.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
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
    detect_fake_200,
    inspect_tls_certificate,
    safe_http_get,
    scrub_pii_text,
    scrub_secrets,
    sha256_hex,
    utc_now_iso,
    validate_public_url,
)

PAIN_CATEGORY_RULES: Tuple[Tuple[str, int, Tuple[str, ...]], ...] = (
    (
        "fake_200_billing",
        24,
        (
            "fake 200",
            "empty 200",
            "200 ok",
            "soft block",
            "cloudflare",
            "captcha",
            "empty markdown",
            "credits deducted",
            "credit burn",
            "burn credits",
            "burned credits",
            "undelivered",
            "empty payload",
            "charged on empty",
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
            "add-on",
            "tax",
            "10x",
            "3x",
            "shock",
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
            "cap",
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
            "enterprise",
            "seat",
            "migrating",
            "migrate",
            "leaving",
            "alternative",
            "vendor-neutral",
            "self-host",
            "opentelemetry",
            "decoupl",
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
            "error handling",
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
    ("zero-charge", 14),
    ("evaluation", 14),
)

_AD_STACK_SIGNATURES: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("Meta Pixel (Facebook/IG Ads)", "meta_ads", re.compile(r"connect\.facebook\.net|fbq\s*\(|fbevents\.js", re.I)),
    ("Google Ads / Tag Manager", "google_ads", re.compile(r"googletagmanager\.com|googleadservices\.com|gtag\s*\(\s*['\"]config['\"]\s*,\s*['\"]AW-", re.I)),
    ("TikTok Pixel", "tiktok_ads", re.compile(r"analytics\.tiktok\.com|ttq\.load", re.I)),
    ("LinkedIn Insight Tag", "linkedin_ads", re.compile(r"snap\.licdn\.com|_linkedin_partner_id", re.I)),
    ("Reddit Pixel", "reddit_ads", re.compile(r"redditstatic\.com/ads/pixel|rdt\s*\(", re.I)),
    ("X / Twitter Pixel", "x_ads", re.compile(r"static\.ads-twitter\.com|twq\s*\(", re.I)),
    ("Cloudflare", "infra", re.compile(r"cloudflare|cf-ray|__cf_bm", re.I)),
    ("Stripe", "billing", re.compile(r"js\.stripe\.com|stripe-js", re.I)),
    ("Datadog RUM", "telemetry", re.compile(r"datadoghq\.com|dd-rum|datadog-rum", re.I)),
    ("Segment / PostHog", "analytics", re.compile(r"cdn\.segment\.com|posthog", re.I)),
    ("HubSpot / Intercom", "crm", re.compile(r"js\.hs-scripts\.com|widget\.intercom\.io", re.I)),
)

_PRICING_FRICTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("contact_sales_gate", re.compile(r"contact\s+sales|talk\s+to\s+sales|request\s+a\s+demo|custom\s+pricing", re.I)),
    ("per_seat_tax", re.compile(r"per\s+(?:seat|user|member)|/\s*(?:seat|user|member)", re.I)),
    ("usage_overage_risk", re.compile(r"overage|on-demand\s+rate|additional\s+usage|metered|per\s+100\s*gb|per\s+custom\s+metric", re.I)),
    ("credit_expiration_risk", re.compile(r"monthly\s+credits|credit\s+pack|credits\s+per\s+month|export\s+credits", re.I)),
    ("sso_enterprise_paywall", re.compile(r"saml\s+sso|enterprise\s+sso|single\s+sign-on", re.I)),
    ("mau_step_pricing", re.compile(r"monthly\s+active\s+users|\bmau\b", re.I)),
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_H1_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.I | re.S)
_META_DESC_RE = re.compile(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']', re.I | re.S)
_PRICE_DOLLAR_RE = re.compile(
    r"\$\s?\d{1,5}(?:,\d{3})*(?:\.\d{2})?(?:\s*/\s*(?:mo|month|yr|year|seat|user|host|gb|1k|call))?",
    re.I,
)
_DOMAIN_TOKEN_RE = re.compile(r"\b([a-z0-9-]{2,}\.(?:com|io|dev|ai|co|org|net|app|cloud))\b", re.I)

L1_PRICE_MICROS = 25_000  # $0.025 unified ad + multi-social waterfall

WaterfallInvoker = Callable[[str, Dict[str, Any], int, str], Dict[str, Any]]


def classify_pain_signal(*, title: str, excerpt: str, points_or_comments: int = 0) -> Dict[str, Any]:
    """Deterministically classify a public pain signal into category, tags, severity, and intent."""
    haystack = f"{title} {excerpt}".lower()
    scores: Dict[str, int] = {}
    matched_tags: List[str] = []

    for category, weight, keywords in PAIN_CATEGORY_RULES:
        hits = sum(1 for kw in keywords if kw in haystack)
        if hits > 0:
            scores[category] = weight + min(30, hits * 9)
            matched_tags.append(category)

    if scores:
        primary_category = max(scores.items(), key=lambda kv: (kv[1], kv[0]))[0]
        raw_pain = 44 + scores[primary_category] + (len(scores) - 1) * 5
    else:
        primary_category = "pricing_spike"
        matched_tags = ["pricing_spike"]
        raw_pain = 46

    engagement = max(0, int(points_or_comments))
    if engagement >= 250:
        eng_boost = 15
    elif engagement >= 100:
        eng_boost = 11
    elif engagement >= 30:
        eng_boost = 7
    elif engagement >= 10:
        eng_boost = 4
    else:
        eng_boost = 1

    severity = max(35, min(99, int(raw_pain + eng_boost)))
    intent_boost = sum(w for kw, w in INTENT_KEYWORDS if kw in haystack)
    intent = max(35, min(98, int(38 + min(42, intent_boost) + round(severity * 0.2))))

    combined = severity * 0.6 + intent * 0.4
    if combined >= 88:
        urgency = "critical"
    elif combined >= 75:
        urgency = "high"
    elif combined >= 58:
        urgency = "medium"
    else:
        urgency = "low"

    return {
        "pain_category": primary_category,
        "pain_tags": sorted(set(matched_tags)),
        "pain_severity_score": severity,
        "intent_score": intent,
        "switching_urgency": urgency,
    }


def evaluate_verified_billing(
    *,
    operation: str,
    evidence_count: int,
    fake_200_detected: bool,
    fake_200_reason: str = "",
    list_price_micros: int = L1_PRICE_MICROS,
    cache_hit_price_micros: Optional[int] = None,
    byok_zero_markup: bool = False,
) -> Dict[str, Any]:
    """Never charge on fake-200, empty payloads, or misses; apply 10% ArchiveCache & 0% BYOK."""
    if fake_200_detected:
        return {
            "operation": operation,
            "billing_verified": False,
            "fake_200_detected": True,
            "void_reason": fake_200_reason or "fake_200_soft_block_detected",
            "billed_micros": 0,
            "charge_status": "zero_charge_voided",
            "guarantee": "anti_fake_200_zero_charge_enforced",
        }
    if int(evidence_count) <= 0:
        return {
            "operation": operation,
            "billing_verified": False,
            "fake_200_detected": False,
            "void_reason": "zero_verified_evidence_items",
            "billed_micros": 0,
            "charge_status": "zero_charge_voided",
            "guarantee": "anti_fake_200_zero_charge_enforced",
        }
    if byok_zero_markup:
        billed = 0
        status = "byok_0pct_markup"
    elif cache_hit_price_micros is not None:
        billed = max(0, int(cache_hit_price_micros))
        status = "charged_archive_cache"
    else:
        billed = max(0, int(list_price_micros))
        status = "charged_verified_live"
    return {
        "operation": operation,
        "billing_verified": True,
        "fake_200_detected": False,
        "void_reason": "",
        "billed_micros": billed,
        "charge_status": status,
        "guarantee": "anti_fake_200_zero_charge_enforced",
    }


def build_ad_library_urls(brand_or_query: str, domain: str = "", country: str = "US") -> Dict[str, str]:
    q = urllib_parse.quote(brand_or_query.strip())
    dom = urllib_parse.quote(domain.strip()) if domain.strip() else q
    cc = urllib_parse.quote(country.strip().upper() or "US")
    return {
        "meta_ad_library": f"https://www.facebook.com/ads/library/?active_status=active&ad_type=all&country={cc}&q={q}&search_type=keyword_unordered",
        "google_ads_transparency": f"https://adstransparency.google.com/?region={cc}&domain={dom}",
        "tiktok_ad_library": f"https://library.tiktok.com/ads?region=all&adv_name={q}",
        "linkedin_ad_library": f"https://www.linkedin.com/ad-library/search?accountOwner={q}",
        "reddit_ad_inspiration": f"https://www.reddit.com/advertising/ad-inspiration/",
    }


def parse_ad_and_pricing_html(html_text: str, headers: Dict[str, str]) -> Dict[str, Any]:
    title_m = _TITLE_RE.search(html_text)
    h1_m = _H1_RE.search(html_text)
    desc_m = _META_DESC_RE.search(html_text)
    title = scrub_pii_text(title_m.group(1), max_len=160) if title_m else ""
    h1 = scrub_pii_text(h1_m.group(1), max_len=160) if h1_m else ""
    description = scrub_pii_text(desc_m.group(1), max_len=240) if desc_m else ""

    header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
    combined = header_blob + "\n" + html_text[:98304]

    ad_channels: List[str] = []
    detected_stack: List[Dict[str, str]] = []
    for name, channel, pat in _AD_STACK_SIGNATURES:
        if pat.search(combined):
            detected_stack.append({"name": name, "channel": channel})
            if channel.endswith("_ads") and channel not in ad_channels:
                ad_channels.append(channel)

    pricing_frictions = [label for label, pat in _PRICING_FRICTION_PATTERNS if pat.search(html_text[:98304])]
    price_mentions = sorted({m.group(0).strip() for m in _PRICE_DOLLAR_RE.finditer(html_text[:98304])})[:12]

    return {
        "page_title": title,
        "h1": h1,
        "meta_description": description,
        "ad_channels_detected": ad_channels,
        "detected_stack": detected_stack,
        "pricing_frictions": pricing_frictions,
        "price_mentions": price_mentions,
    }


def fetch_hn_algolia(query: str, *, limit: int = 6, allow_live: bool = True, timeout_s: float = 5.5) -> Dict[str, Any]:
    url = "https://hn.algolia.com/api/v1/search_by_date?" + urllib_parse.urlencode(
        {"query": query, "tags": "(story,comment)", "hitsPerPage": str(max(1, min(15, limit)))}
    )
    resp = safe_http_get(url, timeout_s=timeout_s, allow_live_network=allow_live)
    if resp["offline"] or not resp["ok"]:
        return {"source": "hackernews", "ok": False, "fake_200": False, "items": [], "error": resp["error"]}
    try:
        payload = json.loads(resp["body"])
    except ValueError:
        payload = None
    fake = detect_fake_200(status_code=resp["status_code"], body=resp["body"], content_type="application/json", parsed_json=payload)
    if fake["is_fake_200"] or not isinstance(payload, dict):
        return {"source": "hackernews", "ok": False, "fake_200": True, "reason": fake["reason"], "items": [], "error": fake["reason"]}
    items: List[Dict[str, Any]] = []
    for hit in (payload.get("hits") or [])[:limit]:
        if not isinstance(hit, dict):
            continue
        oid = str(hit.get("objectID") or "").strip()
        title = scrub_pii_text(str(hit.get("title") or hit.get("story_title") or ""), max_len=180)
        excerpt = scrub_pii_text(str(hit.get("comment_text") or hit.get("story_text") or title), max_len=320)
        if not title and not excerpt:
            continue
        if not title:
            title = excerpt[:110]
        author = re.sub(r"[^A-Za-z0-9_.-]", "", str(hit.get("author") or "hn_user"))[:40] or "hn_user"
        pts = int(hit.get("points") or 0) + int(hit.get("num_comments") or 0)
        cls = classify_pain_signal(title=title, excerpt=excerpt, points_or_comments=pts)
        items.append(
            {
                "source": "hackernews",
                "external_id": f"hn-{oid or sha256_hex(title)[:10]}",
                "title": title,
                "excerpt": excerpt,
                "url": str(hit.get("url") or hit.get("story_url") or f"https://news.ycombinator.com/item?id={oid}"),
                "discussion_url": f"https://news.ycombinator.com/item?id={oid}" if oid else "",
                "author_handle": author,
                "profile_url": f"https://news.ycombinator.com/user?id={author}",
                "points_or_comments": pts,
                "published_at_utc": str(hit.get("created_at") or utc_now_iso()),
                **cls,
            }
        )
    return {"source": "hackernews", "ok": True, "fake_200": False, "items": items, "error": ""}


def fetch_github_issues(query: str, *, repos: Sequence[str] = (), limit: int = 6, allow_live: bool = True, timeout_s: float = 5.5) -> Dict[str, Any]:
    repo_part = f"repo:{repos[0]} " if repos else ""
    gh_q = f"{repo_part}{query} (pricing OR rate limit OR billing OR 200 OR timeout OR alternative) is:issue"
    url = "https://api.github.com/search/issues?" + urllib_parse.urlencode(
        {"q": gh_q, "sort": "comments", "order": "desc", "per_page": str(max(1, min(15, limit)))}
    )
    hdrs = {"Accept": "application/vnd.github+json"}
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        hdrs["Authorization"] = f"Bearer {gh_tok}"
    resp = safe_http_get(url, headers=hdrs, timeout_s=timeout_s, allow_live_network=allow_live)
    if resp["offline"] or not resp["ok"]:
        return {"source": "github", "ok": False, "fake_200": False, "items": [], "error": resp["error"]}
    try:
        payload = json.loads(resp["body"])
    except ValueError:
        payload = None
    fake = detect_fake_200(status_code=resp["status_code"], body=resp["body"], content_type="application/json", parsed_json=payload)
    if fake["is_fake_200"] or not isinstance(payload, dict):
        return {"source": "github", "ok": False, "fake_200": True, "reason": fake["reason"], "items": [], "error": fake["reason"]}
    items: List[Dict[str, Any]] = []
    for issue in (payload.get("items") or [])[:limit]:
        if not isinstance(issue, dict):
            continue
        iid = str(issue.get("id") or issue.get("number") or "")
        title = scrub_pii_text(str(issue.get("title") or ""), max_len=180)
        excerpt = scrub_pii_text(str(issue.get("body") or title), max_len=320)
        if not title:
            continue
        uobj = issue.get("user") if isinstance(issue.get("user"), dict) else {}
        author = re.sub(r"[^A-Za-z0-9_.-]", "", str(uobj.get("login") or "gh_user"))[:40] or "gh_user"
        comments = int(issue.get("comments") or 0)
        cls = classify_pain_signal(title=title, excerpt=excerpt, points_or_comments=comments)
        items.append(
            {
                "source": "github",
                "external_id": f"gh-{iid or sha256_hex(title)[:10]}",
                "title": title,
                "excerpt": excerpt,
                "url": str(issue.get("html_url") or "https://github.com/"),
                "discussion_url": str(issue.get("html_url") or ""),
                "author_handle": author,
                "profile_url": f"https://github.com/{author}",
                "points_or_comments": comments,
                "published_at_utc": str(issue.get("created_at") or utc_now_iso()),
                **cls,
            }
        )
    return {"source": "github", "ok": True, "fake_200": False, "items": items, "error": ""}


def fetch_bluesky_posts(query: str, *, limit: int = 6, allow_live: bool = True, timeout_s: float = 5.5) -> Dict[str, Any]:
    url = "https://api.bsky.app/xrpc/app.bsky.feed.searchPosts?" + urllib_parse.urlencode(
        {"q": query, "limit": str(max(1, min(15, limit)))}
    )
    resp = safe_http_get(url, timeout_s=timeout_s, allow_live_network=allow_live)
    if resp["offline"] or not resp["ok"]:
        return {"source": "bluesky", "ok": False, "fake_200": False, "items": [], "error": resp["error"]}
    try:
        payload = json.loads(resp["body"])
    except ValueError:
        payload = None
    fake = detect_fake_200(status_code=resp["status_code"], body=resp["body"], content_type="application/json", parsed_json=payload)
    if fake["is_fake_200"] or not isinstance(payload, dict):
        return {"source": "bluesky", "ok": False, "fake_200": True, "reason": fake["reason"], "items": [], "error": fake["reason"]}
    items: List[Dict[str, Any]] = []
    for post in (payload.get("posts") or [])[:limit]:
        if not isinstance(post, dict):
            continue
        rec = post.get("record") if isinstance(post.get("record"), dict) else {}
        auth = post.get("author") if isinstance(post.get("author"), dict) else {}
        handle = re.sub(r"[^A-Za-z0-9_.-]", "", str(auth.get("handle") or "bsky_user"))[:60] or "bsky_user"
        text = scrub_pii_text(str(rec.get("text") or ""), max_len=320)
        if not text:
            continue
        uri = str(post.get("uri") or "")
        rkey = uri.rsplit("/", 1)[-1] if "/" in uri else ""
        post_url = f"https://bsky.app/profile/{handle}/post/{rkey}" if rkey else f"https://bsky.app/profile/{handle}"
        eng = int(post.get("likeCount") or 0) + int(post.get("replyCount") or 0) + int(post.get("repostCount") or 0)
        cls = classify_pain_signal(title=text[:110], excerpt=text, points_or_comments=eng)
        items.append(
            {
                "source": "bluesky",
                "external_id": f"bsky-{sha256_hex(uri or text)[:12]}",
                "title": text[:110],
                "excerpt": text,
                "url": post_url,
                "discussion_url": post_url,
                "author_handle": handle,
                "profile_url": f"https://bsky.app/profile/{handle}",
                "points_or_comments": eng,
                "published_at_utc": str(rec.get("createdAt") or utc_now_iso()),
                **cls,
            }
        )
    return {"source": "bluesky", "ok": True, "fake_200": False, "items": items, "error": ""}


def fetch_stackexchange(query: str, *, limit: int = 5, allow_live: bool = True, timeout_s: float = 5.5) -> Dict[str, Any]:
    url = "https://api.stackexchange.com/2.3/search/advanced?" + urllib_parse.urlencode(
        {"order": "desc", "sort": "activity", "q": query, "site": "stackoverflow", "pagesize": str(max(1, min(10, limit)))}
    )
    resp = safe_http_get(url, timeout_s=timeout_s, allow_live_network=allow_live)
    if resp["offline"] or not resp["ok"]:
        return {"source": "stackexchange", "ok": False, "fake_200": False, "items": [], "error": resp["error"]}
    try:
        payload = json.loads(resp["body"])
    except ValueError:
        payload = None
    fake = detect_fake_200(status_code=resp["status_code"], body=resp["body"], content_type="application/json", parsed_json=payload)
    if fake["is_fake_200"] or not isinstance(payload, dict):
        return {"source": "stackexchange", "ok": False, "fake_200": True, "reason": fake["reason"], "items": [], "error": fake["reason"]}
    items: List[Dict[str, Any]] = []
    for qitem in (payload.get("items") or [])[:limit]:
        if not isinstance(qitem, dict):
            continue
        title = scrub_pii_text(str(qitem.get("title") or ""), max_len=180)
        if not title:
            continue
        owner = qitem.get("owner") if isinstance(qitem.get("owner"), dict) else {}
        author = re.sub(r"[^A-Za-z0-9_.-]", "", str(owner.get("display_name") or "so_user"))[:40] or "so_user"
        tags_str = ", ".join(str(t) for t in (qitem.get("tags") or [])[:5])
        excerpt = f"Tags: {tags_str} | Answers: {qitem.get('answer_count', 0)}"
        pts = int(qitem.get("score") or 0) + int(qitem.get("answer_count") or 0)
        cls = classify_pain_signal(title=title, excerpt=excerpt, points_or_comments=pts)
        items.append(
            {
                "source": "stackexchange",
                "external_id": f"so-{qitem.get('question_id') or sha256_hex(title)[:10]}",
                "title": title,
                "excerpt": excerpt,
                "url": str(qitem.get("link") or "https://stackoverflow.com/"),
                "discussion_url": str(qitem.get("link") or ""),
                "author_handle": author,
                "profile_url": str(owner.get("link") or ""),
                "points_or_comments": pts,
                "published_at_utc": utc_now_iso(),
                **cls,
            }
        )
    return {"source": "stackexchange", "ok": True, "fake_200": False, "items": items, "error": ""}


def fetch_reddit_arcticshift(subreddit: str = "devops", query: str = "", *, limit: int = 5, allow_live: bool = True, timeout_s: float = 5.5) -> Dict[str, Any]:
    clean_sub = re.sub(r"[^A-Za-z0-9_]", "", subreddit or "devops") or "devops"
    url = "https://arctic-shift.photon-reddit.com/api/posts/search?" + urllib_parse.urlencode(
        {"subreddit": clean_sub, "limit": str(max(1, min(15, limit)))}
    )
    resp = safe_http_get(url, timeout_s=timeout_s, allow_live_network=allow_live)
    if resp["offline"] or not resp["ok"]:
        return {"source": "reddit_arcticshift", "ok": False, "fake_200": False, "items": [], "error": resp["error"]}
    try:
        payload = json.loads(resp["body"])
    except ValueError:
        payload = None
    fake = detect_fake_200(status_code=resp["status_code"], body=resp["body"], content_type="application/json", parsed_json=payload)
    if fake["is_fake_200"] or not isinstance(payload, dict):
        return {"source": "reddit_arcticshift", "ok": False, "fake_200": True, "reason": fake["reason"], "items": [], "error": fake["reason"]}
    q_tokens = [tok.lower() for tok in (query or "").split() if len(tok) >= 3]
    items: List[Dict[str, Any]] = []
    for post in payload.get("data") or []:
        if not isinstance(post, dict):
            continue
        title = scrub_pii_text(str(post.get("title") or ""), max_len=180)
        selftext = scrub_pii_text(str(post.get("selftext") or title), max_len=320)
        if q_tokens and not any(t in f"{title} {selftext}".lower() for t in q_tokens):
            continue
        author = re.sub(r"[^A-Za-z0-9_.-]", "", str(post.get("author") or "reddit_user"))[:40] or "reddit_user"
        pts = int(post.get("score") or 0) + int(post.get("num_comments") or 0)
        permalink = str(post.get("permalink") or "")
        full_url = f"https://www.reddit.com{permalink}" if permalink.startswith("/") else str(post.get("url") or "https://www.reddit.com")
        cls = classify_pain_signal(title=title, excerpt=selftext, points_or_comments=pts)
        items.append(
            {
                "source": "reddit",
                "external_id": f"rd-{post.get('id') or sha256_hex(title)[:10]}",
                "title": title,
                "excerpt": selftext,
                "url": full_url,
                "discussion_url": full_url,
                "author_handle": author,
                "profile_url": f"https://www.reddit.com/user/{author}",
                "points_or_comments": pts,
                "published_at_utc": utc_now_iso(),
                **cls,
            }
        )
        if len(items) >= limit:
            break
    return {"source": "reddit_arcticshift", "ok": True, "fake_200": False, "items": items, "error": ""}


def _call_direct_apify_byok(actor_id: str, actor_input: Dict[str, Any], token: str, timeout_s: float = 35.0) -> Dict[str, Any]:
    """BYOK 0% markup direct Apify actor synchronous dataset invocation."""
    slug = actor_id.replace("/", "~")
    url = f"https://api.apify.com/v2/acts/{urllib_parse.quote(slug, safe='~')}/run-sync-get-dataset-items?timeout={int(timeout_s)}&limit=10"
    req = urllib_request.Request(
        url,
        data=json.dumps(actor_input).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token.strip()}"},
    )
    opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s + 5.0) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            rows = json.loads(raw)
            return {"ok": isinstance(rows, list), "rows": rows if isinstance(rows, list) else [], "served_by": f"byok_apify:{actor_id}"}
    except Exception as exc:
        return {"ok": False, "rows": [], "error": scrub_secrets(f"{type(exc).__name__}: {exc}"), "served_by": f"byok_apify:{actor_id}"}


def _normalize_ad_rows(rows: Sequence[Dict[str, Any]], library: str, brand: str) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for idx, row in enumerate(rows[:15]):
        if not isinstance(row, dict):
            continue
        snap = row.get("snapshot") if isinstance(row.get("snapshot"), dict) else {}
        body_obj = snap.get("body") if isinstance(snap.get("body"), dict) else {}
        copy_txt = scrub_pii_text(
            str(
                row.get("ad_creative_body")
                or row.get("body")
                or row.get("text")
                or body_obj.get("text")
                or snap.get("title")
                or ""
            ),
            max_len=360,
        )
        headline = scrub_pii_text(
            str(row.get("title") or row.get("headline") or snap.get("title") or snap.get("cta_text") or f"{brand} Ad #{idx + 1}"),
            max_len=140,
        )
        landing = str(row.get("link_url") or snap.get("link_url") or row.get("landing_url") or row.get("url") or "").strip()
        cta = str(row.get("cta_text") or snap.get("cta_text") or row.get("cta") or "Learn More").strip()
        ad_id = str(row.get("ad_archive_id") or row.get("adArchiveID") or row.get("id") or f"{library}-{idx}")
        normalized.append(
            {
                "library": library,
                "ad_id": ad_id,
                "brand": str(row.get("page_name") or row.get("advertiser") or brand),
                "format": str(row.get("display_format") or snap.get("display_format") or row.get("format") or "mixed"),
                "headline": headline,
                "copy": copy_txt,
                "cta": cta,
                "landing_url": landing,
                "start_date": str(row.get("start_date_formatted") or row.get("startDate") or ""),
                "is_active": bool(row.get("is_active", True)),
            }
        )
    return normalized


class AdSocialWaterfallRouter:
    """L1 Routed Waterfall Engine replacing fragmented treg Ad Library + Social APIs."""

    def __init__(self, cache: Optional[ArchiveCache] = None) -> None:
        self.cache = cache

    def run_waterfall(
        self,
        payload: Mapping[str, Any],
        *,
        allow_live: bool = True,
        bazaar_invoker: Optional[WaterfallInvoker] = None,
    ) -> Dict[str, Any]:
        # Optional upstream_response inspection for anti-fake-200 verification
        upstream_resp = payload.get("upstream_response")
        if isinstance(upstream_resp, Mapping):
            fake = detect_fake_200(
                status_code=int(upstream_resp.get("status_code", 200)),
                body=str(upstream_resp.get("body", "")),
                content_type=str(upstream_resp.get("content_type", "application/json")),
            )
            if fake["is_fake_200"] or not fake["is_valid_content"]:
                billing = evaluate_verified_billing(
                    operation="l1_ad_social_waterfall",
                    evidence_count=0,
                    fake_200_detected=True,
                    fake_200_reason=str(fake["reason"]),
                )
                return {
                    "ok": True,
                    "layer": "L1_meta_routed",
                    "status": "voided_fake_200",
                    "fake_200_check": fake,
                    "billing": billing,
                    "billed_micros": 0,
                    "signals_count": 0,
                    "signals": [],
                    "ad_creatives": [],
                }

        competitor = str(payload.get("competitor") or payload.get("brand") or payload.get("query") or "").strip()
        if not competitor:
            raise ValueError("Provide non-empty 'competitor', 'brand', or 'query'")

        target_url = str(payload.get("target_url") or payload.get("url") or "").strip()
        domain = str(payload.get("domain") or "").strip().lower()
        if target_url:
            info = validate_public_url(target_url, resolve_dns=False)
            domain = info["hostname"]
        elif domain:
            info = validate_public_url(f"https://{domain}", resolve_dns=False)
            target_url = info["url"]
            domain = info["hostname"]

        tenant_id = str(payload.get("tenant_id") or "default").strip() or "default"
        byok_apify = str(payload.get("byok_apify_token") or os.environ.get("APIFY_TOKEN") or "").strip()
        no_cache = bool(payload.get("no_cache") or payload.get("force_refresh"))
        include_ad_library = bool(payload.get("include_ad_library", False))
        subreddit = str(payload.get("subreddit") or "devops").strip()
        country = str(payload.get("country") or "US").strip().upper()
        limit = max(1, min(12, int(payload.get("limit") or 6)))
        sources = payload.get("sources")
        if not isinstance(sources, list) or not sources:
            sources = ["hackernews", "github", "bluesky", "stackexchange", "reddit"]

        cache_params = {
            "competitor": competitor.lower(),
            "domain": domain,
            "target_url": target_url,
            "sources": sorted(str(s) for s in sources),
            "include_ad_library": include_ad_library,
            "country": country,
            "limit": limit,
        }

        if self.cache is not None and not no_cache and allow_live:
            hit = self.cache.lookup(target_id="bazaar_intel_l1_waterfall", params=cache_params, tenant_id=tenant_id)
            if hit is not None:
                cached = dict(hit["payload"])
                billing = evaluate_verified_billing(
                    operation="l1_ad_social_waterfall",
                    evidence_count=max(1, int(cached.get("signals_count", 0)) + len(cached.get("ad_creatives", []))),
                    fake_200_detected=False,
                    list_price_micros=L1_PRICE_MICROS,
                    cache_hit_price_micros=hit["effective_price_micros"],
                    byok_zero_markup=bool(byok_apify and include_ad_library),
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

        # Execute parallel free-first US-direct social waterfall + landing ad-pixel audit
        source_status: Dict[str, Any] = {}
        signals: List[Dict[str, Any]] = []
        ad_creatives: List[Dict[str, Any]] = []

        preloaded_signals = payload.get("preloaded_signals")
        if isinstance(preloaded_signals, list):
            for ps in preloaded_signals[:20]:
                if isinstance(ps, Mapping):
                    t_txt = scrub_pii_text(str(ps.get("title") or ""), max_len=180)
                    e_txt = scrub_pii_text(str(ps.get("excerpt") or t_txt), max_len=320)
                    if not t_txt and not e_txt:
                        continue
                    pts = int(ps.get("points_or_comments") or 0)
                    cls = classify_pain_signal(title=t_txt, excerpt=e_txt, points_or_comments=pts)
                    signals.append(
                        {
                            "source": str(ps.get("source") or "preloaded"),
                            "external_id": str(ps.get("external_id") or f"pre-{sha256_hex(t_txt or e_txt)[:10]}"),
                            "title": t_txt or e_txt[:110],
                            "excerpt": e_txt,
                            "url": str(ps.get("url") or "https://example.com/"),
                            "discussion_url": str(ps.get("discussion_url") or ps.get("url") or ""),
                            "author_handle": str(ps.get("author_handle") or "verified_user"),
                            "profile_url": str(ps.get("profile_url") or ""),
                            "points_or_comments": pts,
                            "published_at_utc": str(ps.get("published_at_utc") or utc_now_iso()),
                            **cls,
                        }
                    )
            source_status["preloaded"] = {"ok": True, "count": len(signals), "fake_200": False, "error": ""}

        preloaded_ads = payload.get("preloaded_ads")
        if isinstance(preloaded_ads, list) and preloaded_ads:
            ad_creatives.extend(_normalize_ad_rows(preloaded_ads, "preloaded_ad_library", competitor))

        landing_audit: Dict[str, Any] = {}

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs: Dict[str, Any] = {}
            if "hackernews" in sources or "hn" in sources:
                futs["hackernews"] = pool.submit(fetch_hn_algolia, f"{competitor} pricing", limit=limit, allow_live=allow_live)
            if "github" in sources:
                futs["github"] = pool.submit(fetch_github_issues, competitor, limit=limit, allow_live=allow_live)
            if "bluesky" in sources:
                futs["bluesky"] = pool.submit(fetch_bluesky_posts, competitor, limit=limit, allow_live=allow_live)
            if "stackexchange" in sources:
                futs["stackexchange"] = pool.submit(fetch_stackexchange, competitor, limit=min(5, limit), allow_live=allow_live)
            if "reddit" in sources:
                futs["reddit"] = pool.submit(fetch_reddit_arcticshift, subreddit=subreddit, query=competitor, limit=limit, allow_live=allow_live)
            if target_url:
                futs["landing"] = pool.submit(safe_http_get, target_url, allow_live_network=allow_live)

            for key, fut in futs.items():
                if key == "landing":
                    lres = fut.result()
                    if lres.get("ok") and lres.get("body"):
                        fake_l = detect_fake_200(
                            status_code=lres["status_code"],
                            body=lres["body"],
                            content_type=lres["headers"].get("content-type", ""),
                        )
                        parsed_l = parse_ad_and_pricing_html(lres["body"], lres["headers"])
                        landing_audit = {
                            "url": lres["final_url"],
                            "http_status": lres["status_code"],
                            "latency_ms": lres["latency_ms"],
                            "fake_200_detected": fake_l["is_fake_200"],
                            **parsed_l,
                        }
                    else:
                        landing_audit = {"url": target_url, "http_status": lres.get("status_code", 0), "error": lres.get("error", "")}
                else:
                    sres = fut.result()
                    source_status[key] = {
                        "ok": bool(sres.get("ok")),
                        "count": len(sres.get("items") or []),
                        "fake_200": bool(sres.get("fake_200")),
                        "error": sres.get("error", ""),
                    }
                    signals.extend(sres.get("items") or [])

        # Optional deep live Ad Library enrichment (BYOK 0% markup -> Bazaar Apify/Treg bridge)
        ad_provider_used = "preloaded_ad_library" if ad_creatives else "ad_library_url_and_pixel_telemetry"
        if include_ad_library and allow_live:
            meta_url = build_ad_library_urls(competitor, domain, country)["meta_ad_library"]
            if byok_apify:
                ap_res = _call_direct_apify_byok(
                    "curious_coder/facebook-ads-library-scraper",
                    {"urls": [{"url": meta_url}], "scrapeAdDetails": False, "count": max(10, limit)},
                    byok_apify,
                )
                if ap_res.get("ok") and ap_res.get("rows"):
                    ad_creatives.extend(_normalize_ad_rows(ap_res["rows"], "meta_ad_library", competitor))
                    ad_provider_used = ap_res["served_by"]
            elif bazaar_invoker is not None:
                bz_res = bazaar_invoker(
                    "apify_actor_universal_bridge",
                    {
                        "action": "run",
                        "actor_id": "curious_coder/facebook-ads-library-scraper",
                        "input": {"urls": [{"url": meta_url}], "scrapeAdDetails": False, "count": max(10, limit)},
                    },
                    20_000,
                    f"l1:{sha256_hex(competitor)[:8]}:apify_ads",
                )
                if bz_res.get("ok"):
                    rows = (bz_res.get("output") or {}).get("items") or (bz_res.get("output") or {}).get("rows") or []
                    ad_creatives.extend(_normalize_ad_rows(rows, "meta_ad_library", competitor))
                    ad_provider_used = "bazaar:apify_actor_universal_bridge"

        # Sort signals strictly by composite urgency (severity*0.6 + intent*0.4)
        signals.sort(key=lambda s: (s.get("pain_severity_score", 0) * 0.6 + s.get("intent_score", 0) * 0.4), reverse=True)
        signals = signals[: max(limit * 2, 10)]

        # Extract candidate company domains mentioned inside pain signals (for downstream bazaar.people linkage)
        extracted_domains = sorted(
            {
                m.lower()
                for s in signals
                for m in _DOMAIN_TOKEN_RE.findall(f"{s.get('title', '')} {s.get('excerpt', '')}")
                if m.lower() != domain
            }
        )[:12]

        evidence_count = len(signals) + len(ad_creatives) + (1 if landing_audit.get("ad_channels_detected") or landing_audit.get("pricing_frictions") else 0)
        billing = evaluate_verified_billing(
            operation="l1_ad_social_waterfall",
            evidence_count=evidence_count,
            fake_200_detected=False,
            list_price_micros=L1_PRICE_MICROS,
            byok_zero_markup=bool(byok_apify and include_ad_library),
        )

        result: Dict[str, Any] = {
            "ok": True,
            "layer": "L1_meta_routed",
            "status": "ok" if evidence_count > 0 else "no_verified_evidence",
            "competitor": competitor,
            "domain": domain,
            "country": country,
            "ad_library_urls": build_ad_library_urls(competitor, domain, country),
            "ad_provider_used": ad_provider_used,
            "ad_creatives_count": len(ad_creatives),
            "ad_creatives": ad_creatives,
            "landing_ad_telemetry": landing_audit,
            "sources_status": source_status,
            "signals_count": len(signals),
            "signals": signals,
            "extracted_prospect_domains": extracted_domains,
            "archive_cache": {
                "cache_hit": False,
                "pricing_tier": "first_tenant_100pct",
                "original_price_micros": L1_PRICE_MICROS,
                "effective_price_micros": billing["billed_micros"],
            },
            "billing": billing,
            "billed_micros": billing["billed_micros"],
            "generated_at_utc": utc_now_iso(),
        }
        result["evidence_sha256"] = sha256_hex(canonical_json({"competitor": competitor, "signals": signals, "ads": ad_creatives}))

        if self.cache is not None and allow_live and evidence_count > 0:
            arc_meta = self.cache.store(
                target_id="bazaar_intel_l1_waterfall",
                params=cache_params,
                response_obj=result,
                original_price_micros=L1_PRICE_MICROS,
                tenant_id=tenant_id,
            )
            if arc_meta:
                result["archive_cache"]["stored_entry_id"] = arc_meta["entry_id"]

        return result
