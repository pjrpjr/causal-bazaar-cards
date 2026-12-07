"""L0_leaf Recipe: SSRF-Hardened Technical SEO & AI-Visibility Readiness Audit."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

TransportFn = Callable[[str, float], tuple[int, str]]
DnsResolverFn = Callable[[str, int], list[Any]]

AI_CRAWLERS: tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
)
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_META_DESC_RE = re.compile(r'(?is)<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']')
_CANONICAL_RE = re.compile(r'(?is)<link[^>]+rel=["\']canonical["\'][^>]+href=["\'](.*?)["\']')
_H1_RE = re.compile(r"(?is)<h1[^>]*>.*?</h1>")
_JSONLD_RE = re.compile(r'(?is)<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>')
_WAF_CHALLENGE_RE = re.compile(
    r"cf-browser-verification|checking your browser|<title>\s*just a moment|attention required!\s*\|\s*cloudflare|verify you are human",
    re.I,
)
_USER_AGENT = "CausalBazaar-TechGEOLeaf/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"


def normalize_public_domain(raw: str, *, dns_resolver: DnsResolverFn | None = None) -> str:
    text = str(raw or "").strip().lower()
    if "://" in text:
        text = (urllib.parse.urlsplit(text).hostname or "").strip().lower()
    text = text.rstrip(".")
    if not text or not _DOMAIN_RE.match(text) or text == "localhost" or text.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Disallowed domain: {raw!r}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise ValueError("Direct IP literals blocked")
    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    infos = resolver(text, 443)
    if not infos:
        raise ValueError(f"Unresolvable domain: {text}")
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_obj = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            raise ValueError(f"Non-public resolved IP blocked: {ip_obj}")
    return text


def _default_get(url: str, timeout: float = 8.0) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": _USER_AGENT, "Accept": "text/html,application/json,text/plain,application/xml;q=0.9,*/*;q=0.5"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(300_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(32_768).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), body
    except Exception as exc:
        return 0, str(exc)


def _parse_robots_ai(robots_text: str) -> dict[str, str]:
    policy = {bot: "allowed" for bot in AI_CRAWLERS}
    if not robots_text:
        return policy
    cur_agents: list[str] = []
    for raw_ln in robots_text.splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln:
            continue
        low = ln.lower()
        if low.startswith("user-agent:"):
            cur_agents = [ln.split(":", 1)[1].strip()]
        elif low.startswith("disallow:") and ln.split(":", 1)[1].strip() == "/":
            for bot in AI_CRAWLERS:
                if any(a.lower() == bot.lower() or a == "*" for a in cur_agents):
                    policy[bot] = "blocked"
        elif low.startswith("allow:") and ln.split(":", 1)[1].strip() == "/":
            for bot in AI_CRAWLERS:
                if any(a.lower() == bot.lower() for a in cur_agents):
                    policy[bot] = "allowed"
    return policy


def _extract_jsonld_types(html_text: str) -> list[str]:
    types: list[str] = []
    for block in _JSONLD_RE.findall(html_text):
        try:
            obj = json.loads(block.strip())
        except Exception:
            continue
        stack = obj if isinstance(obj, list) else [obj]
        while stack:
            cur = stack.pop(0)
            if isinstance(cur, dict):
                t = cur.get("@type")
                if isinstance(t, str) and t not in types:
                    types.append(t)
                elif isinstance(t, list):
                    for item in t:
                        if isinstance(item, str) and item not in types:
                            types.append(item)
                if isinstance(cur.get("@graph"), list):
                    stack.extend(cur["@graph"])
    return types


def audit_domain_geo(
    domain_or_url: str,
    *,
    include_tranco: bool = True,
    timeout: float = 8.0,
    transport: TransportFn | None = None,
    dns_resolver: DnsResolverFn | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        domain = normalize_public_domain(domain_or_url, dns_resolver=dns_resolver)
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "INVALID_OR_SSRF_DOMAIN", "detail": str(exc)}

    getter = transport or _default_get
    base = f"https://{domain}"
    st_home, body_home = getter(f"{base}/", timeout)
    if st_home == 0 or (200 <= st_home < 300 and _WAF_CHALLENGE_RE.search(body_home[:8192])):
        return {
            "ok": False,
            "outcome": "fail",
            "error": "WAF_OR_UNREACHABLE",
            "domain": domain,
            "http_status": st_home,
        }

    st_llms, body_llms = getter(f"{base}/llms.txt", timeout)
    llms_live = (200 <= st_llms < 300) and "<html" not in body_llms[:256].lower() and len(body_llms.strip()) > 20
    st_rob, body_rob = getter(f"{base}/robots.txt", timeout)
    st_sm, body_sm = getter(f"{base}/sitemap.xml", timeout)

    ai_policy = _parse_robots_ai(body_rob if 200 <= st_rob < 300 else "")
    jsonld_types = _extract_jsonld_types(body_home)
    title_m = _TITLE_RE.search(body_home)
    desc_m = _META_DESC_RE.search(body_home)
    canon_m = _CANONICAL_RE.search(body_home)
    h1_count = len(_H1_RE.findall(body_home))
    sitemap_urls = len(re.findall(r"<loc>", body_sm, re.I)) if 200 <= st_sm < 300 else 0
    sitemap_has_compare = bool(200 <= st_sm < 300 and ("/compare" in body_sm.lower() or "/vs" in body_sm.lower()))

    tranco_rank: int | None = None
    if include_tranco:
        st_tr, body_tr = getter(f"https://tranco-list.eu/api/ranks/domain/{domain}", timeout)
        if st_tr == 200 and body_tr:
            try:
                ranks = json.loads(body_tr).get("ranks") or []
                if ranks:
                    tranco_rank = int(ranks[0].get("rank"))
            except Exception:
                pass

    home_bytes = len(body_home.encode("utf-8"))
    allowed_bots = sum(1 for v in ai_policy.values() if v == "allowed")
    score = 0
    if 200 <= st_home < 300:
        score += 20
    if llms_live:
        score += 20
    if jsonld_types:
        score += 15
    if 200 <= st_rob < 300:
        score += round(15 * allowed_bots / len(AI_CRAWLERS))
    if 200 <= st_sm < 300 and sitemap_urls > 0:
        score += 10
    if title_m and desc_m and canon_m and h1_count == 1:
        score += 10
    if home_bytes < 50_000:
        score += 10

    out: dict[str, Any] = {
        "ok": True,
        "card_id": "leaf_seo_technical_geo_audit",
        "domain": domain,
        "home": {
            "http_status": st_home,
            "bytes": home_bytes,
            "under_50kb": home_bytes < 50_000,
            "title": " ".join(title_m.group(1).split())[:160] if title_m else "",
            "has_meta_description": bool(desc_m),
            "has_canonical": bool(canon_m),
            "h1_count": h1_count,
        },
        "llms_txt": {"http_status": st_llms, "live": llms_live, "bytes": len(body_llms.encode("utf-8")) if llms_live else 0},
        "robots_txt_status": st_rob,
        "ai_crawler_policy": ai_policy,
        "sitemap": {"http_status": st_sm, "url_count": sitemap_urls, "has_compare_pages": sitemap_has_compare},
        "jsonld_types": jsonld_types,
        "tranco_rank": tranco_rank,
        "geo_readiness_score": int(min(100, score)),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
    out["evidence_sha256"] = hashlib.sha256(
        json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    return audit_domain_geo(
        domain_or_url=str(req.get("domain") or req.get("url") or ""),
        include_tranco=bool(req.get("include_tranco", True)),
        timeout=max(2.0, min(float(req.get("timeout_sec") or 8.0), 16.0)),
    )
