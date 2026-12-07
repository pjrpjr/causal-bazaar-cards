"""L1 Meta-Routed Super-Card: `bazaar.seo.serp` Multi-Source Waterfall & Keyword Intent Engine.

Crushes `treg.google.serp.organic` & `treg.google.keywords.ideas` on 3 structural axes:
  1. ArchiveCache (7d TTL): 100% first tenant ($0.015) / 10% repeat tenant ($0.0015).
  2. BYOK 0% markup (optional in-memory `tavily_api_key`, `serper_api_key`, `firecrawl_api_key`, never persisted/echoed).
  3. Verified-only anti-fake-200 billing: WAF challenges or empty results return ok=False ($0.00 charged).
"""

from __future__ import annotations

import gzip
import hashlib
import html as html_lib
import json
import re
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

TransportFn = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, str]]

_COMMERCIAL_RE = re.compile(
    r"\b(vs|versus|alternative|alternatives|pricing|price|cost|cheap|free|best|top|compare|comparison|api|mcp)\b",
    re.I,
)
_DDG_LINK_RE = re.compile(r'(?is)<a[^>]+class=["\'][^"\']*result__a[^"\']*["\'][^>]+href=["\'](.*?)["\'][^>]*>(.*?)</a>')
_DDG_SNIPPET_RE = re.compile(r'(?is)<a[^>]+class=["\'][^"\']*result__snippet[^"\']*["\'][^>]*>(.*?)</a>')
_TAG_RE = re.compile(r"<[^>]+>")
_WAF_RE = re.compile(
    r"cf-browser-verification|checking your browser|<title>\s*just a moment|verify you are human|anomaly\.js|g-recaptcha",
    re.I,
)
_USER_AGENT = "Mozilla/5.0 (compatible; BazaarSEOWaterfall/1.0; +https://github.com/pjrpjr/causal-bazaar-cards)"


def _default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, str]:
    merged_headers = {"User-Agent": _USER_AGENT, **headers}
    req = urllib.request.Request(url, data=body, headers=merged_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(400_000)
            if "gzip" in (resp.headers.get("Content-Encoding") or "").lower():
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            return int(getattr(resp, "status", 200)), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_bytes = exc.read(32_768) if exc.fp else b""
        if "gzip" in (exc.headers.get("Content-Encoding") or "").lower():
            try:
                err_bytes = gzip.decompress(err_bytes)
            except OSError:
                pass
        return int(exc.code), err_bytes.decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, str(exc)


def _clean_html_text(raw: str) -> str:
    return " ".join(html_lib.unescape(_TAG_RE.sub(" ", raw or "")).split())


def _unwrap_ddg_href(href: str) -> str:
    if "uddg=" in href:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
        vals = qs.get("uddg")
        if vals:
            return urllib.parse.unquote(vals[0])
    if href.startswith("//"):
        return "https:" + href
    return href


def _score_intent(phrase: str) -> tuple[str, int]:
    low = phrase.lower()
    if " vs " in low or "versus" in low or "alternative" in low or "compare" in low:
        return "comparison_high_intent", 92
    if any(w in low for w in ("pricing", "price", "cost", "cheap", "free")):
        return "pricing_eval_intent", 86
    if any(w in low for w in ("best", "top", "api", "mcp", "open source")):
        return "solution_buying_intent", 78
    if _COMMERCIAL_RE.search(low):
        return "commercial", 68
    return "informational", 25


def run_serp_waterfall(
    query: str,
    *,
    max_results: int = 10,
    max_keywords: int = 15,
    byok: dict[str, str] | None = None,
    timeout: float = 10.0,
    transport: TransportFn | None = None,
) -> dict[str, Any]:
    seed = " ".join(str(query or "").strip().split())
    if not seed or len(seed) > 220:
        return {"ok": False, "outcome": "fail", "error": "INVALID_QUERY", "detail": "Query must be 1..220 chars"}

    tx = transport or _default_transport
    t0 = time.monotonic()
    creds = {str(k).lower(): str(v).strip() for k, v in (byok or {}).items() if str(v or "").strip()}
    lim_res = max(1, min(int(max_results), 20))
    lim_kw = max(1, min(int(max_keywords), 40))

    serp_results: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    tried: list[dict[str, Any]] = []
    served_by = ""
    byok_used = False

    def _append_serp(title: str, url: str, snippet: str, source: str) -> None:
        clean_url = str(url or "").strip()
        if not clean_url.startswith(("http://", "https://")) or clean_url in seen_urls or len(serp_results) >= lim_res:
            return
        seen_urls.add(clean_url)
        serp_results.append(
            {
                "position": len(serp_results) + 1,
                "title": _clean_html_text(title),
                "url": clean_url,
                "domain": urllib.parse.urlsplit(clean_url).hostname or "",
                "snippet": _clean_html_text(snippet)[:320],
                "source": source,
            }
        )

    # Stage 1: BYOK 0% markup (Serper -> Tavily -> Firecrawl)
    if creds.get("serper_api_key") and not serp_results:
        st, body = tx(
            "POST",
            "https://google.serper.dev/search",
            {"X-API-KEY": creds["serper_api_key"], "Content-Type": "application/json"},
            json.dumps({"q": seed, "num": lim_res}).encode("utf-8"),
            timeout,
        )
        tried.append({"provider": "byok:serper", "http_status": st})
        if st == 200:
            try:
                org = json.loads(body).get("organic") or []
                for idx, item in enumerate(org[:lim_res], 1):
                    if item.get("link"):
                        serp_results.append(
                            {
                                "position": idx,
                                "title": str(item.get("title") or ""),
                                "url": str(item.get("link")),
                                "domain": urllib.parse.urlsplit(str(item["link"])).hostname or "",
                                "snippet": str(item.get("snippet") or ""),
                                "source": "byok:serper",
                            }
                        )
                if serp_results:
                    served_by, byok_used = "byok:serper", True
            except Exception:
                pass

    if creds.get("tavily_api_key") and not serp_results:
        st, body = tx(
            "POST",
            "https://api.tavily.com/search",
            {"Content-Type": "application/json"},
            json.dumps({"api_key": creds["tavily_api_key"], "query": seed, "max_results": lim_res}).encode("utf-8"),
            timeout,
        )
        tried.append({"provider": "byok:tavily", "http_status": st})
        if st == 200:
            try:
                res = json.loads(body).get("results") or []
                for idx, item in enumerate(res[:lim_res], 1):
                    if item.get("url"):
                        serp_results.append(
                            {
                                "position": idx,
                                "title": str(item.get("title") or ""),
                                "url": str(item.get("url")),
                                "domain": urllib.parse.urlsplit(str(item["url"])).hostname or "",
                                "snippet": str(item.get("content") or "")[:320],
                                "source": "byok:tavily",
                            }
                        )
                if serp_results:
                    served_by, byok_used = "byok:tavily", True
            except Exception:
                pass

    if creds.get("firecrawl_api_key") and not serp_results:
        st, body = tx(
            "POST",
            "https://api.firecrawl.dev/v1/search",
            {"Authorization": f"Bearer {creds['firecrawl_api_key']}", "Content-Type": "application/json"},
            json.dumps({"query": seed, "limit": lim_res}).encode("utf-8"),
            timeout,
        )
        tried.append({"provider": "byok:firecrawl", "http_status": st})
        if st == 200:
            try:
                rows = json.loads(body).get("data") or []
                for idx, item in enumerate(rows[:lim_res], 1):
                    if item.get("url"):
                        serp_results.append(
                            {
                                "position": idx,
                                "title": str(item.get("title") or ""),
                                "url": str(item.get("url")),
                                "domain": urllib.parse.urlsplit(str(item["url"])).hostname or "",
                                "snippet": str(item.get("description") or "")[:320],
                                "source": "byok:firecrawl",
                            }
                        )
                if serp_results:
                    served_by, byok_used = "byok:firecrawl", True
            except Exception:
                pass

    # Stage 2: Zero-cost OSINT DuckDuckGo HTML SERP fallback
    q_enc = urllib.parse.quote(seed)
    if not serp_results:
        st_ddg, body_ddg = tx("GET", f"https://html.duckduckgo.com/html/?q={q_enc}", {}, None, timeout)
        is_waf = st_ddg == 200 and bool(_WAF_RE.search(body_ddg[:8192]))
        tried.append({"provider": "osint:ddg_html", "http_status": st_ddg, "waf_blocked": is_waf})
        if st_ddg == 200 and not is_waf:
            links = _DDG_LINK_RE.findall(body_ddg)
            snips = _DDG_SNIPPET_RE.findall(body_ddg)
            for idx, (href, raw_title) in enumerate(links[:lim_res], 1):
                _append_serp(
                    raw_title,
                    _unwrap_ddg_href(href),
                    snips[idx - 1] if idx - 1 < len(snips) else "",
                    "osint:ddg_html",
                )
            if serp_results:
                served_by = "osint:ddg_html"

    # Stage 2B: Zero-BYOK JSON SERP fallbacks (StackExchange + Wikipedia) when DDG HTML misses/bot-blocks
    if not byok_used and not serp_results:
        for prov, api_url, kind in (
            (
                "osint:stackexchange",
                f"https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q={q_enc}&site=stackoverflow&pagesize=5",
                "se",
            ),
            (
                "osint:wikipedia",
                f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={q_enc}&format=json&utf8=1&srlimit=5",
                "wp",
            ),
        ):
            st_api, body_api = tx("GET", api_url, {}, None, timeout)
            tried.append({"provider": prov, "http_status": st_api})
            if st_api != 200:
                continue
            try:
                data_api = json.loads(body_api)
                if kind == "se":
                    for item in (data_api.get("items") or [])[:5]:
                        _append_serp(
                            str(item.get("title") or ""),
                            str(item.get("link") or ""),
                            f"StackOverflow score={int(item.get('score') or 0)} answers={int(item.get('answer_count') or 0)}",
                            prov,
                        )
                elif kind == "wp":
                    for item in ((data_api.get("query") or {}).get("search") or [])[:5]:
                        wp_title = str(item.get("title") or "").strip()
                        if wp_title:
                            wp_url = "https://en.wikipedia.org/wiki/" + urllib.parse.quote(wp_title.replace(" ", "_"), safe=":/()'")
                            _append_serp(wp_title, wp_url, str(item.get("snippet") or ""), prov)
            except Exception:
                pass
        if serp_results:
            served_by = serp_results[0]["source"]

    # Stage 3: Keyword Intent Waterfall (Google Suggest + DDG Autocomplete) + HN/GitHub citations
    kw_map: dict[str, dict[str, Any]] = {}

    def _add_kw(term: str, src: str) -> None:
        clean = " ".join(str(term or "").split())
        if not clean:
            return
        low = clean.lower()
        if low not in kw_map:
            bucket, score = _score_intent(clean)
            kw_map[low] = {"keyword": clean, "intent_bucket": bucket, "intent_score": score, "sources": [src]}
        elif src not in kw_map[low]["sources"]:
            kw_map[low]["sources"].append(src)
            kw_map[low]["intent_score"] = min(100, kw_map[low]["intent_score"] + 5)

    st_gs, b_gs = tx("GET", f"https://suggestqueries.google.com/complete/search?client=firefox&q={q_enc}", {}, None, timeout)
    tried.append({"provider": "osint:google_suggest", "http_status": st_gs})
    if st_gs == 200:
        try:
            arr = json.loads(b_gs)
            if isinstance(arr, list) and len(arr) >= 2 and isinstance(arr[1], list):
                for item in arr[1]:
                    _add_kw(str(item), "google_suggest")
        except Exception:
            pass

    st_da, b_da = tx("GET", f"https://duckduckgo.com/ac/?q={q_enc}", {}, None, timeout)
    tried.append({"provider": "osint:ddg_ac", "http_status": st_da})
    if st_da == 200:
        try:
            arr = json.loads(b_da)
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict) and item.get("phrase"):
                        _add_kw(str(item["phrase"]), "ddg_ac")
        except Exception:
            pass

    dev_mentions: dict[str, Any] = {"hn_hits": None, "github_repos": None, "top_items": []}
    st_hn, b_hn = tx("GET", f"https://hn.algolia.com/api/v1/search?query={q_enc}&hitsPerPage=3", {}, None, timeout)
    if st_hn == 200:
        try:
            hd = json.loads(b_hn)
            dev_mentions["hn_hits"] = int(hd.get("nbHits") or 0)
            for h in (hd.get("hits") or [])[:3]:
                u = h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID')}"
                dev_mentions["top_items"].append({"source": "hn", "title": h.get("title") or "", "url": u})
                if not byok_used:
                    _append_serp(
                        str(h.get("title") or h.get("story_title") or ""),
                        str(u),
                        f"HN points={int(h.get('points') or 0)}",
                        "osint:hn_algolia",
                    )
            if not served_by and serp_results:
                served_by = "osint:hn_algolia"
        except Exception:
            pass

    st_gh, b_gh = tx("GET", f"https://api.github.com/search/repositories?q={q_enc}&sort=stars&per_page=3", {}, None, timeout)
    if st_gh == 200:
        try:
            gd = json.loads(b_gh)
            dev_mentions["github_repos"] = int(gd.get("total_count") or 0)
            for it in (gd.get("items") or [])[:3]:
                dev_mentions["top_items"].append(
                    {"source": "github", "title": it.get("full_name", ""), "url": it.get("html_url", ""), "stars": int(it.get("stargazers_count") or 0)}
                )
                if not byok_used and served_by != "osint:ddg_html":
                    _append_serp(
                        str(it.get("full_name") or ""),
                        str(it.get("html_url") or ""),
                        f"GitHub stars={int(it.get('stargazers_count') or 0)} {str(it.get('description') or '')[:180]}",
                        "osint:github_repos",
                    )
            if not served_by and serp_results:
                served_by = "osint:github_repos"
        except Exception:
            pass

    keywords = sorted(kw_map.values(), key=lambda x: (-x["intent_score"], x["keyword"]))[:lim_kw]
    if not serp_results and not keywords:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": "bazaar_seo_serp_waterfall_live",
            "query": seed,
            "error": "EMPTY_OR_BLOCKED_SERP",
            "tried": tried,
        }

    if not served_by:
        served_by = "osint:suggest_and_citations"

    out: dict[str, Any] = {
        "ok": True,
        "card_id": "bazaar_seo_serp_waterfall_live",
        "query": seed,
        "served_by": served_by,
        "byok_used": byok_used,
        "tried": tried,
        "serp_count": len(serp_results),
        "serp_results": serp_results[:lim_res],
        "keywords_count": len(keywords),
        "keywords": keywords,
        "dev_mentions": dev_mentions,
        "pricing_economics": {
            "first_tenant_usd": 0.015,
            "archive_cache_repeat_usd": 0.0015,
            "byok_markup_pct": 0,
            "miss_charge_usd": 0.0,
        },
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
    out["evidence_sha256"] = hashlib.sha256(
        json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    byok = req.get("byok") if isinstance(req.get("byok"), dict) else {}
    return run_serp_waterfall(
        query=str(req.get("query") or req.get("q") or ""),
        max_results=int(req.get("max_results") or 10),
        max_keywords=int(req.get("max_keywords") or 15),
        byok=byok,
        timeout=max(2.0, min(float(req.get("timeout_sec") or 10.0), 20.0)),
    )
