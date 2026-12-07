"""L0_leaf Recipe: Google/DDG Suggest + HN/GitHub Commercial Intent Extractor."""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

TransportFn = Callable[[str, float], tuple[int, str]]

_COMMERCIAL_RE = re.compile(
    r"\b(vs|versus|alternative|alternatives|pricing|price|cost|cheap|free|best|top|compare|comparison|api|mcp|tool|open source)\b",
    re.I,
)
_USER_AGENT = "CausalBazaar-SEOLeaf/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"


def _default_get(url: str, timeout: float = 8.0) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/json,text/plain;q=0.9,*/*;q=0.5"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(262_144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(32_768).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), body
    except Exception as exc:
        return 0, str(exc)


def _score_intent(phrase: str) -> tuple[str, int]:
    low = phrase.lower()
    score = 20
    bucket = "informational"
    if " vs " in low or "versus" in low or "alternative" in low or "compare" in low:
        bucket = "comparison_high_intent"
        score = 92
    elif any(w in low for w in ("pricing", "price", "cost", "cheap", "free")):
        bucket = "pricing_eval_intent"
        score = 86
    elif any(w in low for w in ("best", "top", "api", "mcp", "open source")):
        bucket = "solution_buying_intent"
        score = 78
    elif _COMMERCIAL_RE.search(low):
        bucket = "commercial"
        score = 68
    return bucket, score


def expand_intent_leaf(
    query: str,
    *,
    max_keywords: int = 20,
    include_dev_signals: bool = True,
    timeout: float = 8.0,
    transport: TransportFn | None = None,
) -> dict[str, Any]:
    seed = " ".join(str(query or "").strip().split())
    if not seed or len(seed) > 200:
        return {"ok": False, "outcome": "fail", "error": "INVALID_QUERY", "detail": "Query must be 1..200 chars"}

    getter = transport or _default_get
    t0 = time.monotonic()
    q_enc = urllib.parse.quote(seed)
    sources_used: list[str] = []
    seen: dict[str, dict[str, Any]] = {}

    def _add_kw(term: str, source: str) -> None:
        cleaned = " ".join(str(term or "").strip().split())
        if not cleaned:
            return
        k = cleaned.lower()
        if k not in seen:
            bucket, score = _score_intent(cleaned)
            seen[k] = {"keyword": cleaned, "intent_bucket": bucket, "intent_score": score, "sources": [source]}
        elif source not in seen[k]["sources"]:
            seen[k]["sources"].append(source)
            seen[k]["intent_score"] = min(100, seen[k]["intent_score"] + 5)

    # 1. Google Suggest
    st_g, body_g = getter(f"https://suggestqueries.google.com/complete/search?client=firefox&q={q_enc}", timeout)
    if st_g == 200 and body_g:
        try:
            arr = json.loads(body_g)
            if isinstance(arr, list) and len(arr) >= 2 and isinstance(arr[1], list):
                sources_used.append("google_suggest")
                for item in arr[1]:
                    _add_kw(str(item), "google_suggest")
        except Exception:
            pass

    # 2. DuckDuckGo Autocomplete
    st_d, body_d = getter(f"https://duckduckgo.com/ac/?q={q_enc}", timeout)
    if st_d == 200 and body_d:
        try:
            arr = json.loads(body_d)
            if isinstance(arr, list):
                sources_used.append("duckduckgo_ac")
                for item in arr:
                    if isinstance(item, dict) and item.get("phrase"):
                        _add_kw(str(item["phrase"]), "duckduckgo_ac")
        except Exception:
            pass

    dev_signals: dict[str, Any] = {"hn_hits": None, "github_repos": None, "top_hn": [], "top_github": []}
    if include_dev_signals:
        st_hn, body_hn = getter(
            f"https://hn.algolia.com/api/v1/search?query={q_enc}&hitsPerPage=3",
            timeout,
        )
        if st_hn == 200 and body_hn:
            try:
                hd = json.loads(body_hn)
                dev_signals["hn_hits"] = int(hd.get("nbHits") or 0)
                dev_signals["top_hn"] = [
                    {
                        "title": h.get("title") or h.get("story_title") or "",
                        "url": h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID')}",
                        "points": int(h.get("points") or 0),
                    }
                    for h in (hd.get("hits") or [])[:3]
                ]
                sources_used.append("hn_algolia")
            except Exception:
                pass

        st_gh, body_gh = getter(
            f"https://api.github.com/search/repositories?q={q_enc}&sort=stars&per_page=3",
            timeout,
        )
        if st_gh == 200 and body_gh:
            try:
                gd = json.loads(body_gh)
                dev_signals["github_repos"] = int(gd.get("total_count") or 0)
                dev_signals["top_github"] = [
                    {"full_name": it.get("full_name", ""), "stars": int(it.get("stargazers_count") or 0), "url": it.get("html_url", "")}
                    for it in (gd.get("items") or [])[:3]
                ]
                sources_used.append("github_search")
            except Exception:
                pass

    ranked = sorted(seen.values(), key=lambda x: (-x["intent_score"], x["keyword"]))[: max(1, min(int(max_keywords), 60))]
    if not ranked and not sources_used:
        return {"ok": False, "outcome": "fail", "error": "UPSTREAM_UNAVAILABLE", "seed_query": seed}

    clusters: dict[str, list[str]] = {}
    for row in ranked:
        clusters.setdefault(row["intent_bucket"], []).append(row["keyword"])

    out: dict[str, Any] = {
        "ok": True,
        "card_id": "leaf_seo_suggest_intent",
        "seed_query": seed,
        "sources_used": sources_used,
        "keywords_count": len(ranked),
        "keywords": ranked,
        "intent_clusters": clusters,
        "dev_signals": dev_signals,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
    out["evidence_sha256"] = hashlib.sha256(
        json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    return expand_intent_leaf(
        query=str(req.get("query") or req.get("seed_query") or ""),
        max_keywords=int(req.get("max_keywords") or 20),
        include_dev_signals=bool(req.get("include_dev_signals", True)),
        timeout=max(2.0, min(float(req.get("timeout_sec") or 8.0), 14.0)),
    )
