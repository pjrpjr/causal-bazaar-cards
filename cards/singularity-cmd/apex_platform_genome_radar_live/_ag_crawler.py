"""Concurrent pure-stdlib SSRF-safe crawler for Top 70+ Agent-Native platforms."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from _ag_security import SSRFBlockedError, detect_fake_200, utc_now_iso, validate_public_https_url
from _ag_store import GenomeStore

DEFAULT_SEED_PATH = Path(__file__).resolve().parent / "data" / "apex_platforms_seed.json"

_COST_RE = re.compile(r"\$\s?\d+(?:\.\d+)?(?:\s*/\s*(?:call|run|clip|row|lead|candidate|1k|sec|min|mo|biz|credit|email))?", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_DESC_RE = re.compile(r"<meta[^>]+name=[\"']description[\"'][^>]+content=[\"'](.*?)[\"']", re.S | re.I)
_H1_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.S | re.I)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", re.I)
_MEDIA_X_RE = re.compile(
    r"https?://[^\s\"'<>]+(?:\.mp4|\.webm|x\.com/[^\s\"'<>]+/status/\d+|twitter\.com/[^\s\"'<>]+/status/\d+|youtu\.?be[^\s\"'<>]+)",
    re.I,
)

# High-signal URL path tokens indicating a 2nd-order productized launch rather than raw catalog/docs pagination
_AMBITIOUS_PATH_RE = re.compile(
    r"/(?:rea[-_]|hypit|doomscroll|follower-analysis|enrich-arena|ugc|aigc|local-business|people-search|leads-signals|"
    r"recruit|jobs-api|aeo|ai-seo|ai-ads|fable|grok-?bot|gpt6|amazon-research|finding-sales-leads|free-tools|"
    r"built-with|showcase|workflows/[a-z0-9-]+|blog/claude-for-[a-z0-9-]+|blog/introducing-[a-z0-9-]+)",
    re.I,
)


def classify_archetype(url: str, title: str, desc: str) -> str:
    blob = f"{url} {title} {desc}".lower()
    if any(k in blob for k in ("rea ", "rea-", "reverse engineer", "1-star", "amazon-research", "teardown", "dissect")):
        return "REA_REVERSE"
    if any(k in blob for k in ("hypit", "ugc", "video", "doomscroll", "aigc", "autopilot", "3d", "suzanne", "clone a viral")):
        return "VIRAL_MEDIA_CLONE"
    if any(k in blob for k in ("arena", "benchmark", "bench", "leaderboard", "rankings", "follower-analysis", "free-tools", "built-with")):
        return "LIVE_ARENA_BENCH"
    if any(k in blob for k in ("fable", "grok", "gpt6", "astra", "day-0", "plugin marketplace")):
        return "DAY0_NEWSJACK"
    if any(k in blob for k in ("lead", "people", "recruit", "jobs", "local-business", "sales", "outbound", "poach", "websets", "aeo", "seo")):
        return "GTM_ENRICH_POACH"
    if any(k in blob for k in ("sandbox", "auth", "x402", "mail", "webaccess", "jev", "sheets", "director", "mcp", "wallet")):
        return "WRITE_RAIL_INFRA"
    return "VERTICAL_AGENT"


def extract_html_metadata(html_text: str) -> dict[str, Any]:
    title_m = _TITLE_RE.search(html_text or "")
    desc_m = _DESC_RE.search(html_text or "")
    h1_m = _H1_RE.search(html_text or "")

    def _clean(raw: str | None) -> str:
        if not raw:
            return ""
        txt = re.sub(r"<[^>]+>", " ", raw)
        return re.sub(r"\s+", " ", txt).strip()

    title = _clean(title_m.group(1) if title_m else "")[:160]
    desc = _clean(desc_m.group(1) if desc_m else "")[:280]
    h1 = _clean(h1_m.group(1) if h1_m else "")[:160]
    cost_matches = _COST_RE.findall(f"{title} {desc} {html_text[:8000]}")
    media_x = sorted(set(_MEDIA_X_RE.findall(html_text or "")))[:12]

    visible = re.sub(r"<(script|style|svg)[^>]*>.*?</\1>", " ", html_text or "", flags=re.S | re.I)
    visible = _clean(visible)
    interactive = any(
        tok in visible.lower()
        for tok in ("try it live", "run live", "no signup", "enter handle", "live demo", "playground", "try free")
    )
    return {
        "title": title,
        "description": desc,
        "h1": h1,
        "cost_proof": cost_matches[0] if cost_matches else None,
        "media_x_links": media_x,
        "interactive_playground": interactive,
        "visible_excerpt": visible[:400],
    }


def _http_fetch(url: str, *, timeout_sec: float = 10.0, max_bytes: int = 350_000, headers: dict[str, str] | None = None) -> tuple[int, str, str]:
    validate_public_https_url(url, resolve_dns=False)
    req_headers = {
        "User-Agent": "Mozilla/5.0 (compatible; ApexGenomeRadar/1.0; +https://bazaar.fastmesh.dev)",
        "Accept": "text/html,application/json,text/plain,application/xml,*/*;q=0.8",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            final_url = str(resp.geturl() or url)
            raw = resp.read(max_bytes)
            return status, raw.decode("utf-8", "ignore"), final_url
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read(4096).decode("utf-8", "ignore")
        except Exception:
            pass
        return int(err.code or 500), body, url
    except Exception:
        return 0, "", url


def fetch_github_stars(github_repo: str | None) -> int | None:
    if not github_repo or "/" not in github_repo:
        return None
    headers = {"Accept": "application/vnd.github+json"}
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok.strip()}"
    status, text, _ = _http_fetch(f"https://api.github.com/repos/{github_repo}", timeout_sec=8.0, headers=headers)
    if status != 200 or not text:
        return None
    try:
        data = json.loads(text)
        stars = data.get("stargazers_count")
        return int(stars) if isinstance(stars, int) else None
    except Exception:
        return None


def probe_platform_live(seed_item: dict[str, Any], *, deep_probe_launches: bool = True) -> dict[str, Any]:
    """Probe one platform synchronously (safe to call in ThreadPoolExecutor)."""
    slug = seed_item["slug"]
    domain = seed_item["domain"]
    home_url = f"https://{domain}/"
    http_status, home_html, _ = _http_fetch(home_url, timeout_sec=10.0)
    is_fake, fake_reason = detect_fake_200(http_status, home_html)
    home_meta = extract_html_metadata(home_html) if not is_fake else {"title": "", "description": "", "h1": "", "cost_proof": None, "media_x_links": [], "interactive_playground": False}

    # llms.txt check
    llms_url = seed_item.get("llms_txt_url")
    llms_bytes = 0
    has_llms_txt = False
    if llms_url:
        ls, ltxt, _ = _http_fetch(llms_url, timeout_sec=8.0, max_bytes=120_000)
        if ls == 200 and len(ltxt.strip()) >= 80 and "<html" not in ltxt[:200].lower():
            has_llms_txt = True
            llms_bytes = len(ltxt.encode("utf-8"))

    # sitemap discovery
    sitemap_urls_found: list[str] = []
    for sm in (seed_item.get("sitemap_urls") or []):
        ss, sxml, _ = _http_fetch(sm, timeout_sec=10.0, max_bytes=400_000)
        if ss == 200 and "<loc>" in sxml:
            sitemap_urls_found.extend(_SITEMAP_LOC_RE.findall(sxml))
            if len(sitemap_urls_found) >= 1500:
                break
    sitemap_urls_found = list(dict.fromkeys(sitemap_urls_found))

    # GitHub stars (verified public API)
    github_stars = fetch_github_stars(seed_item.get("github_repo"))

    # Collect ambitious cards: seeded known + newly discovered from sitemap matching high-signal paths
    launches_map: dict[str, dict[str, Any]] = {}
    for kcard in (seed_item.get("known_ambitious_cards") or []):
        launches_map[kcard["url"]] = dict(kcard)

    discovered_candidates = [u for u in sitemap_urls_found if _AMBITIOUS_PATH_RE.search(u) and u not in launches_map]
    for cand in discovered_candidates[:12]:
        launches_map[cand] = {
            "url": cand,
            "title": cand.rstrip("/").rsplit("/", 1)[-1].replace("-", " ").title(),
            "archetype": classify_archetype(cand, "", ""),
            "launch_date": None,
            "published_cost_proof": None,
            "interactive_playground": False,
            "description": None,
        }

    # Optionally enrich up to 5 launches live for fresh media/cost/H1 verification
    enriched_launches: list[dict[str, Any]] = []
    probe_budget = 6 if deep_probe_launches else 0
    for idx, litem in enumerate(launches_map.values()):
        rec = dict(litem)
        rec.setdefault("h1", None)
        rec.setdefault("media_x_links", [])
        rec["verification_status"] = "seeded"
        if idx < probe_budget:
            ls, lhtml, _ = _http_fetch(rec["url"], timeout_sec=8.0, max_bytes=180_000)
            lfake, _ = detect_fake_200(ls, lhtml)
            if not lfake:
                meta = extract_html_metadata(lhtml)
                rec["title"] = meta["title"] or rec["title"]
                rec["h1"] = meta["h1"] or rec.get("h1")
                rec["description"] = meta["description"] or rec.get("description")
                rec["published_cost_proof"] = meta["cost_proof"] or rec.get("published_cost_proof")
                rec["interactive_playground"] = bool(meta["interactive_playground"] or rec.get("interactive_playground"))
                rec["media_x_links"] = meta["media_x_links"]
                rec["archetype"] = classify_archetype(rec["url"], rec["title"], rec.get("description") or "")
                rec["verification_status"] = "live_http_200"
        enriched_launches.append(rec)

    # Extract pricing page snippet when available
    pricing_snippet: str | None = None
    if seed_item.get("pricing_url"):
        ps, phtml, _ = _http_fetch(seed_item["pricing_url"], timeout_sec=8.0, max_bytes=150_000)
        pfake, _ = detect_fake_200(ps, phtml)
        if not pfake:
            pmeta = extract_html_metadata(phtml)
            pricing_snippet = pmeta["description"] or pmeta["visible_excerpt"][:240]

    interactive_count = sum(1 for l in enriched_launches if l.get("interactive_playground"))
    x_vids = list(seed_item.get("x_video_examples") or [])
    for l in enriched_launches:
        for mx in l.get("media_x_links") or []:
            if "x.com/" in mx.lower() and not any(v.get("post_url") == mx for v in x_vids):
                x_vids.append({
                    "post_url": mx,
                    "title": f"{seed_item['name']} — {l['title']}",
                    "hook_3s": l.get("description") or l.get("title"),
                    "proof_mechanic": l.get("published_cost_proof") or "Live product walkthrough",
                    "visual_format": "Embedded X launch media",
                    "cta_url": l["url"],
                })

    # Transparent, verifiable composite signal score (zero fake metrics)
    score = (
        (18.0 if (http_status == 200 and not is_fake) else 0.0)
        + (12.0 if has_llms_txt else 0.0)
        + min(30.0, len(enriched_launches) * 3.0)
        + min(15.0, interactive_count * 5.0)
        + min(10.0, len(x_vids) * 4.0)
        + min(15.0, (len(sitemap_urls_found) / 50.0))
        + (min(15.0, (github_stars or 0) / 3000.0))
    )

    ver_status = "live_verified" if (200 <= http_status < 400 and not is_fake) else f"degraded:{fake_reason or http_status}"

    snapshot = {
        "slug": slug,
        "name": seed_item["name"],
        "domain": domain,
        "category": seed_item["category"],
        "yc_batch": seed_item.get("yc_batch"),
        "github_repo": seed_item.get("github_repo"),
        "github_stars": github_stars,
        "x_handles": seed_item.get("x_handles") or [],
        "http_status": http_status,
        "verification_status": ver_status,
        "homepage_title": home_meta.get("title") or seed_item["name"],
        "homepage_description": home_meta.get("description") or "",
        "has_llms_txt": has_llms_txt,
        "llms_txt_bytes": llms_bytes,
        "sitemap_url_count": len(sitemap_urls_found),
        "ambitious_card_count": len(enriched_launches),
        "interactive_playground_count": interactive_count,
        "x_video_count": len(x_vids),
        "signal_score": round(score, 2),
        "pricing_model": seed_item.get("pricing_model"),
        "pricing_snippet": pricing_snippet,
        "urls": {
            "home": home_url,
            "llms_txt": llms_url,
            "pricing": seed_item.get("pricing_url"),
            "rankings": seed_item.get("rankings_url"),
            "showcase": seed_item.get("showcase_url"),
        },
        "ambitious_cards": enriched_launches,
        "x_video_examples": x_vids,
        "crawled_at": utc_now_iso(),
    }
    return snapshot


def load_seed(seed_path: str | Path = DEFAULT_SEED_PATH) -> list[dict[str, Any]]:
    data = json.loads(Path(seed_path).read_text(encoding="utf-8"))
    return list(data.get("platforms") or [])


def run_batch_crawl(
    *,
    db_path: str | Path,
    seed_path: str | Path = DEFAULT_SEED_PATH,
    max_workers: int = 12,
    limit: int | None = None,
    deep_probe_launches: bool = True,
) -> dict[str, Any]:
    platforms = load_seed(seed_path)
    if limit is not None and limit > 0:
        platforms = platforms[:limit]

    snapshots: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(16, max_workers))) as ex:
        futs = [ex.submit(probe_platform_live, item, deep_probe_launches=deep_probe_launches) for item in platforms]
        for fut in concurrent.futures.as_completed(futs):
            snapshots.append(fut.result())

    new_launches = 0
    new_x_videos = 0
    diff_events_total = 0
    with GenomeStore(db_path) as store:
        for snap in snapshots:
            evs = store.upsert_platform_snapshot(
                slug=snap["slug"],
                name=snap["name"],
                domain=snap["domain"],
                category=snap["category"],
                yc_batch=snap["yc_batch"],
                github_repo=snap["github_repo"],
                github_stars=snap["github_stars"],
                http_status=snap["http_status"],
                has_llms_txt=snap["has_llms_txt"],
                llms_txt_bytes=snap["llms_txt_bytes"],
                sitemap_url_count=snap["sitemap_url_count"],
                ambitious_card_count=snap["ambitious_card_count"],
                interactive_playground_count=snap["interactive_playground_count"],
                x_video_count=snap["x_video_count"],
                signal_score=snap["signal_score"],
                pricing_model=snap["pricing_model"],
                pricing_snippet=snap["pricing_snippet"],
                verification_status=snap["verification_status"],
                snapshot_obj=snap,
            )
            diff_events_total += len(evs)
            for lcard in snap["ambitious_cards"]:
                if store.upsert_launch(
                    platform_slug=snap["slug"],
                    url=lcard["url"],
                    title=lcard["title"],
                    h1=lcard.get("h1"),
                    description=lcard.get("description"),
                    archetype=lcard.get("archetype") or "VERTICAL_AGENT",
                    launch_date=lcard.get("launch_date"),
                    published_cost_proof=lcard.get("published_cost_proof"),
                    interactive_playground=bool(lcard.get("interactive_playground")),
                    media_x_links=list(lcard.get("media_x_links") or []),
                    verification_status=lcard.get("verification_status") or "seeded",
                ):
                    new_launches += 1
                    diff_events_total += 1
            for xv in snap["x_video_examples"]:
                if store.upsert_x_video(
                    platform_slug=snap["slug"],
                    post_url=xv["post_url"],
                    title=xv["title"],
                    hook_3s=xv.get("hook_3s"),
                    proof_mechanic=xv.get("proof_mechanic"),
                    visual_format=xv.get("visual_format"),
                    cta_url=xv.get("cta_url"),
                ):
                    new_x_videos += 1
                    diff_events_total += 1
        stats = store.count_stats()

    return {
        "ok": True,
        "crawled_at": utc_now_iso(),
        "processed_platforms": len(snapshots),
        "new_launches_detected": new_launches,
        "new_x_videos_detected": new_x_videos,
        "diff_events_appended": diff_events_total,
        "stats": stats,
    }


def seed_only_bootstrap(db_path: str | Path, seed_path: str | Path = DEFAULT_SEED_PATH) -> dict[str, Any]:
    """Offline/deterministic DB hydration from seed (for fast unit tests without network)."""
    platforms = load_seed(seed_path)
    with GenomeStore(db_path) as store:
        for item in platforms:
            cards = list(item.get("known_ambitious_cards") or [])
            x_vids = list(item.get("x_video_examples") or [])
            inter = sum(1 for c in cards if c.get("interactive_playground"))
            score = 10.0 + min(30.0, len(cards) * 3.0) + min(15.0, inter * 5.0) + min(10.0, len(x_vids) * 4.0)
            snap = {
                "slug": item["slug"],
                "name": item["name"],
                "domain": item["domain"],
                "category": item["category"],
                "yc_batch": item.get("yc_batch"),
                "github_repo": item.get("github_repo"),
                "github_stars": None,
                "x_handles": item.get("x_handles") or [],
                "http_status": None,
                "verification_status": "seeded_baseline",
                "homepage_title": item["name"],
                "homepage_description": "",
                "has_llms_txt": bool(item.get("llms_txt_url")),
                "llms_txt_bytes": 0,
                "sitemap_url_count": 0,
                "ambitious_card_count": len(cards),
                "interactive_playground_count": inter,
                "x_video_count": len(x_vids),
                "signal_score": round(score, 2),
                "pricing_model": item.get("pricing_model"),
                "pricing_snippet": None,
                "urls": {
                    "home": f"https://{item['domain']}/",
                    "llms_txt": item.get("llms_txt_url"),
                    "pricing": item.get("pricing_url"),
                    "rankings": item.get("rankings_url"),
                    "showcase": item.get("showcase_url"),
                },
                "ambitious_cards": cards,
                "x_video_examples": x_vids,
                "crawled_at": utc_now_iso(),
            }
            store.upsert_platform_snapshot(
                slug=item["slug"], name=item["name"], domain=item["domain"], category=item["category"],
                yc_batch=item.get("yc_batch"), github_repo=item.get("github_repo"), github_stars=None,
                http_status=None, has_llms_txt=bool(item.get("llms_txt_url")), llms_txt_bytes=0,
                sitemap_url_count=0, ambitious_card_count=len(cards),
                interactive_playground_count=inter, x_video_count=len(x_vids),
                signal_score=score, pricing_model=item.get("pricing_model"), pricing_snippet=None,
                verification_status="seeded_baseline", snapshot_obj=snap,
            )
            for c in cards:
                store.upsert_launch(
                    platform_slug=item["slug"], url=c["url"], title=c["title"], h1=None,
                    description=c.get("description"), archetype=c.get("archetype") or "VERTICAL_AGENT",
                    launch_date=c.get("launch_date"), published_cost_proof=c.get("published_cost_proof"),
                    interactive_playground=bool(c.get("interactive_playground")),
                    media_x_links=[], verification_status="seeded_baseline",
                )
            for xv in x_vids:
                store.upsert_x_video(
                    platform_slug=item["slug"], post_url=xv["post_url"], title=xv["title"],
                    hook_3s=xv.get("hook_3s"), proof_mechanic=xv.get("proof_mechanic"),
                    visual_format=xv.get("visual_format"), cta_url=xv.get("cta_url"),
                )
        return store.count_stats()
