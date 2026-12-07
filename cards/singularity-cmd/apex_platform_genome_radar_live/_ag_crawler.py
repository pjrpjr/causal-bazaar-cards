"""Concurrent pure-stdlib SSRF-safe crawler & S/A/B ambition sniper for Top 115+ platforms."""

from __future__ import annotations

import concurrent.futures
import html as _html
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

_COST_RE = re.compile(
    r"\$\s?\d+(?:\.\d+)?(?!\s*(?:k|m|b|million|billion)\b)(?:\s*/\s*(?:call|run|clip|row|lead|candidate|1k|sec|min|mo|biz|credit|email|event|task|agent|m))?",
    re.I,
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
_DESC_RE = re.compile(r"<meta[^>]+name=[\"']description[\"'][^>]+content=[\"'](.*?)[\"']", re.S | re.I)
_OG_DESC_RE = re.compile(r"<meta[^>]+property=[\"']og:description[\"'][^>]+content=[\"'](.*?)[\"']", re.S | re.I)
_OG_VIDEO_RE = re.compile(
    r"<meta[^>]+(?:property|name)=[\"'](?:og:video(?::url|:secure_url)?|twitter:player(?::stream)?)[\"'][^>]+content=[\"']([^\"']+)[\"']",
    re.S | re.I,
)
_H1_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.S | re.I)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", re.I)
_ROBOTS_SITEMAP_RE = re.compile(r"^\s*Sitemap:\s*(https?://\S+)", re.I | re.M)
_HREF_RE = re.compile(r'href=["\'](https?://[^"\'\s<>`]+|/[^"\'\s<>`]+)["\']', re.I)
_PLAIN_URL_RE = re.compile(r"https?://[^\s\"'<>)\]\\`]+")
_MEDIA_X_RE = re.compile(
    r"https?://(?:"
    r"(?:www\.)?(?:x\.com|twitter\.com)/[A-Za-z0-9_]+/status/\d+|"
    r"(?:www\.)?(?:youtube\.com/(?:watch\?v=[A-Za-z0-9_-]+|embed/[A-Za-z0-9_-]+)|youtu\.be/[A-Za-z0-9_-]{8,15})|"
    r"(?:www\.)?loom\.com/share/[a-zA-Z0-9]+|"
    r"(?:www\.)?vimeo\.com/\d+|"
    r"stream\.mux\.com/[a-zA-Z0-9._-]+(?:\.m3u8|\.mp4)?|"
    r"github\.com/user-attachments/assets/[a-f0-9-]+|"
    r"[^\s\"'<>)\]\\`,;]+\.(?:mp4|webm|mov)(?:\?[a-zA-Z0-9_=&%.-]+)?"
    r")",
    re.I,
)
_VIDEO_SRC_RE = re.compile(r"<(?:video|source)[^>]+src=[\"'](https?://[^\"'\s<>`]+)[\"']", re.I)
_IFRAME_PLAY_RE = re.compile(
    r"<iframe[^>]+src=[\"']([^\"']*(?:playground|sandbox|stackblitz|codesandbox|gradio|huggingface|replit|demo|loom|youtube|vimeo)[^\"']*)[\"']",
    re.I,
)

# Broader productized launch discovery regex (covering /changelog/, /templates/, /features/, /agents/, /use-cases/, /actors/)
_AMBITIOUS_PATH_RE = re.compile(
    r"/(?:rea[-_]|hypit|doomscroll|follower-analysis|enrich-arena|ugc|aigc|local-business|people-search|leads-signals|"
    r"recruit|jobs-api|aeo|ai-seo|ai-ads|fable|grok-?bot|gpt6|amazon-research|finding-sales-leads|free-tools|"
    r"showcase/[a-z0-9-]+|workflows/[a-z0-9-]+|use-cases/[a-z0-9-]+|examples/[a-z0-9-]+|"
    r"templates/[a-z0-9-]+|agents/[a-z0-9-]+|features/[a-z0-9-]+|products/[a-z0-9-]+|actors/[a-z0-9-]+|"
    r"solutions/[a-z0-9-]+|playground|sandbox|live-demo|websets|director|"
    r"changelog/[a-z0-9-]+|releases/[a-z0-9-]+|launch[a-z0-9/-]*|news/[a-z0-9-]+|announcements/[a-z0-9-]+|"
    r"blog/claude-for-[a-z0-9-]+|blog/introducing-[a-z0-9-]+|blog/announcing-[a-z0-9-]+|"
    r"blog/(?!page/|tag/|category/|author/)[a-z0-9-]{8,})",
    re.I,
)

_PLAYGROUND_LINK_RE = re.compile(
    r"(?:playground|sandbox|live-demo|/demo\b|/try\b|/arena\b|/studio\b|play\.|app\.|studio\.)",
    re.I,
)

_PLAYGROUND_PHRASES = (
    "try it live",
    "run live",
    "no signup",
    "enter handle",
    "live demo",
    "playground",
    "try free",
    "try now",
    "open playground",
    "open sandbox",
    "api explorer",
    "interactive demo",
    "launch studio",
    "run in browser",
    "live preview",
    "try without signup",
)

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "en-US,en;q=0.9",
}

_NOISE_PATH_TOKENS = (
    "/terms", "/privacy", "/cookie", "/legal", "/security-incident", "/fraud",
    "/pricing", "/plans", "/careers", "/jobs/", "/about", "/contact", "/press",
    "/brand", "/status", "/login", "/signup", "/docs/", "/comparison", "/compare/",
    "/startup-program", "/seed-round", "/series-a", "/series-b", "/series-c",
)

_NOISE_TITLE_TOKENS = (
    "fraud", "terms of service", "terms and conditions", "privacy policy", "cookie policy",
    "security incident", "explained:", "side by side comparison", "vs ", " vs.", "one pager",
    "recruiting integration", "integration - ai employee", "workflow templates",
    "seed round", "series a", "series b", "series c", "startup program", "for startups", "up to $",
)

_BARE_TRIVIAL_TITLES = frozenset({
    "api", "email editor", "self driving", "grok bot", "built with", "showcase", "blog",
    "workflows", "use cases", "changelog", "templates", "features", "aeo guide", "ai",
})


def is_noise_launch(url: str, title: str, desc: str) -> bool:
    """Strictly reject legal/fraud/comparison/bare-index/boilerplate SEO filler."""
    low_url = str(url or "").strip().lower()
    low_title = _html.unescape(str(title or "")).strip().lower()
    low_desc = _html.unescape(str(desc or "")).strip().lower()

    if len(low_title) < 7 or low_title in _BARE_TRIVIAL_TITLES:
        return True
    if any(tok in low_url for tok in _NOISE_PATH_TOKENS):
        return True
    if any(tok in low_title for tok in _NOISE_TITLE_TOKENS):
        return True
    if low_title.endswith(("terms", "policy", "guide", "faq", "pricing")):
        return True
    path = urllib.parse.urlparse(low_url).path.rstrip("/")
    if path in ("/blog", "/workflows", "/use-cases", "/showcase", "/changelog", "/templates", "/api", "/docs"):
        return True
    if (low_title.startswith("what is ") or low_title.startswith("how to ")) and "reverse engineer" not in low_title and "clone" not in low_title:
        return True
    if "fraud" in low_desc and "detection" not in low_desc and "prevention" not in low_desc:
        return True
    return False


def classify_archetype(url: str, title: str, desc: str) -> str:
    blob = f"{url} {title} {desc}".lower()
    if any(k in blob for k in ("rea ", "rea-", "reverse engineer", "1-star", "amazon-research", "teardown", "dissect")):
        return "REA_REVERSE"
    if any(k in blob for k in ("hypit", "ugc", "video", "doomscroll", "aigc", "autopilot", "3d", "suzanne", "clone a viral", "prompt-to-saas", "full-stack prompt")):
        return "VIRAL_MEDIA_CLONE"
    if any(k in blob for k in ("arena", "benchmark", "bench", "leaderboard", "rankings", "follower-analysis", "free-tools", "dolphinbench", "playground", "eval")):
        return "LIVE_ARENA_BENCH"
    if any(k in blob for k in ("fable", "grok", "gpt6", "astra", "day-0", "plugin marketplace", "changelog", "release")):
        return "DAY0_NEWSJACK"
    if any(k in blob for k in ("lead", "people", "recruit", "jobs", "local-business", "sales", "outbound", "poach", "websets", "findall", "aeo", "seo", "checkout", "flight")):
        return "GTM_ENRICH_POACH"
    if any(k in blob for k in ("sandbox", "auth", "x402", "mail", "webaccess", "jev", "sheets", "director", "mcp", "wallet", "sidecar", "armor", "vpn", "hurdle", "ros 2", "loop", "browser", "gateway")):
        return "WRITE_RAIL_INFRA"
    return "VERTICAL_AGENT"


def score_ambitious_launch(rec: dict[str, Any]) -> tuple[int, str, str, str | None]:
    """Compute (ambition_score 0..100, tier S|A|B, causal_formula, legacy_cost_displaced)."""
    title = _html.unescape(str(rec.get("title") or "")).strip()
    desc = _html.unescape(str(rec.get("description") or "")).strip()
    h1 = _html.unescape(str(rec.get("h1") or "")).strip()
    url = str(rec.get("url") or "").strip()
    arch = str(rec.get("archetype") or "VERTICAL_AGENT")
    cost_proof = str(rec.get("published_cost_proof") or "").strip() or None
    interactive = bool(rec.get("interactive_playground"))
    media = list(rec.get("media_x_links") or [])
    is_live = str(rec.get("verification_status") or "").startswith("live")

    blob = f"{url} {title} {h1} {desc}".lower()
    score = 40

    high_order_cues = (
        ("reverse engineer", 35),
        ("growth teardown", 35),
        ("clone a viral", 35),
        ("hypit", 35),
        ("1-star review", 30),
        ("findall", 35),
        ("websets", 35),
        ("security swarm", 35),
        ("software factory", 35),
        ("ros 2", 35),
        ("follower", 32),
        ("local business", 30),
        ("linkedin recruiter", 32),
        ("enrich arena", 32),
        ("doomscroll", 30),
        ("ugc", 30),
        ("pickup cart", 35),
        ("multi-city flight", 35),
        ("authenticated profile", 32),
        ("vpn for computer-use", 35),
        ("x402", 35),
        ("sidecar", 32),
        ("hurdle", 32),
        ("director", 32),
        ("agent armor", 32),
        ("3d model", 32),
        ("autopilot", 30),
        ("pay-per-event", 30),
        ("sub-second snapshot", 30),
        ("prompt-to-saas", 32),
    )
    cue_bonus = 0
    for cue, pts in high_order_cues:
        if cue in blob:
            cue_bonus = max(cue_bonus, pts)
    if cue_bonus == 0:
        if arch in ("REA_REVERSE", "VIRAL_MEDIA_CLONE", "LIVE_ARENA_BENCH"):
            cue_bonus = 18
        elif arch in ("GTM_ENRICH_POACH", "WRITE_RAIL_INFRA"):
            cue_bonus = 14
        else:
            cue_bonus = 8
    score += cue_bonus

    legacy_displaced: str | None = None
    if cost_proof:
        if "$" in cost_proof:
            score += 16
            if any(k in blob for k in ("seo", "marketing", "growth", "1-star", "amazon", "recruiter")):
                legacy_displaced = f"{cost_proof} vs $5k-$50k agency/SaaS retainers"
            elif any(k in blob for k in ("lead", "people", "email", "local business", "sales")):
                legacy_displaced = f"{cost_proof} vs $15k/yr Clay/Apollo seat contracts"
            elif any(k in blob for k in ("ugc", "video", "hypit", "voice", "3d")):
                legacy_displaced = f"{cost_proof} vs $300-$3k human studio production"
            else:
                legacy_displaced = f"{cost_proof} per-outcome metered execution"
        elif "free" in cost_proof.lower():
            score += 8
            legacy_displaced = f"{cost_proof} frictionless entry hook"

    if interactive:
        score += 12
    if media:
        score += 8
    if is_live:
        score += 5

    score = max(0, min(100, score))
    tier = "S" if score >= 80 else ("A" if score >= 65 else "B")

    if arch == "REA_REVERSE":
        formula = "Target Brand/ASIN -> Multi-source Ad/SEO/Review Dissection -> Reproducible Playbook"
    elif arch == "VIRAL_MEDIA_CLONE":
        formula = "Seed URL / Viral Clip -> Shot/Hook/Character Decomposition -> Re-runnable Video or 3D Asset"
    elif arch == "LIVE_ARENA_BENCH":
        formula = "1 Live Input -> Parallel Multi-Vendor Execution -> Ranked Accuracy & Cost Leaderboard"
    elif arch == "GTM_ENRICH_POACH":
        formula = "ICP / Live Signal -> Multi-Provider Waterfall + Verification -> Ready-to-Act Contact Dataset"
    elif arch == "WRITE_RAIL_INFRA":
        formula = "Agent Intent -> Authenticated Sandbox/Payment/Browser Rail -> Verified External Side-Effect"
    elif arch == "DAY0_NEWSJACK":
        formula = "Frontier Model/Bot Launch -> 1-Line Plugin Wrapper -> Zero-Friction Capability Wedge"
    else:
        summary_hint = (h1 or desc or title)[:90]
        formula = f"Natural-Language Prompt -> Autonomous Execution -> {summary_hint}"

    return score, tier, formula, legacy_displaced


def extract_html_metadata(html_text: str, *, base_url: str = "") -> dict[str, Any]:
    title_m = _TITLE_RE.search(html_text or "")
    desc_m = _DESC_RE.search(html_text or "") or _OG_DESC_RE.search(html_text or "")
    h1_m = _H1_RE.search(html_text or "")

    def _clean(raw: str | None) -> str:
        if not raw:
            return ""
        txt = _html.unescape(re.sub(r"<[^>]+>", " ", raw))
        return re.sub(r"\s+", " ", txt).strip()

    title = _clean(title_m.group(1) if title_m else "")[:160]
    desc = _clean(desc_m.group(1) if desc_m else "")[:280]
    h1 = _clean(h1_m.group(1) if h1_m else "")[:160]
    cost_matches = _COST_RE.findall(f"{title} {desc} {(html_text or '')[:12000]}")

    media_candidates: list[str] = []
    media_candidates.extend(_MEDIA_X_RE.findall(html_text or ""))
    media_candidates.extend(_OG_VIDEO_RE.findall(html_text or ""))
    media_candidates.extend(_VIDEO_SRC_RE.findall(html_text or ""))
    cleaned_media: list[str] = []
    for m in media_candidates:
        u = _html.unescape(m).strip().rstrip(".,;)")
        if any(bad in u for bad in ("\\u0026", "`", "{", "}", "type:")):
            continue
        if u.startswith("https://") and not u.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")):
            if ("x.com/" in u.lower() or "twitter.com/" in u.lower()) and "/status/" not in u.lower():
                continue
            if u not in cleaned_media:
                cleaned_media.append(u)
    media_x = cleaned_media[:10]

    visible = re.sub(r"<(script|style|svg)[^>]*>.*?</\1>", " ", html_text or "", flags=re.S | re.I)
    visible = _clean(visible)
    vis_low = visible.lower()

    evidence: list[str] = []
    for tok in _PLAYGROUND_PHRASES:
        if tok in vis_low:
            evidence.append(f"copy:{tok}")
            if len(evidence) >= 3:
                break
    iframes = _IFRAME_PLAY_RE.findall(html_text or "")
    if iframes:
        evidence.append(f"iframe:{iframes[0][:80]}")

    anchor_links: list[str] = []
    for raw_href in _HREF_RE.findall(html_text or ""):
        href = raw_href.strip()
        if base_url and href.startswith("/"):
            href = urllib.parse.urljoin(base_url, href)
        if href.startswith("https://") and href not in anchor_links:
            anchor_links.append(href)
            if _PLAYGROUND_LINK_RE.search(href) and len(evidence) < 5:
                evidence.append(f"link:{href[:80]}")

    interactive = len(evidence) > 0
    return {
        "title": title,
        "description": desc,
        "h1": h1,
        "cost_proof": cost_matches[0] if cost_matches else None,
        "media_x_links": media_x,
        "interactive_playground": interactive,
        "interactive_evidence": evidence[:5],
        "anchor_links": anchor_links[:120],
        "visible_excerpt": visible[:400],
    }


def _http_fetch(url: str, *, timeout_sec: float = 10.0, max_bytes: int = 350_000, headers: dict[str, str] | None = None) -> tuple[int, str, str]:
    validate_public_https_url(url, resolve_dns=False)
    req_headers = dict(_BROWSER_HEADERS)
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


def fetch_github_repo_and_release(github_repo: str | None, *, fetch_release: bool = True) -> tuple[int | None, dict[str, Any] | None]:
    if not github_repo or "/" not in github_repo:
        return None, None
    headers = {"Accept": "application/vnd.github+json"}
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok.strip()}"
    status, text, _ = _http_fetch(f"https://api.github.com/repos/{github_repo}", timeout_sec=8.0, headers=headers)
    stars = None
    if status == 200 and text:
        try:
            s_val = json.loads(text).get("stargazers_count")
            stars = int(s_val) if isinstance(s_val, int) else None
        except Exception:
            pass
    rel_card = None
    if fetch_release:
        rs, rtxt, _ = _http_fetch(f"https://api.github.com/repos/{github_repo}/releases/latest", timeout_sec=8.0, headers=headers)
        if rs == 200 and rtxt:
            try:
                rj = json.loads(rtxt)
                rel_url = str(rj.get("html_url") or "")
                rel_name = str(rj.get("name") or rj.get("tag_name") or "").strip()
                pub_at = str(rj.get("published_at") or "")[:10] or None
                body_snip = re.sub(r"\s+", " ", str(rj.get("body") or "")).strip()[:220]
                if rel_url and rel_name:
                    rel_card = {
                        "url": rel_url,
                        "title": f"{github_repo.split('/', 1)[1]} {rel_name}",
                        "archetype": "WRITE_RAIL_INFRA",
                        "launch_date": pub_at,
                        "published_cost_proof": "OSS MIT/Apache",
                        "interactive_playground": False,
                        "description": body_snip or f"Latest GitHub release {rel_name} for {github_repo}.",
                        "verification_status": "live_github_release",
                    }
            except Exception:
                pass
    return stars, rel_card


def fetch_github_readme_signals(github_repo: str | None) -> dict[str, Any]:
    """Fetch public GitHub README.md to extract verified launch media & demo links."""
    if not github_repo or "/" not in github_repo:
        return {"media_links": [], "playground_links": []}
    for branch in ("HEAD", "main", "master"):
        st, text, _ = _http_fetch(
            f"https://raw.githubusercontent.com/{github_repo}/{branch}/README.md",
            timeout_sec=6.0,
            max_bytes=120_000,
        )
        if st == 200 and len(text) > 100:
            raw_media = _MEDIA_X_RE.findall(text)
            media = [
                u for u in dict.fromkeys(raw_media)
                if not any(b in u for b in ("\\u0026", "`", "{", "}", "type:"))
            ][:8]
            play = [u for u in dict.fromkeys(_PLAIN_URL_RE.findall(text)) if _PLAYGROUND_LINK_RE.search(u)][:4]
            return {"media_links": media, "playground_links": play}
    return {"media_links": [], "playground_links": []}


def fetch_x_oembed_hook(post_url: str) -> dict[str, str] | None:
    """Best-effort live verification via official publish.twitter.com/oembed."""
    low = post_url.lower()
    if ("x.com/" not in low and "twitter.com/" not in low) or "/status/" not in low:
        return None
    q = urllib.parse.quote(post_url, safe="")
    st, text, _ = _http_fetch(f"https://publish.twitter.com/oembed?url={q}&omit_script=true", timeout_sec=5.0, max_bytes=32_000)
    if st != 200 or not text:
        return None
    try:
        obj = json.loads(text)
        author = str(obj.get("author_name") or "").strip()
        raw_html = str(obj.get("html") or "")
        clean = _html.unescape(re.sub(r"<[^>]+>", " ", raw_html))
        clean = re.sub(r"\s+", " ", clean).strip()
        if clean:
            return {"author": author, "text": clean[:240]}
    except Exception:
        pass
    return None


def _discover_sitemap_urls(domain: str, seed_sitemaps: list[str]) -> list[str]:
    """Fetch sitemap(s), expanding 1-level <sitemapindex> and robots.txt Sitemap directives."""
    candidates = list(seed_sitemaps or [f"https://{domain}/sitemap.xml"])
    found_pages: list[str] = []
    sub_sitemaps: list[str] = []

    def _consume_xml(xml_text: str) -> None:
        locs = _SITEMAP_LOC_RE.findall(xml_text or "")
        if "<sitemapindex" in (xml_text or "").lower() or "<sitemap>" in (xml_text or "").lower():
            for u in locs:
                if u not in sub_sitemaps:
                    sub_sitemaps.append(u)
        else:
            for u in locs:
                if u not in found_pages:
                    found_pages.append(u)

    for sm in candidates[:4]:
        ss, sxml, _ = _http_fetch(sm, timeout_sec=8.0, max_bytes=350_000)
        if ss == 200 and "<loc>" in sxml:
            _consume_xml(sxml)
            if len(found_pages) >= 1500:
                break

    if not found_pages and not sub_sitemaps:
        rs, rtxt, _ = _http_fetch(f"https://{domain}/robots.txt", timeout_sec=5.0, max_bytes=40_000)
        if rs == 200 and rtxt:
            for rsm in _ROBOTS_SITEMAP_RE.findall(rtxt)[:3]:
                if rsm not in candidates:
                    ss, sxml, _ = _http_fetch(rsm, timeout_sec=8.0, max_bytes=350_000)
                    if ss == 200 and "<loc>" in sxml:
                        _consume_xml(sxml)

    if sub_sitemaps and len(found_pages) < 500:
        ranked_subs = sorted(
            sub_sitemaps,
            key=lambda u: (
                0
                if any(k in u.lower() for k in ("blog", "changelog", "launch", "showcase", "post", "page", "product"))
                else 1,
                u,
            ),
        )
        for sub_sm in ranked_subs[:4]:
            try:
                validate_public_https_url(sub_sm, resolve_dns=False)
            except SSRFBlockedError:
                continue
            ss, sxml, _ = _http_fetch(sub_sm, timeout_sec=8.0, max_bytes=350_000)
            if ss == 200 and "<loc>" in sxml:
                for u in _SITEMAP_LOC_RE.findall(sxml):
                    if u not in found_pages:
                        found_pages.append(u)
                        if len(found_pages) >= 1500:
                            break
            if len(found_pages) >= 1500:
                break

    return found_pages[:1500]


def _classify_video_format(media_url: str) -> str:
    low = media_url.lower()
    if "x.com/" in low or "twitter.com/" in low:
        return "X launch film / thread"
    if "youtu" in low:
        return "YouTube product walkthrough"
    if "loom.com" in low:
        return "Loom founder walkthrough"
    if "vimeo.com" in low or "mux.com" in low or low.endswith((".mp4", ".webm", ".mov")):
        return "Embedded MP4 / player demo"
    if "user-attachments/assets" in low:
        return "GitHub README inline demo"
    return "Embedded launch video"


def _pick_best_media(media_x_links: list[str]) -> str | None:
    if not media_x_links:
        return None
    for m in media_x_links:
        if "x.com/" in m.lower() or "twitter.com/" in m.lower():
            return m
    for m in media_x_links:
        if ".mp4" in m.lower() or "youtu" in m.lower() or "loom.com" in m.lower():
            return m
    return media_x_links[0]


def probe_platform_live(seed_item: dict[str, Any], *, deep_probe_launches: bool = True) -> dict[str, Any]:
    """Probe one platform synchronously and return purified S/A/B launch telemetry."""
    slug = seed_item["slug"]
    domain = seed_item["domain"]
    home_url = f"https://{domain}/"
    http_status, home_html, final_home_url = _http_fetch(home_url, timeout_sec=10.0)
    is_fake, fake_reason = detect_fake_200(http_status, home_html)

    if is_fake:
        fallback_urls = list(seed_item.get("home_fallback_urls") or [])
        for extra in (seed_item.get("pricing_url"), *(seed_item.get("launch_pages") or [])):
            if extra and extra not in fallback_urls:
                fallback_urls.append(extra)
        for fb in fallback_urls[:3]:
            try:
                validate_public_https_url(fb, resolve_dns=False)
            except SSRFBlockedError:
                continue
            fs, fhtml, ffinal = _http_fetch(fb, timeout_sec=8.0)
            ffake, _ = detect_fake_200(fs, fhtml)
            if not ffake:
                http_status, home_html, final_home_url = fs, fhtml, ffinal
                is_fake, fake_reason = False, ""
                break

    home_meta = extract_html_metadata(home_html, base_url=final_home_url) if not is_fake else {
        "title": "", "description": "", "h1": "", "cost_proof": None, "media_x_links": [],
        "interactive_playground": False, "interactive_evidence": [], "anchor_links": [],
    }

    llms_url = seed_item.get("llms_txt_url")
    llms_bytes = 0
    has_llms_txt = False
    llms_urls_extracted: list[str] = []
    if llms_url:
        ls, ltxt, _ = _http_fetch(llms_url, timeout_sec=8.0, max_bytes=120_000)
        if ls == 200 and len(ltxt.strip()) >= 80 and "<html" not in ltxt[:200].lower():
            has_llms_txt = True
            llms_bytes = len(ltxt.encode("utf-8"))
            llms_urls_extracted = [u for u in dict.fromkeys(_PLAIN_URL_RE.findall(ltxt)) if domain.split(".")[0] in u.lower()]

    sitemap_urls_found = _discover_sitemap_urls(domain, list(seed_item.get("sitemap_urls") or []))

    launches_map: dict[str, dict[str, Any]] = {}
    for kcard in (seed_item.get("known_ambitious_cards") or []):
        launches_map[kcard["url"]] = dict(kcard)

    candidate_pool: list[str] = []
    for u in sitemap_urls_found + llms_urls_extracted + (home_meta.get("anchor_links") or []):
        if u not in candidate_pool:
            candidate_pool.append(u)

    discovered_candidates = [u for u in candidate_pool if _AMBITIOUS_PATH_RE.search(u) and u not in launches_map]

    if len(discovered_candidates) + len(launches_map) < 3 and deep_probe_launches:
        for lp in (seed_item.get("launch_pages") or [])[:2]:
            try:
                validate_public_https_url(lp, resolve_dns=False)
            except SSRFBlockedError:
                continue
            lps, lphtml, lpfinal = _http_fetch(lp, timeout_sec=7.0, max_bytes=200_000)
            lpfake, _ = detect_fake_200(lps, lphtml)
            if not lpfake:
                lpmeta = extract_html_metadata(lphtml, base_url=lpfinal)
                for u in lpmeta.get("anchor_links") or []:
                    if u not in launches_map and u not in discovered_candidates and _AMBITIOUS_PATH_RE.search(u):
                        discovered_candidates.append(u)

    for cand in discovered_candidates[:16]:
        if is_noise_launch(cand, cand.rstrip("/").rsplit("/", 1)[-1].replace("-", " "), ""):
            continue
        launches_map[cand] = {
            "url": cand,
            "title": cand.rstrip("/").rsplit("/", 1)[-1].replace("-", " ").replace("_", " ").title(),
            "archetype": classify_archetype(cand, "", ""),
            "launch_date": None,
            "published_cost_proof": None,
            "interactive_playground": bool(_PLAYGROUND_LINK_RE.search(cand)),
            "description": None,
        }

    github_stars, gh_rel = fetch_github_repo_and_release(
        seed_item.get("github_repo"),
        fetch_release=(len(launches_map) < 2),
    )
    if gh_rel is not None and gh_rel["url"] not in launches_map:
        launches_map[gh_rel["url"]] = gh_rel

    gh_signals = fetch_github_readme_signals(seed_item.get("github_repo")) if deep_probe_launches else {"media_links": [], "playground_links": []}

    enriched_launches: list[dict[str, Any]] = []
    seen_norm_titles: set[str] = set()
    probe_budget = 8 if deep_probe_launches else 0
    for idx, litem in enumerate(launches_map.values()):
        rec = dict(litem)
        rec.setdefault("h1", None)
        rec.setdefault("media_x_links", [])
        rec.setdefault("verification_status", "seeded")
        if idx < probe_budget and not str(rec.get("verification_status")).startswith("live_github"):
            ls, lhtml, lfinal = _http_fetch(rec["url"], timeout_sec=8.0, max_bytes=180_000)
            lfake, _ = detect_fake_200(ls, lhtml)
            if not lfake:
                meta = extract_html_metadata(lhtml, base_url=lfinal)
                rec["title"] = meta["title"] or rec["title"]
                rec["h1"] = meta["h1"] or rec.get("h1")
                rec["description"] = meta["description"] or rec.get("description")
                rec["published_cost_proof"] = rec.get("published_cost_proof") or meta["cost_proof"]
                rec["interactive_playground"] = bool(meta["interactive_playground"] or rec.get("interactive_playground"))
                rec["media_x_links"] = meta["media_x_links"]
                rec["verification_status"] = "live_http_200"
        if is_noise_launch(rec["url"], rec["title"], rec.get("description") or ""):
            continue
        norm_title = re.sub(r"[^a-z0-9]+", "", rec["title"].lower())[:48]
        if norm_title in seen_norm_titles:
            continue
        seen_norm_titles.add(norm_title)
        rec["archetype"] = classify_archetype(rec["url"], rec["title"], rec.get("description") or "")
        score, tier, formula, legacy = score_ambitious_launch(rec)
        rec["ambition_score"] = score
        rec["ambition_tier"] = tier
        rec["causal_formula"] = formula
        rec["legacy_cost_displaced"] = legacy
        enriched_launches.append(rec)

    enriched_launches.sort(key=lambda x: (-int(x.get("ambition_score") or 0), str(x.get("launch_date") or "")))

    pricing_snippet: str | None = None
    if seed_item.get("pricing_url"):
        ps, phtml, pfinal = _http_fetch(seed_item["pricing_url"], timeout_sec=8.0, max_bytes=150_000)
        pfake, _ = detect_fake_200(ps, phtml)
        if not pfake:
            pmeta = extract_html_metadata(phtml, base_url=pfinal)
            pricing_snippet = pmeta["description"] or pmeta["visible_excerpt"][:240]

    interactive_count = sum(1 for l in enriched_launches if l.get("interactive_playground"))
    if interactive_count == 0 and (home_meta.get("interactive_playground") or gh_signals["playground_links"]):
        interactive_count = 1

    x_vids_by_cta: dict[str, dict[str, Any]] = {}
    for xv in (seed_item.get("x_video_examples") or []):
        k = str(xv.get("cta_url") or xv.get("post_url"))
        x_vids_by_cta[k] = dict(xv)

    for mx in home_meta.get("media_x_links") or []:
        if final_home_url not in x_vids_by_cta:
            x_vids_by_cta[final_home_url] = {
                "post_url": mx,
                "title": f"{seed_item['name']} Launch Demo",
                "hook_3s": home_meta.get("description") or home_meta.get("h1") or seed_item["name"],
                "proof_mechanic": home_meta.get("cost_proof") or seed_item.get("pricing_model") or "Live walkthrough",
                "visual_format": _classify_video_format(mx),
                "cta_url": final_home_url,
            }

    for l in enriched_launches:
        best_m = _pick_best_media(list(l.get("media_x_links") or []))
        if best_m and l["url"] not in x_vids_by_cta:
            x_vids_by_cta[l["url"]] = {
                "post_url": best_m,
                "title": f"{seed_item['name']} — {l['title']}",
                "hook_3s": l.get("description") or l.get("title"),
                "proof_mechanic": l.get("published_cost_proof") or l.get("causal_formula"),
                "visual_format": _classify_video_format(best_m),
                "cta_url": l["url"],
            }

    for gmx in gh_signals.get("media_links") or []:
        gh_cta = f"https://github.com/{seed_item['github_repo']}"
        if gh_cta not in x_vids_by_cta:
            x_vids_by_cta[gh_cta] = {
                "post_url": gmx,
                "title": f"{seed_item['name']} GitHub Demo",
                "hook_3s": home_meta.get("description") or f"{seed_item['name']} developer walkthrough",
                "proof_mechanic": f"{github_stars} GitHub stars" if github_stars else "Open-source verified demo",
                "visual_format": _classify_video_format(gmx),
                "cta_url": gh_cta,
            }

    x_vids = list(x_vids_by_cta.values())

    if deep_probe_launches:
        oembed_budget = 0
        for xv in x_vids:
            if oembed_budget >= 2:
                break
            pu = str(xv.get("post_url") or "")
            if ("x.com/" in pu.lower() or "twitter.com/" in pu.lower()) and "/status/" in pu.lower():
                oembed_budget += 1
                info = fetch_x_oembed_hook(pu)
                if info and info.get("text"):
                    xv["hook_3s"] = info["text"]

    s_count = sum(1 for l in enriched_launches if l.get("ambition_tier") == "S")
    signal_score = (
        (18.0 if (200 <= http_status < 400 and not is_fake) else 0.0)
        + (12.0 if has_llms_txt else 0.0)
        + min(25.0, s_count * 5.0 + len(enriched_launches) * 2.0)
        + min(15.0, interactive_count * 5.0)
        + min(10.0, len(x_vids) * 4.0)
        + min(12.0, (len(sitemap_urls_found) / 60.0))
        + min(13.0, (github_stars or 0) / 3500.0)
    )

    ver_status = "live_verified" if (200 <= http_status < 400 and not is_fake) else f"degraded:{fake_reason or http_status}"

    return {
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
        "s_tier_count": s_count,
        "interactive_playground_count": interactive_count,
        "interactive_evidence": home_meta.get("interactive_evidence") or [],
        "x_video_count": len(x_vids),
        "signal_score": round(signal_score, 2),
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
                    ambition_score=int(lcard.get("ambition_score") or 50),
                    ambition_tier=str(lcard.get("ambition_tier") or "B"),
                    causal_formula=lcard.get("causal_formula"),
                    legacy_cost_displaced=lcard.get("legacy_cost_displaced"),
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
    """Offline/deterministic DB hydration from seed with S/A/B ambition scoring."""
    platforms = load_seed(seed_path)
    with GenomeStore(db_path) as store:
        for item in platforms:
            cards = []
            for raw_c in (item.get("known_ambitious_cards") or []):
                c = dict(raw_c)
                if is_noise_launch(c["url"], c["title"], c.get("description") or ""):
                    continue
                c["archetype"] = classify_archetype(c["url"], c["title"], c.get("description") or "")
                sc, tr, fm, lg = score_ambitious_launch(c)
                c["ambition_score"] = sc
                c["ambition_tier"] = tr
                c["causal_formula"] = fm
                c["legacy_cost_displaced"] = lg
                cards.append(c)
            cards.sort(key=lambda x: -int(x.get("ambition_score") or 0))
            x_vids = list(item.get("x_video_examples") or [])
            inter = sum(1 for c in cards if c.get("interactive_playground"))
            s_cnt = sum(1 for c in cards if c.get("ambition_tier") == "S")
            score = 10.0 + min(25.0, s_cnt * 5.0 + len(cards) * 2.0) + min(15.0, inter * 5.0) + min(10.0, len(x_vids) * 4.0)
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
                "s_tier_count": s_cnt,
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
                    description=c.get("description"), archetype=c["archetype"],
                    launch_date=c.get("launch_date"), published_cost_proof=c.get("published_cost_proof"),
                    interactive_playground=bool(c.get("interactive_playground")),
                    media_x_links=[], verification_status="seeded_baseline",
                    ambition_score=c["ambition_score"], ambition_tier=c["ambition_tier"],
                    causal_formula=c["causal_formula"], legacy_cost_displaced=c["legacy_cost_displaced"],
                )
            for xv in x_vids:
                store.upsert_x_video(
                    platform_slug=item["slug"], post_url=xv["post_url"], title=xv["title"],
                    hook_3s=xv.get("hook_3s"), proof_mechanic=xv.get("proof_mechanic"),
                    visual_format=xv.get("visual_format"), cta_url=xv.get("cta_url"),
                )
        return store.count_stats()


def snapshot_bootstrap(db_path: str | Path, snapshot_path: str | Path) -> dict[str, Any]:
    """Hydrate SQLite store from a previously exported radar_snapshot.json (zero network)."""
    snap_data = json.loads(Path(snapshot_path).read_text(encoding="utf-8"))
    platforms = list(snap_data.get("platforms") or [])
    with GenomeStore(db_path) as store:
        for p in platforms:
            store.upsert_platform_snapshot(
                slug=p["slug"],
                name=p["name"],
                domain=p["domain"],
                category=p["category"],
                yc_batch=p.get("yc_batch"),
                github_repo=p.get("github_repo"),
                github_stars=p.get("github_stars"),
                http_status=p.get("http_status"),
                has_llms_txt=bool(p.get("has_llms_txt")),
                llms_txt_bytes=int(p.get("llms_txt_bytes") or 0),
                sitemap_url_count=int(p.get("sitemap_url_count") or 0),
                ambitious_card_count=int(p.get("ambitious_card_count") or 0),
                interactive_playground_count=int(p.get("interactive_playground_count") or 0),
                x_video_count=int(p.get("x_video_count") or 0),
                signal_score=float(p.get("signal_score") or 0.0),
                pricing_model=p.get("pricing_model"),
                pricing_snippet=p.get("pricing_snippet"),
                verification_status=str(p.get("verification_status") or "live_verified"),
                snapshot_obj=p,
            )
            for c in p.get("ambitious_cards") or []:
                store.upsert_launch(
                    platform_slug=p["slug"],
                    url=c["url"],
                    title=c["title"],
                    h1=c.get("h1"),
                    description=c.get("description"),
                    archetype=c.get("archetype") or "VERTICAL_AGENT",
                    launch_date=c.get("launch_date"),
                    published_cost_proof=c.get("published_cost_proof"),
                    interactive_playground=bool(c.get("interactive_playground")),
                    media_x_links=list(c.get("media_x_links") or []),
                    verification_status=str(c.get("verification_status") or "live_http_200"),
                    ambition_score=int(c.get("ambition_score") or 50),
                    ambition_tier=str(c.get("ambition_tier") or "B"),
                    causal_formula=c.get("causal_formula"),
                    legacy_cost_displaced=c.get("legacy_cost_displaced"),
                )
            for xv in p.get("x_video_examples") or []:
                store.upsert_x_video(
                    platform_slug=p["slug"],
                    post_url=xv["post_url"],
                    title=xv["title"],
                    hook_3s=xv.get("hook_3s"),
                    proof_mechanic=xv.get("proof_mechanic"),
                    visual_format=xv.get("visual_format"),
                    cta_url=xv.get("cta_url"),
                )
        return store.count_stats()
