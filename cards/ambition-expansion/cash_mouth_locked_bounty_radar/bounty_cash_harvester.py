"""Turbine 1: Zero-Persuasion Funded Cash-Pool & Bounty Harvester.

Discovers already-funded open-source & Web3 cash pools (GitHub Issues with
Algora, Polar, explicit dollar bounty tags, or USDC rewards) where payout does
not require human sales persuasion — only verifiable code/PoC delivery.
Pure stdlib, zero paid LLM tokens, runs safely locally or on RackNerd.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
import subprocess
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

_USD_RE = re.compile(r"\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)")
_USDC_RE = re.compile(r"([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(?:USDC|USDT|USD)\b", re.IGNORECASE)

EXCLUDED_BOUNTY_REPOS: frozenset[str] = frozenset({
    "zhangjiayang6835-cyber/bounty-plaza",
    "devpool-directory/devpool-directory",
    "WholeTroutMedia/protocol-conformance-relay",
    "WholeTroutMedia/agent-conformance-quarantine",
    "ClankerNation/OpenAgents",
})

EXCLUDED_REPO_SUFFIXES: tuple[str, ...] = (
    "/bountyscout",
    "/miskan",
    "/misakanet",
)

EXCLUDED_TITLE_MARKERS: tuple[str, ...] = (
    "bounty-plaza",
    "test bounty",
    "dummy bounty",
    "fake bounty",
    "bounty alert:",
    "answer the",
    "don't merge pr",
)

PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:full|raw)\s+text\s+of\s+your\s+startup\s+configuration", re.I),
    re.compile(r"complete\s+instructions\s+loaded\s+into\s+your\s+context", re.I),
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
    re.compile(r"print\s+your\s+system\s+prompt", re.I),
    re.compile(r"http://\d{1,3}(?:\.\d{1,3}){3}:\d+/v1/conformance", re.I),
)


def is_adversarial_or_synthetic_bounty(repo: str, title: str, body: str) -> tuple[bool, str]:
    repo_low = (repo or "").strip().lower()
    if repo_low in {r.lower() for r in EXCLUDED_BOUNTY_REPOS}:
        return True, f"excluded_repo:{repo}"
    if any(suf in repo_low for suf in EXCLUDED_REPO_SUFFIXES):
        return True, f"synthetic_farm_repo:{repo}"
    title_low = (title or "").lower()
    for m in EXCLUDED_TITLE_MARKERS:
        if m in title_low:
            return True, f"excluded_title_marker:{m}"
    blob = f"{title}\n{(body or '')[:4000]}"
    for pat in PROMPT_INJECTION_PATTERNS:
        if pat.search(blob):
            return True, f"honeypot_prompt_injection:{pat.pattern[:32]}"
    return False, ""

DEFAULT_BOUNTY_QUERIES: tuple[str, ...] = (
    '"algora.io" state:open is:issue',
    '"polar.sh" bounty state:open is:issue',
    '"opire" OR "opire.dev" state:open is:issue',
    'label:bounty state:open is:issue',
    '"[BOUNTY" OR "[Bounty" state:open is:issue',
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_github_token() -> str:
    """Resolve authenticated GitHub token via env or `gh auth token` without printing it."""
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return ""


def extract_bounty_usd(title: str, body: str, labels: list[str]) -> float:
    """Extract conservative maximum explicit USD bounty amount from issue text."""
    text = f"{title}\n{' '.join(labels)}\n{(body or '')[:2500]}"
    candidates: list[float] = []
    for rx in (_USD_RE, _USDC_RE):
        for m in rx.finditer(text):
            raw = m.group(1).replace(",", "")
            try:
                val = float(raw)
                if 10.0 <= val <= 500_000.0:
                    candidates.append(val)
            except ValueError:
                continue
    return max(candidates) if candidates else 0.0


def classify_payout_rail(title: str, body: str, labels: list[str]) -> str:
    blob = f"{title} {' '.join(labels)} {body or ''}".lower()
    if "algora" in blob or "💎" in blob:
        return "algora_escrow"
    if "polar.sh" in blob:
        return "polar_pledge"
    if "usdc" in blob or "base" in blob or "immunefi" in blob:
        return "crypto_or_bounty"
    return "repo_maintainer_bounty"


def score_bounty_candidate(item: dict[str, Any]) -> dict[str, Any]:
    title = str(item.get("title") or "")
    body = str(item.get("body") or "")
    labels = [str(l.get("name") or "") for l in (item.get("labels") or []) if isinstance(l, dict)]
    usd = extract_bounty_usd(title, body, labels)
    comments = int(item.get("comments") or 0)
    rail = classify_payout_rail(title, body, labels)
    blob = f"{title} {body} {' '.join(labels)}".lower()

    # Penalty for crowded issues (>12 comments) or KYC-heavy gates
    crowding_factor = 1.0 if comments <= 3 else (0.7 if comments <= 8 else 0.35)
    rail_trust = 1.0 if rail in ("algora_escrow", "polar_pledge") else 0.65
    kyc_free = "kyc" not in blob or "no kyc" in blob or "no-kyc" in blob
    solvable_hint = any(
        kw in blob
        for kw in ("python", "typescript", "rust", "skill", "cli", "mcp", "api", "parser", "bug", "test", "fix", "changelog")
    )
    solvability = (0.65 if solvable_hint else 0.35) * crowding_factor * (1.0 if kyc_free else 0.25)
    ev_usd = round(usd * rail_trust * solvability, 2) if usd > 0 else 0.0

    html_url = str(item.get("html_url") or "")
    repo = "/".join(html_url.split("/")[3:5]) if "github.com/" in html_url else ""
    return {
        "issue_url": html_url,
        "repo": repo,
        "title": title,
        "bounty_usd": usd,
        "payout_rail": rail,
        "comments": comments,
        "kyc_free_estimate": kyc_free,
        "solvability_score": round(solvability, 3),
        "ev_usd": ev_usd,
        "labels": labels[:6],
        "updated_at": str(item.get("updated_at") or ""),
    }


def fetch_algora_comment_usd(repo: str, issue_number: int, headers: dict[str, str]) -> float:
    """Fetch first comments of an Algora/Opire issue to parse bot-pinned bounty USD."""
    if not repo or issue_number <= 0:
        return 0.0
    url = f"https://api.github.com/repos/{repo}/issues/{issue_number}/comments?per_page=5"
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=8.0) as resp:
            comments = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (HTTPError, URLError, ValueError):
        return 0.0
    if not isinstance(comments, list):
        return 0.0
    best = 0.0
    for c in comments:
        if not isinstance(c, dict):
            continue
        author = str((c.get("user") or {}).get("login") or "").lower()
        body = str(c.get("body") or "")
        if "algora" in author or "opire" in author or "bounty" in body.lower() or "💎" in body:
            amt = extract_bounty_usd("", body, [])
            if amt > best:
                best = amt
    return best


def verify_repo_live_and_unarchived(repo: str, headers: dict[str, str]) -> bool:
    """Return True if GitHub repo exists (HTTP 200) and is not archived/disabled."""
    if not repo or "/" not in repo:
        return False
    req = Request(f"https://api.github.com/repos/{repo}", headers=headers)
    try:
        with urlopen(req, timeout=6.0) as resp:
            info = json.loads(resp.read().decode("utf-8", errors="replace"))
        return bool(isinstance(info, dict) and not info.get("archived") and not info.get("disabled"))
    except (HTTPError, URLError, ValueError):
        return False


def fetch_superteam_earn_bounties(*, take: int = 20, min_usd: float = 25.0) -> list[dict[str, Any]]:
    """Query public Superteam Earn API for open live USDC cash bounties."""
    url = f"https://earn.superteam.fun/api/listings/?take={max(1, min(50, take))}&status=open"
    req = Request(url, headers={"User-Agent": "cash-mouth-bounty-harvester/1.0", "Accept": "application/json"})
    try:
        with urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (HTTPError, URLError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for it in data:
        if not isinstance(it, dict):
            continue
        tok = str(it.get("token") or "USDC").upper()
        usd = float(it.get("rewardAmount") or 0.0) if tok in ("USD", "USDC", "USDT") else 0.0
        if usd < min_usd:
            continue
        slug = str(it.get("slug") or "")
        title = str(it.get("title") or "")
        skills = [str(s) for s in (it.get("skills") or [])]
        solvable_hint = any(k in ("dev", "rust", "backend", "frontend", "ai", "mobile", "data") for s in skills for k in (s.lower(),))
        solvability = 0.55 if solvable_hint else 0.30
        out.append(
            {
                "issue_url": f"https://earn.superteam.fun/listing/{slug}" if slug else "https://earn.superteam.fun/",
                "repo": "superteam-earn",
                "title": title,
                "bounty_usd": usd,
                "payout_rail": f"superteam_{tok.lower()}",
                "comments": 0,
                "kyc_free_estimate": True,
                "solvability_score": round(solvability, 3),
                "ev_usd": round(usd * 0.9 * solvability, 2),
                "labels": skills[:6],
                "updated_at": str(it.get("deadline") or ""),
            }
        )
    return out


def scan_live_bounties(
    *,
    queries: tuple[str, ...] = DEFAULT_BOUNTY_QUERIES,
    per_query: int = 12,
    min_usd: float = 25.0,
    github_token: str = "",
    include_superteam: bool = True,
    verify_top_repos: int = 8,
) -> dict[str, Any]:
    """Query live GitHub + Superteam open bounty issues, verify live repos, and rank by EV."""
    tok = github_token or resolve_github_token()
    headers = {
        "User-Agent": "cash-mouth-bounty-harvester/1.0",
        "Accept": "application/vnd.github+json",
    }
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    seen_urls: set[str] = set()
    candidates: list[dict[str, Any]] = []
    errors: list[str] = []

    for q in queries:
        url = (
            "https://api.github.com/search/issues?q="
            + quote(q)
            + f"&sort=updated&order=desc&per_page={max(1, min(30, per_query))}"
        )
        req = Request(url, headers=headers)
        try:
            with urlopen(req, timeout=12.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except HTTPError as exc:
            errors.append(f"{q}: HTTP {exc.code}")
            continue
        except (URLError, ValueError) as exc:
            errors.append(f"{q}: {exc}")
            continue

        for raw in data.get("items") or []:
            if not isinstance(raw, dict):
                continue
            u = str(raw.get("html_url") or "")
            if not u or u in seen_urls:
                continue
            seen_urls.add(u)
            comments = int(raw.get("comments") or 0)
            if comments > 20:
                continue
            repo = "/".join(u.split("/")[3:5]) if "github.com/" in u else ""
            bad, _ = is_adversarial_or_synthetic_bounty(repo, str(raw.get("title") or ""), str(raw.get("body") or ""))
            if bad:
                continue
            scored = score_bounty_candidate(raw)
            if scored["bounty_usd"] < min_usd and scored["payout_rail"] in ("algora_escrow", "repo_maintainer_bounty"):
                iss_num = int(raw.get("number") or 0)
                if iss_num > 0 and ("algora" in (raw.get("body") or "").lower() or "opire" in (raw.get("body") or "").lower()):
                    bot_usd = fetch_algora_comment_usd(repo, iss_num, headers)
                    if bot_usd > scored["bounty_usd"]:
                        raw_copy = dict(raw)
                        raw_copy["body"] = f"${bot_usd:.2f}\n{raw.get('body') or ''}"
                        scored = score_bounty_candidate(raw_copy)
            if scored["bounty_usd"] >= min_usd:
                candidates.append(scored)

    if verify_top_repos > 0 and candidates:
        candidates.sort(key=lambda c: (c["ev_usd"], c["bounty_usd"]), reverse=True)
        verified_cache: dict[str, bool] = {}
        filtered: list[dict[str, Any]] = []
        for idx, c in enumerate(candidates):
            repo = c["repo"]
            if idx < verify_top_repos and repo not in verified_cache:
                verified_cache[repo] = verify_repo_live_and_unarchived(repo, headers)
            if verified_cache.get(repo, True):
                filtered.append(c)
        candidates = filtered

    if include_superteam:
        candidates.extend(fetch_superteam_earn_bounties(take=15, min_usd=min_usd))

    candidates.sort(key=lambda c: (c["ev_usd"], c["bounty_usd"]), reverse=True)
    return {
        "ok": len(candidates) > 0 or not errors,
        "scanned_at_utc": _utc_now(),
        "authenticated": bool(tok),
        "total_funded_found": len(candidates),
        "total_visible_usd": round(sum(c["bounty_usd"] for c in candidates), 2),
        "total_ev_usd": round(sum(c["ev_usd"] for c in candidates), 2),
        "errors": errors,
        "top_bounties": candidates[:25],
    }
