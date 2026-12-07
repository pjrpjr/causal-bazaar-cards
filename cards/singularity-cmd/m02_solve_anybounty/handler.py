"""L2 Sovereign Civilization Hand: Solve-AnyBounty EV Ranker & Unified Diff Safety Verifier."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_USD_K_RE = re.compile(r"\$\s*(\d+(?:\.\d{1,2})?)\s*[kK]\b")
_USD_DOLLAR_RE = re.compile(r"\$\s*(\d{1,3}(?:,\d{3})+|\d{2,6})(?:\.(\d{1,2}))?(?!\w)")
_USD_WORD_RE = re.compile(
    r"(?:\bUSD\s*(\d{1,3}(?:,\d{3})+|\d{2,6})(?:\.\d{1,2})?|\b(\d{1,3}(?:,\d{3})+|\d{2,6})(?:\.\d{1,2})?\s*USD\b)",
    re.IGNORECASE,
)
_FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|ts|tsx|js|jsx|rs|go|scala|java|rb|cpp|c|h|json|yaml|yml|toml|sql))"
    r"(?![A-Za-z0-9_.-])"
)
_SYMBOL_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.:-]{2,64})`")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh" + r"p|gh" + r"o|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("live_payment_key", re.compile(r"\b(?:sk|rk)_" + r"live_[A-Za-z0-9]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?" + r"PRIVATE KEY-----")),
    ("cloud_metadata_ip", re.compile(r"\b169\.254\.169\.254\b")),
)
_DANGEROUS_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_pipe_exec", re.compile(r"curl\s+[^|\n]+\|\s*(?:ba)?sh\b")),
    ("obfuscated_eval", re.compile(r"\beval\s*\(\s*(?:base64|atob|bytes\.fromhex)")),
    ("unsafe_shell_true", re.compile(r"subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True")),
)


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_bounty_usd(title: str, body: str = "", labels: list[str] | None = None) -> dict[str, Any]:
    labels_list = labels or []
    labels_text = " ".join(str(x) for x in labels_list)
    clean_body = _CODE_FENCE_RE.sub(" ", body or "")
    combined_lower = f"{title} {labels_text} {clean_body}".lower()

    if "algora" in combined_lower:
        platform = "algora"
    elif "issuehunt" in combined_lower:
        platform = "issuehunt"
    elif "polar.sh" in combined_lower or "polar" in labels_text.lower():
        platform = "polar"
    else:
        platform = "github_bounty"

    def _extract(text: str, weight: float, tag: str) -> list[tuple[float, float, str]]:
        found: list[tuple[float, float, str]] = []
        for m in _USD_K_RE.finditer(text):
            val = round(float(m.group(1)) * 1000.0, 2)
            if 25.0 <= val <= 250000.0:
                found.append((val, weight, f"{tag}:{m.group(0).strip()}"))
        for m in _USD_DOLLAR_RE.finditer(text):
            whole = m.group(1).replace(",", "")
            frac = m.group(2) or "00"
            val = round(float(f"{whole}.{frac}"), 2)
            if 25.0 <= val <= 250000.0:
                found.append((val, weight, f"{tag}:{m.group(0).strip()}"))
        for m in _USD_WORD_RE.finditer(text):
            num_str = (m.group(1) or m.group(2) or "0").replace(",", "")
            val = round(float(num_str), 2)
            if 25.0 <= val <= 250000.0:
                found.append((val, weight - 0.04, f"{tag}:{m.group(0).strip()}"))
        return found

    cands = (
        _extract(labels_text, 0.96, "label")
        + _extract(title or "", 0.95, "title")
        + _extract(clean_body[:3500], 0.88, "body")
    )
    if not cands:
        return {"payout_usd": 0.0, "payout_confidence": 0.0, "source_evidence": "none_detected", "source_platform": platform}
    cands.sort(key=lambda item: (item[1], item[0]), reverse=True)
    payout_usd, conf, evidence = cands[0]
    if platform in ("algora", "issuehunt"):
        conf = min(0.98, round(conf + 0.02, 2))
    return {"payout_usd": payout_usd, "payout_confidence": round(conf, 2), "source_evidence": evidence, "source_platform": platform}


def score_bounty_ev(
    *,
    title: str,
    issue_body: str = "",
    labels: list[str] | None = None,
    language: str = "python",
    competition_count: int = 0,
    explicit_payout_usd: float = 0.0,
) -> dict[str, Any]:
    parsed = parse_bounty_usd(title, issue_body, labels)
    payout_usd = float(explicit_payout_usd) if float(explicit_payout_usd) > 0 else float(parsed["payout_usd"])
    low_labels = [str(lb).lower() for lb in (labels or [])]
    lang = str(language or "unknown").lower()
    comp = max(0, int(competition_count))
    combined = f"{title} {issue_body} {' '.join(low_labels)}".lower()

    hours = 4.0
    if any(k in low_labels for k in ("good first issue", "documentation", "docs", "chore")):
        hours -= 1.5
    if any(k in combined for k in ("bug", "fix", "regression", "crash", "bom", "validation")):
        hours += 0.5
    if any(k in combined for k in ("refactor", "architecture", "migration", "concurrency", "backpressure")):
        hours += 3.5
    if any(k in combined for k in ("security", "ssrf", "auth", "crypto", "sqlite_busy", "race")):
        hours += 1.5
    if lang in ("rust", "scala", "c++", "cpp"):
        hours += 2.0
    elif lang in ("python", "typescript", "javascript", "go"):
        hours -= 0.5

    mentioned_files = sorted(set(_FILE_PATH_RE.findall(issue_body or "")))
    mentioned_symbols = sorted(set(_SYMBOL_RE.findall(issue_body or "")))
    if len(mentioned_files) >= 3:
        hours += 1.5
    elif len(mentioned_files) == 1:
        hours -= 0.5
    if payout_usd >= 2000:
        hours += 2.0
    elif payout_usd >= 1000:
        hours += 0.5
    est_hours = round(max(1.5, min(48.0, hours)), 2)

    win_prob = 0.58
    if mentioned_files:
        win_prob += 0.09
    if any(k in combined for k in ("reproduction", "acceptance criteria", "expected behavior", "steps to reproduce")):
        win_prob += 0.08
    if parsed["source_platform"] in ("algora", "issuehunt"):
        win_prob += 0.05
    if any(k in low_labels for k in ("good first issue", "bug", "validation")):
        win_prob += 0.05
    if lang in ("python", "typescript", "go"):
        win_prob += 0.04
    elif lang in ("scala", "rust"):
        win_prob -= 0.08
    win_prob -= min(0.28, comp * 0.045)
    if len((issue_body or "").strip()) < 60:
        win_prob -= 0.14
    if "draft pr" in combined or "working on this" in combined or "/attempt" in combined:
        win_prob -= 0.12

    win_probability = round(max(0.08, min(0.92, win_prob)), 3)
    ev_per_hr = round((payout_usd * win_probability) / est_hours, 2) if payout_usd > 0 else 0.0
    if ev_per_hr >= 120.0:
        tier = "STRIKE_NOW"
    elif ev_per_hr >= 60.0:
        tier = "HIGH_PRIORITY"
    elif ev_per_hr >= 25.0:
        tier = "EVALUATE"
    else:
        tier = "PASS"

    return {
        "payout_usd": round(payout_usd, 2),
        "payout_confidence": parsed["payout_confidence"],
        "source_platform": parsed["source_platform"],
        "source_evidence": parsed["source_evidence"],
        "win_probability": win_probability,
        "estimated_hours": est_hours,
        "ev_usd_per_hour": ev_per_hr,
        "priority_tier": tier,
        "mentioned_files": mentioned_files,
        "mentioned_symbols": mentioned_symbols[:20],
    }


def _check_safe_diff_path(raw_path: str) -> tuple[bool, str, str]:
    path = raw_path.strip().split("\t", 1)[0].strip()
    if path == "/dev/null":
        return True, "/dev/null", ""
    rel = path[2:] if (path.startswith("a/") or path.startswith("b/")) else path
    if not rel:
        return False, rel, "Empty file path in diff header"
    if "\x00" in rel or rel.startswith("/") or rel.startswith("\\"):
        return False, rel, f"Forbidden absolute or NUL path: {rel}"
    parts = rel.replace("\\", "/").split("/")
    if any(p == ".." for p in parts):
        return False, rel, f"Path traversal blocked: {rel}"
    if parts[0] == ".git" or rel.endswith(".env") or "/.env" in rel:
        return False, rel, f"Forbidden sensitive file target: {rel}"
    return True, rel, ""


def verify_unified_diff(diff_text: str) -> dict[str, Any]:
    text = (diff_text or "").replace("\r\n", "\n")
    if not text.strip():
        return {"ok": False, "valid_diff": False, "errors": ["empty diff_text"], "files_touched": []}

    lines = text.split("\n")
    files: list[str] = []
    errors: list[str] = []
    security_hits: list[str] = []
    hunk_count = 0
    idx = 0

    while idx < len(lines):
        ln = lines[idx]
        if ln.startswith("--- ") or ln.startswith("+++ "):
            ok_path, rel, err = _check_safe_diff_path(ln[4:])
            if not ok_path:
                errors.append(err)
            elif ln.startswith("+++ ") and rel != "/dev/null" and rel not in files:
                files.append(rel)
        elif ln.startswith("@@ "):
            m = _HUNK_HEADER_RE.match(ln)
            if not m:
                errors.append(f"Malformed hunk header at line {idx + 1}: {ln}")
            else:
                hunk_count += 1
                exp_old = int(m.group(2) if m.group(2) is not None else "1")
                exp_new = int(m.group(4) if m.group(4) is not None else "1")
                obs_old = 0
                obs_new = 0
                idx += 1
                while idx < len(lines) and not lines[idx].startswith(("@@ ", "diff --git ", "--- ", "+++ ")):
                    hl = lines[idx]
                    if hl.startswith("+"):
                        obs_new += 1
                        added_body = hl[1:]
                        for label, pat in _SECRET_PATTERNS:
                            if pat.search(added_body):
                                security_hits.append(f"secret:{label}")
                        for label, pat in _DANGEROUS_CODE_PATTERNS:
                            if pat.search(added_body):
                                security_hits.append(f"danger:{label}")
                    elif hl.startswith("-"):
                        obs_old += 1
                    elif hl.startswith(" ") or hl == r"\ No newline at end of file":
                        if hl.startswith(" "):
                            obs_old += 1
                            obs_new += 1
                    elif hl == "" and idx == len(lines) - 1:
                        break
                    else:
                        errors.append(f"Invalid hunk line prefix at line {idx + 1}: {hl[:32]}")
                    idx += 1
                if obs_old != exp_old or obs_new != exp_new:
                    errors.append(f"Hunk line-count mismatch: expected (-{exp_old},+{exp_new}) got (-{obs_old},+{obs_new})")
                continue
        idx += 1

    if hunk_count == 0:
        errors.append("No unified diff hunks found")
    if security_hits:
        errors.append(f"Blocked unsafe additions: {', '.join(sorted(set(security_hits)))}")

    passed = len(errors) == 0
    return {
        "ok": passed,
        "valid_diff": passed,
        "hunk_count": hunk_count,
        "files_touched": files,
        "security_hits": sorted(set(security_hits)),
        "errors": errors,
        "diff_sha256": hashlib.sha256(text.strip().encode("utf-8")).hexdigest(),
    }


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    action = str(req.get("action") or "score_bounty").strip().lower()
    if action == "verify_diff":
        res = verify_unified_diff(str(req.get("diff_text") or ""))
        out = {"action": action, **res}
        out["receipt_sha256"] = _sha256_canonical(out)
        return out

    title = str(req.get("title") or "").strip()
    if not title:
        out = {"ok": False, "action": action, "error": "MISSING_TITLE"}
        out["receipt_sha256"] = _sha256_canonical(out)
        return out
    scored = score_bounty_ev(
        title=title,
        issue_body=str(req.get("issue_body") or ""),
        labels=req.get("labels") if isinstance(req.get("labels"), list) else [],
        language=str(req.get("language") or "python"),
        competition_count=int(req.get("competition_count", 0)),
        explicit_payout_usd=float(req.get("payout_usd", 0.0)),
    )
    out = {"ok": True, "action": action, **scored}
    out["receipt_sha256"] = _sha256_canonical(out)
    return out
