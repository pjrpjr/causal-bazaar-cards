"""L2 Sovereign Organ Hand: Audit-Anything Polymorphic Deterministic Auditor."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

VULNERABLE_THRESHOLDS: dict[str, tuple[str, str, str, str]] = {
    "log4j": ("2.17.1", "critical", "CVE-2021-44228", "Log4Shell JNDI remote code execution"),
    "lodash": ("4.17.21", "high", "CVE-2021-23337", "Prototype pollution & command injection"),
    "pyyaml": ("5.4.0", "critical", "CVE-2020-14343", "Arbitrary code execution via FullLoader"),
    "urllib3": ("1.26.18", "high", "CVE-2023-45803", "Body/header exposure across redirects"),
    "cryptography": ("41.0.0", "high", "CVE-2023-38325", "X.509 certificate chain verification flaw"),
    "django": ("4.2.0", "high", "CVE-2023-36053", "Unsupported series / ReDoS advisories"),
    "express": ("4.19.2", "medium", "CVE-2024-29041", "Open redirect in response.location"),
    "axios": ("1.6.0", "high", "CVE-2023-45857", "Cross-site XSRF-TOKEN exposure"),
    "requests": ("2.31.0", "medium", "CVE-2023-32681", "Proxy-Authorization leak across redirects"),
    "jinja2": ("3.1.3", "medium", "CVE-2024-22195", "XSS via xmlattr filter key injection"),
}

_COPYLEFT_RE = re.compile(r"\b(?:AGPL|GPL-?[23](?:\.0)?(?:-only|-or-later)?)\b", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+|\n+")
_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|does\s+not|will\s+not|shall\s+not|never|zero|no\s+data\s+resale|"
    r"neither\s+sell|not\s+sell|not\s+use\b[^.]{0,50}\btrain|prohibit(?:ed|s)?\s+from|without\s+using)\b",
    re.IGNORECASE,
)
_POISON_RULES: tuple[tuple[str, str, re.Pattern[str], bool], ...] = (
    (
        "TOS_AI_TRAINING_LICENSE",
        "critical",
        re.compile(
            r"(?:(?:perpetual|irrevocable|worldwide|sublicensable)[^.\n]{0,160}(?:train(?:ing)?|ai\s+model|machine\s+learning)"
            r"|use\s+(?:your|customer)\s+(?:content|data|prompts?)[^.\n]{0,100}(?:train(?:ing)?|improve)\s+(?:ai|ml|models?))",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "TOS_DATA_RESALE_BROKER",
        "high",
        re.compile(r"\b(?:sell|monetize|broker|rent)\s+(?:your\s+)?(?:personal\s+data|customer\s+data|usage\s+data)\b", re.IGNORECASE),
        True,
    ),
    (
        "TOS_FORCED_ARBITRATION_WAIVER",
        "medium",
        re.compile(r"\b(?:binding\s+arbitration|class\s+action\s+waiver|waive\s+any\s+right\s+to\s+(?:a\s+)?jury\s+trial)\b", re.IGNORECASE),
        False,
    ),
)
_WEAK_PASSWORDS = frozenset({"changeme", "password", "password123", "admin", "admin123", "secret", "123456", "default"})
_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", "critical", re.compile(r"\b(?:gh" + r"p|gh" + r"o|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GOOGLE_API_KEY", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("PRIVATE_KEY_PEM", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?" + r"PRIVATE KEY-----")),
)
_SEVERITY_WEIGHT = {"critical": 35, "high": 20, "medium": 10, "low": 4}


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _ver_tuple(raw: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", raw or "")]
    return tuple(nums[:4]) if nums else (0,)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def audit_sbom_license(content: str, fmt: str = "requirements.txt") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    deps: list[tuple[str, str, str]] = []  # (name, version, license)
    low_fmt = fmt.strip().lower()
    if low_fmt in ("package.json", "cyclonedx", "spdx") or content.lstrip().startswith("{"):
        data = json.loads(content)
        for sec in ("dependencies", "devDependencies"):
            block = data.get(sec)
            if isinstance(block, dict):
                for pkg, ver in block.items():
                    deps.append((str(pkg).lower(), str(ver).lstrip("^~>=< "), str(data.get("license") or "")))
        for comp in data.get("components") or data.get("packages") or []:
            if isinstance(comp, dict):
                deps.append((str(comp.get("name") or "").lower(), str(comp.get("version") or comp.get("versionInfo") or ""), str(comp.get("licenseDeclared") or "")))
    else:
        for line in content.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(==|>=|~=)?\s*([A-Za-z0-9_.\-*]+)?", clean)
            if m:
                deps.append((m.group(1).lower(), m.group(3) or "", ""))

    for name, ver, lic in deps:
        if name in VULNERABLE_THRESHOLDS:
            fixed_min, sev, cve, desc = VULNERABLE_THRESHOLDS[name]
            if not ver or ver == "*" or _ver_tuple(ver) < _ver_tuple(fixed_min):
                findings.append({"id": cve, "severity": sev, "package": name, "version": ver or "unpinned", "fixed_min": fixed_min, "detail": desc})
        if lic and _COPYLEFT_RE.search(lic):
            findings.append({"id": "COPYLEFT_LICENSE_CONFLICT", "severity": "high", "package": name, "license": lic, "detail": f"Copyleft license {lic} detected"})
    return findings


def audit_privacy_tos(content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, clause in enumerate(_CLAUSE_SPLIT_RE.split(content or ""), 1):
        c = clause.strip()
        if not c:
            continue
        for rule_id, sev, pat, negate_sensitive in _POISON_RULES:
            if pat.search(c):
                if negate_sensitive and _NEGATION_RE.search(c):
                    continue
                findings.append({"id": rule_id, "severity": sev, "clause_index": idx, "excerpt": c[:160]})
    return findings


def audit_secret_scan(content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate((content or "").splitlines(), 1):
        low = line.lower()
        if any(p in low for p in ("example", "placeholder", "redacted", "dummy")):
            continue
        for rule_id, sev, pat in _SECRET_RULES:
            for m in pat.finditer(line):
                token = m.group(0)
                findings.append(
                    {
                        "id": rule_id,
                        "severity": sev,
                        "line": line_no,
                        "sha256_prefix_12": hashlib.sha256(token.encode("utf-8")).hexdigest()[:12],
                        "entropy": round(_shannon_entropy(token), 2),
                        "redacted_preview": f"{token[:4]}...***",
                    }
                )
    return findings


def audit_compliance_config(content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    low = (content or "").lower()
    if "privileged: true" in low or "privileged=true" in low:
        findings.append({"id": "CFG_PRIVILEGED_CONTAINER", "severity": "critical", "detail": "Privileged container flag enabled"})
    if "debug=true" in low or '"debug": true' in low:
        findings.append({"id": "CFG_DEBUG_ENABLED", "severity": "medium", "detail": "Debug mode enabled in config"})
    for weak in _WEAK_PASSWORDS:
        if re.search(rf"(?:password|secret|admin_pass)\s*[:=]\s*['\"]?{re.escape(weak)}['\"]?\b", low):
            findings.append({"id": "CFG_WEAK_DEFAULT_CREDENTIAL", "severity": "critical", "detail": "Weak default credential pattern"})
            break
    if "0.0.0.0" in low and "tls" not in low:
        findings.append({"id": "CFG_WILDCARD_BIND_NO_TLS", "severity": "high", "detail": "0.0.0.0 bind without explicit TLS settings"})
    return findings


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    domain = str(req.get("domain") or "sbom_license").strip().lower()
    content = str(req.get("content") or "")
    if not content.strip():
        out = {"ok": False, "domain": domain, "findings_count": 0, "risk_score": 0, "error": "EMPTY_CONTENT"}
        out["dossier_sha256"] = _sha256_canonical(out)
        return out

    try:
        if domain == "sbom_license":
            findings = audit_sbom_license(content, fmt=str(req.get("format") or "requirements.txt"))
        elif domain == "privacy_tos":
            findings = audit_privacy_tos(content)
        elif domain == "secret_scan":
            findings = audit_secret_scan(content)
        elif domain == "compliance_config":
            findings = audit_compliance_config(content)
        else:
            return {"ok": False, "domain": domain, "findings_count": 0, "risk_score": 0, "error": f"UNSUPPORTED_DOMAIN:{domain}"}
    except Exception as exc:
        return {"ok": False, "domain": domain, "findings_count": 0, "risk_score": 0, "error": "PARSE_ERROR", "detail": str(exc)}

    risk = min(100, sum(_SEVERITY_WEIGHT.get(f.get("severity", "low"), 5) for f in findings))
    out = {
        "ok": True,
        "domain": domain,
        "findings_count": len(findings),
        "risk_score": risk,
        "passed_clean": len(findings) == 0,
        "findings": findings,
    }
    out["dossier_sha256"] = _sha256_canonical(out)
    return out
