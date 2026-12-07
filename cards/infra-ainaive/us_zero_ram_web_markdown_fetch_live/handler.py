"""Stateless Causal Hand: SSRF-Hardened US-Direct Zero-RAM Web-to-Markdown Fetcher."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Callable

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp", ".localdomain")
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_USER_AGENT = "CausalBazaar-ZeroRAMWebFetch/1.1 (+https://github.com/pjrpjr/causal-bazaar-cards)"
_MAX_RAW_BYTES = 1_500_000
_MAX_REDIRECTS = 4
_MAX_OUTPUT_CHARS = 32_000
_ALLOWED_KEYS = frozenset(
    {
        "url",
        "max_chars",
        "timeout",
        "_max_price_micros",
        "_run_id",
        "_trace_id",
        "_idem_key",
        "_card_id",
        "_hand_id",
        "_buyer_id",
        "_caller_id",
    }
)


def validate_public_url(
    raw_url: str,
    *,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
) -> tuple[str, str, list[str]]:
    cand = str(raw_url or "").strip()
    if not cand or len(cand) > 2048:
        raise ValueError("URL must be a non-empty string <= 2048 chars")
    parsed = urllib.parse.urlsplit(cand)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"Disallowed URL scheme: {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"Disallowed URL port: {port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or not _HOST_RE.match(host) or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Disallowed target hostname: {host!r}")
    try:
        ipaddress.ip_address(host)
        raise ValueError("Direct IP literals are rejected for SSRF protection")
    except ValueError as exc:
        if "rejected for SSRF" in str(exc):
            raise

    resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = resolver(host, port or (443 if scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"No public IP records found for {host}")

    global_ips: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            not ip_obj.is_global
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
        ):
            raise ValueError(f"Non-public resolved IP blocked for SSRF protection: {ip_str}")
        if ip_str not in global_ips:
            global_ips.append(ip_str)

    normalized = urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return normalized, host, global_ips[:8]


class _MarkdownExtractor(HTMLParser):
    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template", "object", "embed"})
    _HEADING_TAGS = {"h1": "# ", "h2": "## ", "h3": "### ", "h4": "#### ", "h5": "##### ", "h6": "###### "}

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._in_code = False
        self._link_href: str | None = None
        self._link_text: list[str] = []
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.chunks: list[str] = []
        self.links: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
        elif t == "meta" and attr_map.get("name", "").lower() == "description" and not self.meta_description:
            self.meta_description = attr_map.get("content", "").strip()[:500]
        elif t in self._HEADING_TAGS:
            self.chunks.append(f"\n\n{self._HEADING_TAGS[t]}")
        elif t in ("p", "div", "section", "article", "tr"):
            self.chunks.append("\n\n")
        elif t == "br":
            self.chunks.append("\n")
        elif t == "li":
            self.chunks.append("\n- ")
        elif t == "blockquote":
            self.chunks.append("\n> ")
        elif t == "pre":
            self._in_pre = True
            self.chunks.append("\n```\n")
        elif t == "code" and not self._in_pre:
            self._in_code = True
            self.chunks.append("`")
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "mailto:", "#")):
                self._link_href = urllib.parse.urljoin(self.base_url, href)
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
        elif t in self._HEADING_TAGS or t in ("p", "blockquote"):
            self.chunks.append("\n")
        elif t == "pre":
            self._in_pre = False
            self.chunks.append("\n```\n")
        elif t == "code" and self._in_code:
            self._in_code = False
            self.chunks.append("`")
        elif t == "a" and self._link_href is not None:
            label = " ".join("".join(self._link_text).split()).strip()
            href = self._link_href
            if label:
                self.chunks.append(f"[{label}]({href})")
                if len(self.links) < 20:
                    self.links.append({"text": label[:120], "url": href[:500]})
            self._link_href = None
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._link_href is not None:
            self._link_text.append(data)
            return
        if self._in_pre:
            self.chunks.append(data)
        else:
            cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
            if cleaned:
                self.chunks.append(cleaned)

    def render(self) -> tuple[str, str]:
        title = " ".join("".join(self.title_parts).split()).strip()
        raw_md = html.unescape("".join(self.chunks))
        collapsed: list[str] = []
        blank_run = 0
        for ln in (line.rstrip() for line in raw_md.splitlines()):
            if not ln.strip():
                blank_run += 1
                if blank_run <= 1:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(ln)
        return title, "\n".join(collapsed).strip()


def html_to_markdown(raw_html: str, base_url: str) -> dict[str, Any]:
    parser = _MarkdownExtractor(base_url)
    parser.feed(raw_html)
    parser.close()
    title, md = parser.render()
    return {
        "title": title[:300],
        "meta_description": parser.meta_description,
        "markdown": md,
        "links_sample": parser.links[:15],
    }


def _safe_http_fetch(
    url: str,
    *,
    timeout: int = 12,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
) -> dict[str, Any]:
    hop_count = 0
    current_url = url
    visited_ips: list[str] = []

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    t0 = time.monotonic()

    while True:
        norm_url, _host, ips = validate_public_url(current_url, dns_resolver=dns_resolver)
        visited_ips = ips
        req = urllib.request.Request(
            norm_url,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(_MAX_RAW_BYTES + 1)
                truncated = len(raw) > _MAX_RAW_BYTES
                if truncated:
                    raw = raw[:_MAX_RAW_BYTES]
                return {
                    "status": int(resp.status),
                    "final_url": norm_url,
                    "content_type": str(resp.headers.get("Content-Type") or ""),
                    "raw_bytes": raw,
                    "raw_truncated": truncated,
                    "redirects": hop_count,
                    "resolved_ips": visited_ips,
                    "fetch_ms": int((time.monotonic() - t0) * 1000),
                }
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    raise ValueError(f"Redirect {exc.code} missing Location") from exc
                hop_count += 1
                if hop_count > _MAX_REDIRECTS:
                    raise ValueError(f"Too many redirects (> {_MAX_REDIRECTS})") from exc
                current_url = urllib.parse.urljoin(norm_url, loc)
                continue
            raw_err = exc.read(65_536)
            return {
                "status": int(exc.code),
                "final_url": norm_url,
                "content_type": str(exc.headers.get("Content-Type") or ""),
                "raw_bytes": raw_err,
                "raw_truncated": False,
                "redirects": hop_count,
                "resolved_ips": visited_ips,
                "fetch_ms": int((time.monotonic() - t0) * 1000),
            }


def fetch_zero_ram_markdown(
    url: str,
    *,
    max_chars: int = 12_000,
    timeout: int = 12,
    dns_resolver: Callable[[str, int], list[Any]] | None = None,
    fetcher: Callable[[str, int], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    bounded_chars = max(500, min(int(max_chars), _MAX_OUTPUT_CHARS))
    bounded_timeout = max(3, min(int(timeout), 25))
    norm_url, host, ips = validate_public_url(url, dns_resolver=dns_resolver)
    fetched = fetcher(norm_url, bounded_timeout) if fetcher else _safe_http_fetch(norm_url, timeout=bounded_timeout, dns_resolver=dns_resolver)

    raw_bytes = fetched.get("raw_bytes") or b""
    if isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8", errors="replace")
    content_type = str(fetched.get("content_type") or "")
    final_url = str(fetched.get("final_url") or norm_url)
    text = raw_bytes.decode("utf-8", errors="replace")

    lower_ct = content_type.lower()
    if "application/json" in lower_ct:
        try:
            pretty = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except Exception:
            pretty = text
        extracted = {"title": host, "meta_description": "", "markdown": f"```json\n{pretty[:bounded_chars]}\n```", "links_sample": []}
        fmt = "json"
    elif "text/plain" in lower_ct or "text/markdown" in lower_ct:
        extracted = {"title": host, "meta_description": "", "markdown": text.strip()[:bounded_chars], "links_sample": []}
        fmt = "text"
    else:
        extracted = html_to_markdown(text, final_url)
        extracted["markdown"] = extracted["markdown"][:bounded_chars]
        fmt = "html_to_markdown"

    md_text = extracted["markdown"]
    receipt: dict[str, Any] = {
        "schema_version": "us_zero_ram_fetch.v1",
        "ok": 200 <= int(fetched.get("status") or 0) < 400,
        "http_status": int(fetched.get("status") or 0),
        "requested_url": norm_url,
        "final_url": final_url,
        "host": host,
        "resolved_ips": fetched.get("resolved_ips") or ips,
        "redirects": int(fetched.get("redirects") or 0),
        "format": fmt,
        "title": extracted["title"],
        "meta_description": extracted["meta_description"],
        "markdown": md_text,
        "markdown_chars": len(md_text),
        "word_count": len(md_text.split()),
        "links_sample": extracted["links_sample"],
        "fetch_ms": int(fetched.get("fetch_ms") or 0),
        "browser_ram_mb": 0,
        "raw_body_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "markdown_sha256": hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
        "fetched_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    receipt["capture_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return receipt


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    unknown = [k for k in req.keys() if k not in _ALLOWED_KEYS]
    if unknown:
        return {"ok": False, "outcome": "fail", "error": "UNKNOWN_INPUT_KEYS", "detail": f"Unsupported keys: {unknown}"}
    url = str(req.get("url") or "").strip()
    if not url:
        return {"ok": False, "outcome": "fail", "error": "MISSING_URL", "detail": "Provide a public http(s):// URL"}
    try:
        out = fetch_zero_ram_markdown(
            url,
            max_chars=int(req.get("max_chars", 12_000)),
            timeout=int(req.get("timeout", 12)),
        )
        out["transport"] = "bazaar_hand_runner_us_direct"
        return out
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "VALIDATION_OR_SSRF_REJECTED", "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "FETCH_FAILED", "detail": str(exc)[:300]}
