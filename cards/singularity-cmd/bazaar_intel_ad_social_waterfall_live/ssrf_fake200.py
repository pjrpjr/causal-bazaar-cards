"""Zero-dependency SSRF guard, anti-fake-200 detector, PII scrubber, and canonical hashing."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html as html_lib
import ipaddress
import json
import re
import socket
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

USER_AGENT = "BazaarIntelPredator/1.0 (+https://bazaar.fastmesh.dev; zero-spam-public-intel)"
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 768 * 1024
DEFAULT_TIMEOUT_S = 6.5

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_PORTS = frozenset({None, 80, 443})
_FORBIDDEN_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "metadata.aws.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_FORBIDDEN_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".intranet",
    ".corp",
    ".lan",
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_CLOUD_METADATA_V6 = ipaddress.ip_network("fd00:ec2::/32")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SECRET_RE = re.compile(
    r"(?:sk2_[A-Za-z0-9_-]{12,}|apify_api_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{12,}|Bearer\s+[A-Za-z0-9._~+/=:-]{8,})",
    re.I,
)

_FAKE_200_TEXT_PATTERNS = (
    (re.compile(r"attention required!\s*\|\s*cloudflare", re.I), "cloudflare_block"),
    (re.compile(r"just a moment\.\.\.|checking your browser before accessing", re.I), "js_challenge"),
    (re.compile(r"enable javascript and cookies to continue", re.I), "cookie_js_wall"),
    (re.compile(r"please verify you are a human|complete the captcha|g-recaptcha|hcaptcha|cf-turnstile", re.I), "captcha_wall"),
    (re.compile(r"access denied|request blocked|you have been blocked", re.I), "access_denied"),
    (re.compile(r"api rate limit exceeded|too many requests|rate limit reached", re.I), "soft_rate_limit"),
    (re.compile(r"sign in to continue|log in to view this page|authentication required", re.I), "login_wall"),
    (re.compile(r"<title[^>]*>[^<]*(?:404\s+not\s+found|403\s+forbidden|502\s+bad\s+gateway|503\s+service)", re.I), "soft_http_error_title"),
)


class SSRFBlockedError(ValueError):
    """Raised when a URL fails strict SSRF protection checks."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str | bytes) -> str:
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def scrub_secrets(text: str, max_len: int = 400) -> str:
    return _SECRET_RE.sub("[REDACTED]", str(text or ""))[:max_len]


def scrub_pii_text(text: str, max_len: int = 360) -> str:
    """Strip HTML tags and redact email addresses and tokens for zero-PII/zero-spam hygiene."""
    if not text:
        return ""
    plain = html_lib.unescape(_HTML_TAG_RE.sub(" ", str(text)))
    plain = _EMAIL_RE.sub("[redacted-email]", plain)
    plain = _SECRET_RE.sub("[REDACTED]", plain)
    plain = re.sub(r"\s+", " ", plain).strip()
    if len(plain) > max_len:
        plain = plain[: max_len - 3].rstrip() + "..."
    return plain


def is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_public_ip(ip_obj.ipv4_mapped)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _CLOUD_METADATA_V6:
        return False
    return True


def _try_parse_ip_literal(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    cleaned = host.strip().strip("[]")
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", cleaned, re.I):
        try:
            packed = socket.inet_aton(cleaned)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def validate_public_url(
    raw_url: str,
    *,
    resolve_dns: bool = False,
    dns_resolver: Optional[Callable[[str, int], List[str]]] = None,
) -> Dict[str, Any]:
    """Strictly validate a URL against SSRF vectors before outbound calls or caching."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SSRFBlockedError("URL must be a non-empty string")
    url = raw_url.strip()
    if any(ch in url for ch in ("\r", "\n", "\x00", " ")):
        raise SSRFBlockedError("URL contains forbidden whitespace or control characters")

    parsed = urllib_parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Blocked non-HTTP(S) URL scheme: {scheme or 'missing'}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Blocked URL containing embedded userinfo credentials")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL missing hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port: {exc}") from exc
    if port not in _ALLOWED_PORTS:
        raise SSRFBlockedError(f"Blocked non-standard port: {port}")

    if hostname in _FORBIDDEN_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _FORBIDDEN_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal or metadata hostname: {hostname}")

    ip_lit = _try_parse_ip_literal(hostname)
    resolved_ips: List[str] = []
    if ip_lit is not None:
        if not is_public_ip(ip_lit):
            raise SSRFBlockedError(f"Blocked non-public IP address: {ip_lit}")
        resolved_ips.append(str(ip_lit))
    else:
        if "." not in hostname:
            raise SSRFBlockedError(f"Blocked unqualified single-label hostname: {hostname}")
        if resolve_dns:
            effective_port = port or (443 if scheme == "https" else 80)
            ips: List[str] = []
            if dns_resolver is not None:
                ips = list(dns_resolver(hostname, effective_port))
            else:
                try:
                    infos = socket.getaddrinfo(hostname, effective_port, type=socket.SOCK_STREAM)
                    ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
                except OSError:
                    ips = []
            for ip_str in ips:
                ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
                if not is_public_ip(ip_obj):
                    raise SSRFBlockedError(f"Blocked hostname {hostname} resolving to non-public IP {ip_obj}")
            resolved_ips = ips

    normalized_url = urllib_parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    return {
        "url": normalized_url,
        "scheme": scheme,
        "hostname": hostname,
        "port": port or (443 if scheme == "https" else 80),
        "resolved_ips": resolved_ips,
    }


def detect_fake_200(
    *,
    status_code: int,
    body: str,
    content_type: str = "",
    parsed_json: Optional[Any] = None,
    min_body_len: int = 24,
) -> Dict[str, Any]:
    """Detect HTTP 200 responses that are actually soft-blocks, TikTok 40101, empty shells, or error JSON."""
    if int(status_code) != 200:
        return {
            "is_fake_200": False,
            "is_valid_content": False,
            "reason": f"http_status_{status_code}",
            "markers": [],
        }

    stripped = (body or "").strip()
    if len(stripped) < min_body_len:
        return {
            "is_fake_200": True,
            "is_valid_content": False,
            "reason": "empty_or_truncated_200_body",
            "markers": ["empty_200"],
        }

    markers: List[str] = []
    if parsed_json is not None or "json" in content_type.lower():
        data = parsed_json
        if data is None:
            try:
                data = json.loads(stripped)
            except ValueError:
                return {
                    "is_fake_200": True,
                    "is_valid_content": False,
                    "reason": "malformed_json_200",
                    "markers": ["invalid_json_200"],
                }
        if isinstance(data, dict):
            if data.get("ok") is False or data.get("success") is False:
                markers.append("json_ok_false")
            if data.get("error") or data.get("errors"):
                markers.append("json_error_field")
            # Catch TikTok / ad-API style soft error envelopes: {"code": 40101, "msg": "no permission"}
            code_val = data.get("code")
            if isinstance(code_val, int) and code_val >= 40000:
                markers.append(f"json_api_code_{code_val}")
            msg = str(data.get("message") or data.get("msg") or "").lower()
            if any(tok in msg for tok in ("rate limit", "unauthorized", "forbidden", "invalid key", "no permission")):
                markers.append("json_soft_error_message")
            if not data:
                markers.append("empty_json_object")
        elif isinstance(data, list) and not data:
            markers.append("empty_json_array")
        if markers:
            return {
                "is_fake_200": True,
                "is_valid_content": False,
                "reason": markers[0],
                "markers": markers,
            }
        return {
            "is_fake_200": False,
            "is_valid_content": True,
            "reason": "verified_json_200",
            "markers": [],
        }

    sample = stripped[:16000]
    for pat, label in _FAKE_200_TEXT_PATTERNS:
        if pat.search(sample):
            markers.append(label)

    visible_text = scrub_pii_text(sample, max_len=2000)
    if len(visible_text) < 20 and "<html" in sample.lower():
        markers.append("empty_html_shell")

    if markers:
        return {
            "is_fake_200": True,
            "is_valid_content": False,
            "reason": markers[0],
            "markers": markers,
        }

    return {
        "is_fake_200": False,
        "is_valid_content": True,
        "reason": "verified_http_200",
        "markers": [],
    }


class _SSRFGuardedRedirectHandler(urllib_request.HTTPRedirectHandler):
    def __init__(self, resolve_dns: bool = True, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._resolve_dns = resolve_dns
        self._max_redirects = max_redirects
        self._redirect_count = 0

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise SSRFBlockedError(f"Exceeded max redirects ({self._max_redirects})")
        validate_public_url(newurl, resolve_dns=self._resolve_dns)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_http_get(
    url: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    headers: Optional[Dict[str, str]] = None,
    allow_live_network: bool = True,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Dict[str, Any]:
    """SSRF-guarded HTTP GET bypassing local dead proxies via ProxyHandler({})."""
    url_info = validate_public_url(url, resolve_dns=allow_live_network)
    if not allow_live_network:
        return {
            "ok": False,
            "offline": True,
            "url": url_info["url"],
            "final_url": url_info["url"],
            "status_code": 0,
            "headers": {},
            "body": "",
            "latency_ms": 0,
            "resolved_ips": url_info["resolved_ips"],
            "error": "live_network_disabled",
        }

    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/html;q=0.9, */*;q=0.5",
        "Accept-Language": "en-US,en;q=0.8",
    }
    if headers:
        req_headers.update(headers)

    req = urllib_request.Request(url_info["url"], headers=req_headers, method="GET")
    opener = urllib_request.build_opener(
        urllib_request.ProxyHandler({}),
        _SSRFGuardedRedirectHandler(resolve_dns=True, max_redirects=MAX_REDIRECTS),
    )

    started = time.monotonic()
    try:
        with opener.open(req, timeout=float(timeout_s)) as resp:
            status_code = int(getattr(resp, "status", resp.getcode()))
            final_url = str(resp.geturl())
            raw = resp.read(max_bytes)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        latency_ms = int(round((time.monotonic() - started) * 1000.0))
        body_text = raw.decode("utf-8", errors="replace")
        return {
            "ok": 200 <= status_code < 300,
            "offline": False,
            "url": url_info["url"],
            "final_url": final_url,
            "status_code": status_code,
            "headers": resp_headers,
            "body": body_text,
            "latency_ms": latency_ms,
            "resolved_ips": url_info["resolved_ips"],
            "error": "",
        }
    except SSRFBlockedError:
        raise
    except urllib_error.HTTPError as exc:
        latency_ms = int(round((time.monotonic() - started) * 1000.0))
        err_body = ""
        try:
            err_body = exc.read(16384).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return {
            "ok": False,
            "offline": False,
            "url": url_info["url"],
            "final_url": url_info["url"],
            "status_code": int(exc.code),
            "headers": {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])},
            "body": err_body,
            "latency_ms": latency_ms,
            "resolved_ips": url_info["resolved_ips"],
            "error": f"http_error_{exc.code}",
        }
    except Exception as exc:
        latency_ms = int(round((time.monotonic() - started) * 1000.0))
        return {
            "ok": False,
            "offline": True,
            "url": url_info["url"],
            "final_url": url_info["url"],
            "status_code": 0,
            "headers": {},
            "body": "",
            "latency_ms": latency_ms,
            "resolved_ips": url_info["resolved_ips"],
            "error": f"network_error: {type(exc).__name__}",
        }


def inspect_tls_certificate(
    hostname: str,
    *,
    port: int = 443,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    allow_live_network: bool = True,
) -> Dict[str, Any]:
    validate_public_url(f"https://{hostname}", resolve_dns=allow_live_network)
    if not allow_live_network:
        return {
            "checked": False,
            "mode": "offline_deterministic",
            "tls_version": "not_probed_offline",
            "issuer": "",
            "not_after": "",
        }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=min(4.0, float(timeout_s))) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version() or "unknown"
                issuer_parts: List[str] = []
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            issuer_parts.append(str(v))
                san = cert.get("subjectAltName", ())
                return {
                    "checked": True,
                    "mode": "live_tls",
                    "tls_version": tls_version,
                    "issuer": " / ".join(issuer_parts) if issuer_parts else "verified_ca",
                    "not_after": str(cert.get("notAfter") or ""),
                    "san_count": len(san),
                }
    except Exception as exc:
        return {
            "checked": False,
            "mode": "tls_unreachable",
            "tls_version": "unreachable",
            "issuer": "",
            "not_after": "",
            "error": type(exc).__name__,
        }
