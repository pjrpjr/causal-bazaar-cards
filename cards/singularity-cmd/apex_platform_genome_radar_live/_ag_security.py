"""SSRF protection, URL validation, fake-200 detection, and canonical hashing."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import urllib.parse
from datetime import datetime, timezone
from typing import Any


class SSRFBlockedError(ValueError):
    """Raised when a URL targets loopback, private, link-local, metadata, or invalid schemes."""


_BLOCKED_HOST_LITERALS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "ip6-localhost",
    "ip6-loopback",
})

_FAKE_200_PATTERNS = (
    "access denied",
    "just a moment...",
    "enable javascript and cookies to continue",
    "cf-browser-verification",
    "verify you are human",
    "captcha-delivery",
    "attention required! | cloudflare",
    "please verify you are a human",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(obj: Any) -> str:
    return sha256_text(canonical_json(obj))


def _check_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address {ip_obj} for host '{host}'")


def validate_public_https_url(url: str, *, allow_http: bool = False, resolve_dns: bool = False) -> str:
    raw = str(url or "").strip()
    if not raw:
        raise SSRFBlockedError("Empty URL is not allowed")
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise SSRFBlockedError(f"Unsupported scheme '{parsed.scheme}'; only HTTPS public URLs are allowed")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Credentials embedded in URL are forbidden")
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host:
        raise SSRFBlockedError(f"Invalid public hostname '{host}'")
    if host in _BLOCKED_HOST_LITERALS or host.endswith((".local", ".internal", ".localhost")):
        raise SSRFBlockedError(f"Blocked internal hostname '{host}'")

    # Literal IP check (blocks 127.0.0.1, 10.x, 169.254.169.254, 192.168.x, ::1, etc.)
    stripped = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(stripped)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _check_ip_obj(ip_obj, host)
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for '{host}': {exc}") from exc
        if not infos:
            raise SSRFBlockedError(f"DNS returned zero records for '{host}'")
        for info in infos:
            addr = str(info[4][0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            _check_ip_obj(resolved_ip, host)
    return raw


def detect_fake_200(http_status: int, html_text: str) -> tuple[bool, str]:
    """Return (is_fake_or_empty, reason) for retrieved page body."""
    if http_status >= 400 or http_status <= 0:
        return True, f"http_status_{http_status}"
    clean = re.sub(r"<(script|style|svg)[^>]*>.*?</\1>", " ", html_text or "", flags=re.S | re.I)
    clean_text = re.sub(r"<[^>]+>", " ", clean)
    clean_text = re.sub(r"\s+", " ", clean_text).strip()
    if len(clean_text) < 40 and len(html_text or "") < 200:
        return True, "empty_or_trivial_body"
    lowered = (html_text or "")[:12000].lower()
    for pat in _FAKE_200_PATTERNS:
        if pat in lowered and len(clean_text) < 1500:
            return True, f"interstitial_challenge:{pat}"
    return False, ""
