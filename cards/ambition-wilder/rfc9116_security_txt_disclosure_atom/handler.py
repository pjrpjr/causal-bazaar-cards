#!/usr/bin/env python3
"""Stateless Causal Hand: PD-011 RFC 9116 Security Disclosure Router x PGP Verifier x Private CVD Molecule.

Zero external Python dependencies (pure Python 3.12+ stdlib + native `openssl` + optional `gpg`).
Passes `causal-bazaar-cards` AST stdlib audit and runs inside zero-idle-RAM `bazaar-hand-runner`.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import html as html_lib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

SCHEMA_VERSION = "pd011.rfc9116_security_txt_disclosure.v1"
COSIGN_SCHEMA = "sovereign.cosign.v1"
RFC3161_SCHEMA = "rfc3161.tsq.v1"
CARD_ID = "rfc9116_security_txt_disclosure_atom"
HAND_ID = "h_sov_rfc9116_disclosure_v1"
ADAPTER_NAME = "rfc9116_disclosure"
PRIMARY_ROLE = "rfc9116_disclosure_prober"
COUNTERPARTY_ROLE = "cvd_compliance_auditor"

PD003_CARD_ID = "multi_tsa_rfc3161_failover_molecule"
AGENTMAIL_CARD_ID = "agentmail_mailbox_io"
DEFAULT_STORE_URL = "https://store-v2.206.189.67.53.sslip.io"
DEFAULT_PAY_TO = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
LIST_PRICE_MICROS = 12000
CACHE_HIT_PRICE_MICROS = 1200
DEFAULT_ARCHIVE_TTL_SEC = 604800
AGENTMAIL_PRICE_MICROS = 20000

VALID_MODES = frozenset({"discover", "package_draft", "send_private"})
VALID_TSA_MODES = frozenset({"auto", "bazaar_pd003", "direct", "offline"})
ALLOWED_INPUT_KEYS = frozenset(
    {
        "domain",
        "finding_summary",
        "payout_address",
        "mode",
        "include_tsa",
        "tsa_mode",
        "tsa_budget_micros",
        "bypass_cache",
        "force_live",
        "cache_ttl_sec",
        "confirm_send_private",
        "recipient_email",
        "encrypt_with_pgp",
        "allow_send_spend",
        "nonce",
        "expected_payload_sha256",
    }
)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_EVM_ADDR = "0x" + ("0" * 40)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ROLE_SAFE_RE = re.compile(r"[^a-z0-9_-]+")
_OPENPGP_FPR_RE = re.compile(r"^openpgp4fpr:([0-9a-fA-F]{40,64})$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63})\b")
_LINK_RE = re.compile(r"https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_GITHUB_ORG_RE = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))(?:/([A-Za-z0-9._-]+))?", re.IGNORECASE)
_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home",
    ".arpa",
    ".corp",
    ".localdomain",
    ".onion",
    ".invalid",
)
_IGNORED_EMAILS = frozenset(
    {
        "git@github.com",
        "noreply@github.com",
        "support@github.com",
        "example@example.com",
        "user@example.com",
        "security@example.com",
    }
)
_BOUNTY_DOMAINS = (
    "hackerone.com",
    "immunefi.com",
    "bugcrowd.com",
    "intigriti.com",
    "cantina.xyz",
    "code4rena.com",
    "sherlock.xyz",
    "yeswehack.com",
)
_SECURITY_MD_KEYWORDS = ("security", "vulnerability", "disclosure", "bounty", "report", "pgp", "cve", "advisory")
_SOFT_404_MARKERS = ("<!doctype html", "<html", "<head", "cf-browser-verification", "just a moment", "verify you are human")
_PGP_ALGS = {
    1: "RSA",
    2: "RSA-Encrypt-Only",
    3: "RSA-Sign-Only",
    16: "Elgamal",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    22: "EdDSA",
    27: "Ed25519",
    28: "Ed448",
}
_DIRECT_TSA_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("digicert.com", "http://timestamp.digicert.com"),
    ("sectigo.com", "https://timestamp.sectigo.com"),
    ("freetsa.org", "https://freetsa.org/tsr"),
)
_USER_AGENT = "CausalBazaar-PD011-RFC9116-Disclosure/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"
_MAX_FETCH_BYTES = 262_144

DnsResolverFn = Callable[[str, int], list[Any]]
HttpGetFn = Callable[[str, float], tuple[int, str, str, str]]
HttpPostFn = Callable[[str, bytes, float], tuple[int, bytes]]
BazaarCallerFn = Callable[[str, dict[str, Any], int, str], dict[str, Any]]


class ValidationFailure(ValueError):
    """Fail-closed validation or external verification rejection ($0 buyer charge)."""

    def __init__(self, code: str, detail: str, extra: Optional[dict[str, Any]] = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.extra = extra or {}


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON + OpenSSL Ed25519 Co-Sign & RFC 3161 Primitives
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sanitize_role(role: str) -> str:
    slug = _ROLE_SAFE_RE.sub("_", role.strip().lower()).strip("_")
    if not slug:
        raise ValueError("Signer role must contain alphanumeric chars")
    return slug


def _ensure_named_ed25519_keypair(key_dir: Path, role: str) -> tuple[Path, Path, str]:
    role_slug = _sanitize_role(role)
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / f"{role_slug}_ed25519.key.pem"
    pub = key_dir / f"{role_slug}_ed25519.pub.pem"
    if not priv.is_file() or not pub.is_file():
        lock_path = key_dir / f".{role_slug}.keygen.lock"
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                if not priv.is_file() or not pub.is_file():
                    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
                    os.chmod(priv, 0o600)
                    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return priv, pub, sha256_hex(pub.read_bytes())[:16]


def _sign_bytes_ed25519(data: bytes, priv_key_path: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="pd011_sign_") as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(data)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_key_path), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_p.read_bytes()).decode("ascii")


def _verify_bytes_ed25519(data: bytes, sig_b64: str, pub_key_pem: str) -> tuple[bool, str]:
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False, "invalid_signature_base64"
    with tempfile.TemporaryDirectory(prefix="pd011_vrfy_") as td:
        pub_p = Path(td) / "pub.pem"
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        pub_p.write_bytes(pub_key_pem.encode("utf-8"))
        msg_p.write_bytes(data)
        sig_p.write_bytes(sig_bytes)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
            capture_output=True,
        )
        if proc.returncode != 0:
            return False, "ed25519_signature_invalid"
    return True, "VERIFIED_ED25519"


def _parse_openssl_tsq_text(text: str) -> tuple[str | None, str | None, str | None]:
    hash_alg: str | None = None
    nonce_hex: str | None = None
    hex_chunks: list[str] = []
    in_msg_data = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Hash Algorithm:"):
            hash_alg = line.split(":", 1)[1].strip().lower()
            in_msg_data = False
        elif line.startswith("Message data:"):
            in_msg_data = True
        elif line.startswith("Nonce:"):
            in_msg_data = False
            val = line.split(":", 1)[1].strip()
            if val.lower() != "unspecified":
                nonce_hex = val
        elif line.startswith(("Policy OID:", "Certificate required:", "Extensions:")):
            in_msg_data = False
        elif in_msg_data and " - " in line:
            hex_part = line.split(" - ", 1)[1][:47].replace("-", " ")
            for tok in hex_part.split():
                if len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    hex_chunks.append(tok.lower())
    return hash_alg, ("".join(hex_chunks) if hex_chunks else None), nonce_hex


def _build_rfc3161_tsq(digest_hex: str, *, include_nonce: bool = False, include_cert: bool = True) -> dict[str, Any]:
    norm_digest = digest_hex.strip().lower()
    cmd = ["openssl", "ts", "-query", "-digest", norm_digest, "-sha256"]
    if include_cert:
        cmd.append("-cert")
    if not include_nonce:
        cmd.append("-no_nonce")
    with tempfile.TemporaryDirectory(prefix="pd011_tsq_") as td:
        tsq_p = Path(td) / "request.tsq"
        cmd.extend(["-out", str(tsq_p)])
        subprocess.run(cmd, check=True, capture_output=True)
        tsq_bytes = tsq_p.read_bytes()
        inspect = subprocess.run(["openssl", "ts", "-query", "-in", str(tsq_p), "-text"], check=True, capture_output=True, text=True)
    hash_alg, msg_hex, nonce_hex = _parse_openssl_tsq_text(inspect.stdout)
    if hash_alg != "sha256" or msg_hex != norm_digest:
        raise RuntimeError(f"OpenSSL TSQ self-check failed: alg={hash_alg}")
    return {
        "schema": RFC3161_SCHEMA,
        "hash_algorithm": "sha256",
        "message_imprint_sha256": norm_digest,
        "tsq_der_b64": base64.b64encode(tsq_bytes).decode("ascii"),
        "tsq_sha256": sha256_hex(tsq_bytes),
        "cert_req": bool(include_cert),
        "nonce_hex": nonce_hex,
        "created_at": utc_now_iso(),
        "tsr_der_b64": None,
        "tsa_url": None,
    }


def _attach_rfc3161_tsr(anchor: dict[str, Any], tsr_bytes: bytes, *, tsa_url: str = "") -> dict[str, Any]:
    updated = dict(anchor)
    updated["tsr_der_b64"] = base64.b64encode(tsr_bytes).decode("ascii")
    updated["tsr_sha256"] = sha256_hex(tsr_bytes)
    updated["tsa_url"] = tsa_url or updated.get("tsa_url")
    return updated


def _verify_rfc3161_anchor(anchor: dict[str, Any], expected_digest_hex: str, *, ca_file: Path | None = None) -> tuple[bool, str]:
    for k in ("schema", "hash_algorithm", "message_imprint_sha256", "tsq_der_b64", "tsq_sha256"):
        if k not in anchor:
            return False, f"rfc3161_missing_field:{k}"
    if anchor["schema"] != RFC3161_SCHEMA:
        return False, "rfc3161_unsupported_schema"
    norm_exp = expected_digest_hex.strip().lower()
    if str(anchor["message_imprint_sha256"]).lower() != norm_exp:
        return False, "rfc3161_digest_mismatch"
    try:
        tsq_bytes = base64.b64decode(str(anchor["tsq_der_b64"]), validate=True)
    except Exception:
        return False, "rfc3161_invalid_tsq_base64"
    if sha256_hex(tsq_bytes) != anchor["tsq_sha256"]:
        return False, "rfc3161_tsq_sha256_mismatch"
    if bytes.fromhex(norm_exp) not in tsq_bytes:
        return False, "rfc3161_der_digest_missing"
    with tempfile.TemporaryDirectory(prefix="pd011_tsv_") as td:
        tsq_p = Path(td) / "request.tsq"
        tsq_p.write_bytes(tsq_bytes)
        insp = subprocess.run(["openssl", "ts", "-query", "-in", str(tsq_p), "-text"], capture_output=True, text=True)
        if insp.returncode != 0:
            return False, "rfc3161_openssl_tsq_invalid"
        alg, msg_hex, _ = _parse_openssl_tsq_text(insp.stdout)
        if alg != "sha256" or msg_hex != norm_exp:
            return False, "rfc3161_tsq_imprint_mismatch"
        tsr_b64 = anchor.get("tsr_der_b64")
        if tsr_b64 and ca_file is not None:
            try:
                tsr_bytes = base64.b64decode(str(tsr_b64), validate=True)
            except Exception:
                return False, "rfc3161_invalid_tsr_base64"
            tsr_p = Path(td) / "response.tsr"
            tsr_p.write_bytes(tsr_bytes)
            vp = subprocess.run(["openssl", "ts", "-verify", "-in", str(tsr_p), "-queryfile", str(tsq_p), "-CAfile", str(ca_file)], capture_output=True, text=True)
            if vp.returncode != 0:
                return False, "rfc3161_tsr_verify_failed"
            return True, "VERIFIED_RFC3161_TSR"
    return True, "VERIFIED_RFC3161_TSQ_OFFLINE"


def _primary_envelope_bytes(cert: dict[str, Any]) -> bytes:
    p = cert["primary"]
    return canonical_json(
        {
            "schema": cert["schema"],
            "cert_id": cert["cert_id"],
            "adapter": cert["adapter"],
            "subject": cert["subject"],
            "issued_at": cert["issued_at"],
            "nonce": cert["nonce"],
            "payload_sha256": cert["payload_sha256"],
            "tsa_tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
            "primary_role": p["role"],
            "primary_key_fingerprint": p["key_fingerprint"],
            "expected_counterparty_role": cert["expected_counterparty_role"],
        }
    )


def _counterparty_envelope_bytes(cert: dict[str, Any]) -> bytes:
    p = cert["primary"]
    cp = cert["counterparty"]
    return canonical_json(
        {
            "schema": cert["schema"],
            "cert_id": cert["cert_id"],
            "adapter": cert["adapter"],
            "subject": cert["subject"],
            "nonce": cert["nonce"],
            "payload_sha256": cert["payload_sha256"],
            "tsa_tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
            "primary_envelope_sha256": p["envelope_sha256"],
            "primary_signature_sha256": sha256_hex(str(p["signature_b64"]).encode("ascii")),
            "counterparty_role": cp["role"],
            "counterparty_key_fingerprint": cp["key_fingerprint"],
            "countersigned_at": cp["signed_at"],
        }
    )


def cosign_attestation(
    adapter: str,
    subject: str,
    payload: dict[str, Any],
    *,
    primary_role: str,
    primary_key_dir: Path,
    counterparty_role: str,
    counterparty_key_dir: Path,
    nonce: str = "",
) -> dict[str, Any]:
    p_role, cp_role = _sanitize_role(primary_role), _sanitize_role(counterparty_role)
    p_priv, p_pub, p_fp = _ensure_named_ed25519_keypair(primary_key_dir, p_role)
    cp_priv, cp_pub, cp_fp = _ensure_named_ed25519_keypair(counterparty_key_dir, cp_role)
    if p_fp == cp_fp:
        raise ValueError("same_key_self_cosign_forbidden")

    payload_hash = sha256_hex(canonical_json(payload))
    tsa_anchor = _build_rfc3161_tsq(payload_hash, include_nonce=False, include_cert=True)
    issued_at = utc_now_iso()
    full_nonce = f"{nonce}|{tsa_anchor['tsq_sha256']}" if nonce else tsa_anchor["tsq_sha256"]
    cert: dict[str, Any] = {
        "schema": COSIGN_SCHEMA,
        "status": "BILATERAL_COSIGNED",
        "cert_id": f"{adapter.upper()}-{payload_hash[:12].upper()}",
        "adapter": adapter,
        "subject": subject,
        "issued_at": issued_at,
        "nonce": full_nonce,
        "payload_sha256": payload_hash,
        "expected_counterparty_role": cp_role,
        "rfc3161_tsa": tsa_anchor,
        "primary": {
            "role": p_role,
            "key_fingerprint": p_fp,
            "pub_key_pem": p_pub.read_text(encoding="utf-8"),
            "signed_at": issued_at,
        },
        "counterparty": {
            "role": cp_role,
            "key_fingerprint": cp_fp,
            "pub_key_pem": cp_pub.read_text(encoding="utf-8"),
            "signed_at": issued_at,
        },
        "payload": payload,
    }
    p_env = _primary_envelope_bytes(cert)
    cert["primary"]["envelope_sha256"] = sha256_hex(p_env)
    cert["primary"]["signature_b64"] = _sign_bytes_ed25519(p_env, p_priv)
    cp_env = _counterparty_envelope_bytes(cert)
    cert["counterparty"]["envelope_sha256"] = sha256_hex(cp_env)
    cert["counterparty"]["signature_b64"] = _sign_bytes_ed25519(cp_env, cp_priv)
    return cert


def verify_cosigned_attestation(
    cert: dict[str, Any],
    *,
    expected_roles: tuple[str, str] | None = None,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    for k in ("schema", "cert_id", "adapter", "subject", "issued_at", "nonce", "payload_sha256", "expected_counterparty_role", "rfc3161_tsa", "primary", "counterparty", "payload"):
        if k not in cert:
            return False, f"missing_field:{k}"
    if cert["schema"] != COSIGN_SCHEMA or cert.get("status") != "BILATERAL_COSIGNED":
        return False, "invalid_cosign_header"
    recomputed = sha256_hex(canonical_json(cert["payload"]))
    if recomputed != cert["payload_sha256"]:
        return False, "payload_sha256_mismatch"
    ok_tsa, reason_tsa = _verify_rfc3161_anchor(cert["rfc3161_tsa"], recomputed, ca_file=ca_file)
    if not ok_tsa:
        return False, reason_tsa
    p = cert["primary"]
    cp = cert["counterparty"]
    if p["key_fingerprint"] == cp["key_fingerprint"]:
        return False, "same_key_self_cosign_forbidden"
    if expected_roles and (p["role"] != _sanitize_role(expected_roles[0]) or cp["role"] != _sanitize_role(expected_roles[1])):
        return False, "expected_roles_mismatch"
    if sha256_hex(str(p["pub_key_pem"]).encode("utf-8"))[:16] != p["key_fingerprint"]:
        return False, "primary_key_fingerprint_mismatch"
    if sha256_hex(str(cp["pub_key_pem"]).encode("utf-8"))[:16] != cp["key_fingerprint"]:
        return False, "counterparty_key_fingerprint_mismatch"
    p_env = _primary_envelope_bytes(cert)
    if sha256_hex(p_env) != p["envelope_sha256"]:
        return False, "primary_envelope_sha256_mismatch"
    ok_p, msg_p = _verify_bytes_ed25519(p_env, str(p["signature_b64"]), str(p["pub_key_pem"]))
    if not ok_p:
        return False, f"primary_{msg_p}"
    cp_env = _counterparty_envelope_bytes(cert)
    if sha256_hex(cp_env) != cp["envelope_sha256"]:
        return False, "counterparty_envelope_sha256_mismatch"
    ok_cp, msg_cp = _verify_bytes_ed25519(cp_env, str(cp["signature_b64"]), str(cp["pub_key_pem"]))
    if not ok_cp:
        return False, f"counterparty_{msg_cp}"
    return True, "VERIFIED_BILATERAL_ED25519_RFC3161"


# ---------------------------------------------------------------------------
# SSRF-Hardened Domain & HTTPS Validation
# ---------------------------------------------------------------------------


def _default_dns_resolver(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _check_host_public(host: str, dns_resolver: Optional[DnsResolverFn] = None) -> str:
    h = host.strip().lower().rstrip(".")
    if not h or h == "localhost" or any(h.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise ValidationFailure("SSRF_BLOCKED_HOST", f"Private or reserved host rejected: {host!r}")
    if h.startswith("[") or ":" in h:
        raise ValidationFailure("SSRF_BLOCKED_IP", f"IPv6 or port literal rejected: {host!r}")
    try:
        ipaddress.ip_address(h)
        raise ValidationFailure("SSRF_BLOCKED_IP", f"Direct IP literal rejected: {host!r}")
    except ValueError as exc:
        if isinstance(exc, ValidationFailure):
            raise
    try:
        socket.inet_aton(h)
        raise ValidationFailure("SSRF_BLOCKED_IP", f"Numeric/octal IP literal rejected: {host!r}")
    except OSError:
        pass
    if not _DOMAIN_RE.match(h):
        raise ValidationFailure("INVALID_DOMAIN", f"Invalid public domain format: {host!r}")

    resolver = dns_resolver or _default_dns_resolver
    try:
        infos = resolver(h, 443)
    except Exception as exc:
        raise ValidationFailure("DOMAIN_DNS_UNRESOLVABLE", f"DNS resolution failed for {h!r}: {exc}") from exc
    if not infos:
        raise ValidationFailure("DOMAIN_DNS_UNRESOLVABLE", f"No DNS records returned for {h!r}")
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else info
        ip_txt = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_txt)
        except ValueError as exc:
            raise ValidationFailure("DOMAIN_DNS_INVALID_IP", f"Invalid resolved IP {ip_txt!r} for {h!r}") from exc
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValidationFailure("SSRF_BLOCKED_DNS_IP", f"Domain {h!r} resolved to non-public IP {ip_obj}")
    return h


def normalize_public_domain(raw_domain: Any, *, dns_resolver: Optional[DnsResolverFn] = None) -> str:
    if not isinstance(raw_domain, str) or not raw_domain.strip():
        raise ValidationFailure("MISSING_DOMAIN", "Field 'domain' must be a non-empty public domain string")
    raw = raw_domain.strip()
    if any(ch.isspace() for ch in raw) or len(raw) > 512:
        raise ValidationFailure("INVALID_DOMAIN", f"Invalid domain string: {raw_domain!r}")
    low = raw.lower()
    if "://" in low:
        parsed = urllib.parse.urlsplit(raw)
        if parsed.scheme.lower() != "https":
            raise ValidationFailure("UNSAFE_SCHEME", f"Only HTTPS public domains are allowed, got {parsed.scheme!r}")
        if parsed.username or parsed.password:
            raise ValidationFailure("UNSAFE_URL_USERINFO", "URL userinfo is forbidden")
        if parsed.port not in (None, 443):
            raise ValidationFailure("UNSAFE_PORT", f"Non-443 port rejected: {parsed.port}")
        host = (parsed.hostname or "").strip().lower()
    else:
        if "@" in raw:
            raise ValidationFailure("INVALID_DOMAIN", f"Email/userinfo rejected as domain: {raw_domain!r}")
        host = raw.split("/", 1)[0].strip().lower()
        if ":" in host:
            raise ValidationFailure("UNSAFE_PORT_OR_IP", f"Port or IPv6 literal rejected: {raw_domain!r}")
    return _check_host_public(host, dns_resolver=dns_resolver)


def validate_https_url(url: str, *, dns_resolver: Optional[DnsResolverFn] = None) -> str:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme.lower() != "https":
        raise ValidationFailure("UNSAFE_SCHEME", f"Refusing non-HTTPS URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValidationFailure("UNSAFE_URL_USERINFO", "Refusing URL with credentials")
    if parsed.port not in (None, 443):
        raise ValidationFailure("UNSAFE_PORT", f"Refusing non-443 port on {url!r}")
    _check_host_public(parsed.hostname or "", dns_resolver=dns_resolver)
    return parsed.geturl()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, dns_resolver: Optional[DnsResolverFn] = None) -> None:
        super().__init__()
        self._dns_resolver = dns_resolver

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        validate_https_url(newurl, dns_resolver=self._dns_resolver)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_default_http_get(dns_resolver: Optional[DnsResolverFn] = None) -> HttpGetFn:
    def _get(url: str, timeout: float = 8.0) -> tuple[int, str, str, str]:
        safe_url = validate_https_url(url, dns_resolver=dns_resolver)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SafeRedirectHandler(dns_resolver=dns_resolver))
        req = urllib.request.Request(
            safe_url,
            method="GET",
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "text/plain,text/markdown,application/pgp-keys,application/json,text/html;q=0.7,*/*;q=0.5",
                "Accept-Encoding": "identity",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                return int(getattr(resp, "status", 200) or 200), str(resp.geturl() or safe_url), str(resp.headers.get("Content-Type") or ""), resp.read(_MAX_FETCH_BYTES).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(16_384).decode("utf-8", errors="replace") if exc.fp else ""
                ctype = str(exc.headers.get("Content-Type") or "") if exc.headers else ""
                return int(exc.code), safe_url, ctype, body
            finally:
                exc.close()
        except ValidationFailure:
            raise
        except Exception as exc:
            return 0, safe_url, "", str(exc)

    return _get


# ---------------------------------------------------------------------------
# RFC 9116 Parser & OpenPGP Packet Parser
# ---------------------------------------------------------------------------


def _looks_like_html_or_waf(content_type: str, body: str) -> bool:
    ct_low = str(content_type or "").lower()
    head = str(body or "")[:512].lower().lstrip()
    if "text/html" in ct_low or "application/xhtml" in ct_low:
        return True
    return any(marker in head for marker in _SOFT_404_MARKERS)


def _unwrap_pgp_clearsigned(text: str) -> tuple[str, bool]:
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        return text, False
    out: list[str] = []
    in_body = False
    passed_headers = False
    for line in text.splitlines():
        s = line.rstrip("\r")
        if not in_body:
            if s.strip() == "-----BEGIN PGP SIGNED MESSAGE-----":
                in_body = True
            continue
        if not passed_headers:
            if s.strip() == "":
                passed_headers = True
            continue
        if s.strip() == "-----BEGIN PGP SIGNATURE-----":
            break
        if s.startswith("- "):
            s = s[2:]
        out.append(s)
    return ("\n".join(out), True) if out else (text, False)


def _parse_iso8601_utc(raw_ts: str) -> Optional[datetime]:
    s = str(raw_ts or "").strip()
    if not s:
        return None
    if s.endswith(("z", "Z")):
        s = s[:-1] + "+00:00"
    try:
        dt_obj = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt_obj.tzinfo is None:
        dt_obj = dt_obj.replace(tzinfo=timezone.utc)
    return dt_obj.astimezone(timezone.utc)


def _normalize_contact_uri(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    low = val.lower()
    if low.startswith(("https://", "http://", "mailto:", "tel:")):
        return val
    if "@" in val and ":" not in val and _EMAIL_RE.fullmatch(val):
        return f"mailto:{val}"
    return val


def parse_security_txt(raw_text: str, *, now_utc: Optional[datetime] = None) -> dict[str, Any]:
    unwrapped, pgp_signed = _unwrap_pgp_clearsigned(str(raw_text or ""))
    contacts: list[str] = []
    encryption: list[str] = []
    policies: list[str] = []
    canonical: list[str] = []
    acknowledgments: list[str] = []
    hiring: list[str] = []
    csaf: list[str] = []
    preferred_languages: list[str] = []
    bug_bounty: list[str] = []
    expires_raw = ""
    directive_count = 0

    def _add(lst: list[str], item: str) -> None:
        if item and item not in lst:
            lst.append(item)

    for raw_line in unwrapped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        field, val = line.split(":", 1)
        fkey = field.strip().lower()
        fval = val.strip()
        if not fval:
            continue
        if fkey == "contact":
            directive_count += 1
            _add(contacts, _normalize_contact_uri(fval))
        elif fkey == "encryption":
            directive_count += 1
            _add(encryption, fval)
        elif fkey == "policy":
            directive_count += 1
            _add(policies, fval)
        elif fkey == "canonical":
            directive_count += 1
            _add(canonical, fval)
        elif fkey in ("acknowledgments", "acknowledgements"):
            directive_count += 1
            _add(acknowledgments, fval)
        elif fkey == "hiring":
            directive_count += 1
            _add(hiring, fval)
        elif fkey == "csaf":
            directive_count += 1
            _add(csaf, fval)
        elif fkey == "preferred-languages":
            directive_count += 1
            for lang in fval.split(","):
                _add(preferred_languages, lang.strip())
        elif fkey == "expires":
            directive_count += 1
            if not expires_raw:
                expires_raw = fval
        elif fkey in ("bug bounty", "bug-bounty"):
            directive_count += 1
            _add(bug_bounty, fval)

    now = now_utc or datetime.now(timezone.utc)
    expires_dt = _parse_iso8601_utc(expires_raw)
    expires_utc = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if expires_dt else ""
    return {
        "directive_count": directive_count,
        "pgp_signed_security_txt": pgp_signed,
        "contacts": contacts,
        "encryption_urls": encryption,
        "policies": policies,
        "canonical": canonical,
        "acknowledgments": acknowledgments,
        "hiring": hiring,
        "csaf": csaf,
        "preferred_languages": preferred_languages,
        "bug_bounty": bug_bounty,
        "expires_raw": expires_raw,
        "expires_utc": expires_utc,
        "is_expired": bool(expires_dt is not None and expires_dt < now),
        "expires_missing": not bool(expires_raw),
        "raw_sha256": sha256_hex(raw_text.encode("utf-8")) if raw_text else "",
    }


def _crc24_openpgp(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _extract_armored_pgp_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    start_m = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
    end_m = "-----END PGP PUBLIC KEY BLOCK-----"
    pos = 0
    while True:
        idx = text.find(start_m, pos)
        if idx < 0:
            break
        end_idx = text.find(end_m, idx)
        if end_idx < 0:
            break
        blocks.append(text[idx : end_idx + len(end_m)].strip())
        pos = end_idx + len(end_m)
    return blocks


def _decode_armor_bytes(block: str) -> bytes:
    in_body = False
    b64_lines: list[str] = []
    expected_crc: Optional[int] = None
    for raw_line in block.splitlines():
        s = raw_line.strip()
        if not in_body:
            if s == "-----BEGIN PGP PUBLIC KEY BLOCK-----":
                in_body = True
            continue
        if s == "-----END PGP PUBLIC KEY BLOCK-----":
            break
        if not b64_lines and (not s or ":" in s):
            continue
        if s.startswith("="):
            crc_b = base64.b64decode(s[1:], validate=True)
            if len(crc_b) == 3:
                expected_crc = int.from_bytes(crc_b, "big")
            continue
        b64_lines.append(s)
    raw = base64.b64decode("".join(b64_lines), validate=True)
    if expected_crc is not None and _crc24_openpgp(raw) != expected_crc:
        raise ValueError("OpenPGP ASCII-armor CRC24 mismatch")
    return raw


def _iter_openpgp_packets(data: bytes) -> list[tuple[int, bytes]]:
    packets: list[tuple[int, bytes]] = []
    pos = 0
    n = len(data)
    while pos < n:
        ptag = data[pos]
        if (ptag & 0x80) == 0:
            raise ValueError(f"Invalid OpenPGP packet tag 0x{ptag:02x}")
        pos += 1
        if ptag & 0x40:
            tag = ptag & 0x3F
            chunks: list[bytes] = []
            while True:
                b0 = data[pos]
                pos += 1
                if b0 < 192:
                    chunks.append(data[pos : pos + b0])
                    pos += b0
                    break
                if b0 <= 223:
                    pkt_len = ((b0 - 192) << 8) + data[pos] + 192
                    pos += 1
                    chunks.append(data[pos : pos + pkt_len])
                    pos += pkt_len
                    break
                if b0 == 255:
                    pkt_len = int.from_bytes(data[pos : pos + 4], "big")
                    pos += 4
                    chunks.append(data[pos : pos + pkt_len])
                    pos += pkt_len
                    break
                part_len = 1 << (b0 & 0x1F)
                chunks.append(data[pos : pos + part_len])
                pos += part_len
            body = b"".join(chunks)
        else:
            tag = (ptag >> 2) & 0x0F
            ltype = ptag & 0x03
            if ltype == 0:
                pkt_len = data[pos]
                pos += 1
            elif ltype == 1:
                pkt_len = int.from_bytes(data[pos : pos + 2], "big")
                pos += 2
            elif ltype == 2:
                pkt_len = int.from_bytes(data[pos : pos + 4], "big")
                pos += 4
            else:
                pkt_len = n - pos
            body = data[pos : pos + pkt_len]
            pos += pkt_len
        packets.append((tag, body))
    return packets


def _parse_pubkey_packet(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ValueError("Truncated OpenPGP Public-Key packet")
    ver = body[0]
    created_utc = datetime.fromtimestamp(int.from_bytes(body[1:5], "big"), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    alg_id = body[5]
    if ver == 4:
        fpr = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
        key_id = fpr[-16:]
        bits = int.from_bytes(body[6:8], "big") if alg_id in (1, 2, 3, 16, 17) and len(body) >= 8 else None
    elif ver in (5, 6):
        prefix = b"\x9a" if ver == 5 else b"\x9b"
        fpr = hashlib.sha256(prefix + len(body).to_bytes(4, "big") + body).hexdigest().upper()
        key_id = fpr[:16]
        bits = None
    else:
        raise ValueError(f"Unsupported OpenPGP packet version {ver}")
    return {
        "version": ver,
        "algorithm_id": alg_id,
        "algorithm": _PGP_ALGS.get(alg_id, f"ALG-{alg_id}"),
        "bits": bits,
        "created_utc": created_utc,
        "fingerprint": fpr,
        "key_id": key_id,
    }


def parse_openpgp_armored_keys(text: str) -> dict[str, Any]:
    blocks = _extract_armored_pgp_blocks(str(text or ""))
    if not blocks:
        return {"valid": False, "error": "NO_PGP_PUBLIC_KEY_BLOCK", "keys": []}
    parsed_keys: list[dict[str, Any]] = []
    for block in blocks[:8]:
        try:
            packets = _iter_openpgp_packets(_decode_armor_bytes(block))
        except Exception:
            continue
        primary: Optional[dict[str, Any]] = None
        user_ids: list[str] = []
        subkey_count = 0
        for tag, body in packets:
            if tag == 6 and primary is None:
                primary = _parse_pubkey_packet(body)
            elif tag == 13:
                uid = body.decode("utf-8", errors="replace").strip()
                if uid and uid not in user_ids:
                    user_ids.append(uid)
            elif tag == 14:
                subkey_count += 1
        if primary is not None:
            primary["user_ids"] = user_ids
            primary["subkey_count"] = subkey_count
            primary["armored_block"] = block
            primary["block_sha256"] = sha256_hex(block.encode("utf-8"))
            parsed_keys.append(primary)
    if not parsed_keys:
        return {"valid": False, "error": "PGP_PACKET_PARSE_FAILED", "keys": []}
    lead = parsed_keys[0]
    return {
        "valid": True,
        "fingerprint": lead["fingerprint"],
        "key_id": lead["key_id"],
        "algorithm": lead["algorithm"],
        "bits": lead["bits"],
        "version": lead["version"],
        "created_utc": lead["created_utc"],
        "user_ids": lead["user_ids"],
        "subkey_count": lead["subkey_count"],
        "armored_block": lead["armored_block"],
        "key_count": len(parsed_keys),
        "keys": [{k: v for k, v in item.items() if k != "armored_block"} for item in parsed_keys],
    }


def _try_gpg_encrypt_armored(pgpkey_block: str, plaintext: str, fingerprint: str) -> tuple[Optional[str], str]:
    if not pgpkey_block.strip() or not plaintext.strip():
        return None, "missing_key_or_plaintext"
    if not shutil.which("gpg"):
        return None, "gpg_binary_unavailable"
    with tempfile.TemporaryDirectory(prefix="pd011_gpg_") as td:
        os.chmod(td, 0o700)
        key_path = Path(td) / "pub.asc"
        key_path.write_text(pgpkey_block, encoding="utf-8")
        imp = subprocess.run(["gpg", "--homedir", td, "--batch", "--no-tty", "--quiet", "--import", str(key_path)], capture_output=True, text=True, timeout=10, check=False)
        if imp.returncode != 0:
            return None, f"gpg_import_failed:{(imp.stderr or '').strip()[:100]}"
        enc = subprocess.run(
            ["gpg", "--homedir", td, "--batch", "--no-tty", "--yes", "--armor", "--trust-model", "always", "--encrypt", "-r", fingerprint],
            input=plaintext,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if enc.returncode != 0 or "-----BEGIN PGP MESSAGE-----" not in enc.stdout:
            return None, f"gpg_encrypt_failed:{(enc.stderr or '').strip()[:120]}"
        return enc.stdout.strip(), "ENCRYPTED_OPENPGP_ARMORED"


# ---------------------------------------------------------------------------
# SQLite WAL ArchiveCache & RFC 3161 / Bazaar Composition
# ---------------------------------------------------------------------------


def _default_archive_db_path() -> Path:
    env_p = os.environ.get("PD011_ARCHIVE_CACHE_DB", "").strip()
    if env_p:
        return Path(env_p).expanduser()
    return Path(tempfile.gettempdir()) / "pd011_rfc9116_archive_cache.sqlite3"


class ArchiveCache:
    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_archive_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(str(self.db_path), timeout=5.0)) as conn:
            with conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rfc9116_archive_cache (
                        cache_key TEXT PRIMARY KEY,
                        domain TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        created_at REAL NOT NULL,
                        hits INTEGER NOT NULL DEFAULT 0,
                        payload_json TEXT NOT NULL
                    )
                    """
                )

    @staticmethod
    def make_key(*, domain: str, mode: str, finding_summary: Mapping[str, Any], payout_address: str, encrypt_with_pgp: bool) -> str:
        return sha256_hex(
            canonical_json(
                {
                    "card_id": CARD_ID,
                    "domain": domain,
                    "mode": mode,
                    "finding_summary": dict(finding_summary),
                    "payout_address": payout_address,
                    "encrypt_with_pgp": bool(encrypt_with_pgp),
                }
            )
        )

    def get(self, key: str) -> Optional[dict[str, Any]]:
        now = time.time()
        with contextlib.closing(sqlite3.connect(str(self.db_path), timeout=5.0)) as conn:
            with conn:
                row = conn.execute("SELECT expires_at, payload_json FROM rfc9116_archive_cache WHERE cache_key = ?", (key,)).fetchone()
                if not row:
                    return None
                expires_at, payload_json = float(row[0]), str(row[1])
                if expires_at < now:
                    conn.execute("DELETE FROM rfc9116_archive_cache WHERE cache_key = ?", (key,))
                    return None
                conn.execute("UPDATE rfc9116_archive_cache SET hits = hits + 1 WHERE cache_key = ?", (key,))
        return json.loads(payload_json)

    def put(self, key: str, *, domain: str, mode: str, ttl_sec: int, result: dict[str, Any]) -> None:
        if ttl_sec <= 0 or not result.get("ok"):
            return
        now = time.time()
        raw = json.dumps(result, ensure_ascii=False)
        if len(raw.encode("utf-8")) > 512_000:
            return
        with contextlib.closing(sqlite3.connect(str(self.db_path), timeout=5.0)) as conn:
            with conn:
                conn.execute(
                    "INSERT OR REPLACE INTO rfc9116_archive_cache (cache_key, domain, mode, expires_at, created_at, hits, payload_json) VALUES (?, ?, ?, ?, ?, 0, ?)",
                    (key, domain, mode, now + ttl_sec, now, raw),
                )


def _default_http_post(url: str, data: bytes, timeout_sec: float) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply", "User-Agent": _USER_AGENT},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_sec) as resp:
        return int(getattr(resp, "status", 200)), resp.read(131_072)


def _inspect_tsr_der(tsr_bytes: bytes, expected_digest_hex: str) -> tuple[bool, dict[str, Any]]:
    if len(tsr_bytes) < 128:
        return False, {"reason": f"tsr_too_short:{len(tsr_bytes)}"}
    with tempfile.TemporaryDirectory(prefix="pd011_tsr_") as td:
        p = Path(td) / "reply.tsr"
        p.write_bytes(tsr_bytes)
        proc = subprocess.run(["openssl", "ts", "-reply", "-in", str(p), "-text"], capture_output=True, text=True, timeout=10, check=False)
    if proc.returncode != 0 or "Status: Granted" not in proc.stdout:
        return False, {"reason": "tsa_status_not_granted"}
    serial = gen_time = policy_oid = ""
    in_msg_data = False
    hex_chunks: list[str] = []
    for raw_line in proc.stdout.splitlines():
        s = raw_line.strip()
        if s.startswith("Serial number:"):
            serial = s.split(":", 1)[1].strip()
        elif s.startswith("Time stamp:"):
            gen_time = s.split(":", 1)[1].strip()
        elif s.startswith("Policy OID:"):
            policy_oid = s.split(":", 1)[1].strip()
        elif s.startswith("Message data:"):
            in_msg_data = True
        elif in_msg_data and " - " in s:
            for tok in s.split(" - ", 1)[1][:47].replace("-", " ").split():
                if len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    hex_chunks.append(tok.lower())
        elif in_msg_data and s and not s[0].isdigit():
            in_msg_data = False
    parsed_digest = "".join(hex_chunks)
    if parsed_digest != expected_digest_hex.lower():
        return False, {"reason": f"tsr_digest_mismatch:{parsed_digest[:16]}"}
    return True, {"pki_status": "granted", "serial_number_hex": serial, "gen_time_utc": gen_time, "policy_oid": policy_oid, "digest_verified": True}


def _read_optional_buyer_key() -> str:
    env_k = os.environ.get("SOVEREIGN_HYPERGRAPH_BUYER_KEY", "").strip()
    if env_k:
        return env_k
    for cand in (
        os.environ.get("SOVEREIGN_HYPERGRAPH_BUYER_KEY_FILE", "").strip(),
        "/root/ainaive-work/sovereign-paid-hands/.hypergraph_buyer_key",
        str(Path.home() / ".causal-store-v2" / "buyer_key"),
    ):
        if cand:
            p = Path(cand)
            if p.is_file():
                val = p.read_text(encoding="utf-8").strip()
                if val:
                    return val
    return ""


def _default_bazaar_caller(card_id: str, inputs: dict[str, Any], max_price_micros: int, idem_key: str) -> dict[str, Any]:
    key = _read_optional_buyer_key()
    if not key:
        return {"ok": False, "outcome": "skipped", "error": "NO_BUYER_KEY"}
    base = (os.environ.get("CAUSAL_BAZAAR_URL") or DEFAULT_STORE_URL).rstrip("/")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(f"{base}/card/{card_id}", headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}), timeout=2.5) as r:
            card_doc = json.loads(r.read().decode("utf-8"))
        cobj = card_doc.get("card") or {}
        if not card_doc.get("ok") or cobj.get("presence_state") != "in":
            return {"ok": False, "outcome": "away", "error": f"CARD_NOT_IN_PRESENCE:{cobj.get('presence_state')}"}
        card_price = int(cobj.get("price_micros") or 0)
        if card_price > max_price_micros:
            return {"ok": False, "outcome": "skipped_price_exceeds_budget", "error": f"CARD_PRICE_{card_price}_EXCEEDS_BUDGET_{max_price_micros}"}
    except Exception as exc:
        return {"ok": False, "outcome": "unavailable", "error": f"CARD_PROBE_FAILED:{str(exc)[:120]}"}

    use_body = json.dumps({"input": inputs, "max_cost_micros": int(max_price_micros), "idem_key": idem_key, "timeout_sec": 14.0}, ensure_ascii=False).encode("utf-8")
    use_req = urllib.request.Request(
        f"{base}/use/{card_id}",
        data=use_body,
        method="POST",
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json", "Accept": "application/json", "Idempotency-Key": idem_key},
    )
    try:
        with opener.open(use_req, timeout=16.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        out = data.get("output")
        if isinstance(out, str):
            try:
                out = json.loads(out)
            except Exception:
                out = {}
        return {
            "ok": data.get("outcome") == "ok" and bool(data.get("ok", True)),
            "outcome": str(data.get("outcome") or "unknown"),
            "run_id": str(data.get("run_id") or ""),
            "receipt_sig": str(data.get("receipt_sig") or ""),
            "paid_micros": int(data.get("paid_micros") or data.get("charged_micros") or 0),
            "output": out if isinstance(out, dict) else {},
        }
    except Exception as exc:
        return {"ok": False, "outcome": "transport_error", "error": str(exc)[:160]}


def resolve_tsa_stamp(
    cert: dict[str, Any],
    *,
    include_tsa: bool = True,
    tsa_mode: str = "auto",
    tsa_budget_micros: Optional[int] = None,
    bazaar_caller: Optional[BazaarCallerFn] = None,
    http_poster: Optional[HttpPostFn] = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    updated = dict(cert)
    tsa_anchor = dict(updated.get("rfc3161_tsa") or {})
    digest_hex = str(updated.get("payload_sha256") or "").lower()
    fallback_chain: list[dict[str, Any]] = []
    used_cards: list[str] = []
    spend_micros = 0

    if not include_tsa or tsa_mode == "offline":
        tsa_anchor.update({"tsa_source": "offline:sovereign_cosign_tsq", "tsa_provider": "sovereign_core.cosign.tsq", "pki_status": "offline_deterministic_tsq", "digest_verified": True, "tsr_present": False, "fallback_chain": fallback_chain})
        updated["rfc3161_tsa"] = tsa_anchor
        return updated, {"used_cards": used_cards, "spend_micros": 0, "fallback_chain": fallback_chain}

    if tsa_mode in ("auto", "bazaar_pd003"):
        caller = bazaar_caller or _default_bazaar_caller
        budget = int(tsa_budget_micros) if tsa_budget_micros is not None else (20_000 if tsa_mode == "bazaar_pd003" else LIST_PRICE_MICROS)
        res = caller(PD003_CARD_ID, {"sha256": digest_hex, "include_tsr_base64": True}, budget, f"pd011-tsa-{digest_hex[:16]}")
        out = res.get("output") if isinstance(res.get("output"), dict) else {}
        tsr_b64 = str(out.get("tsr_base64") or "")
        if res.get("ok") and tsr_b64:
            try:
                tsr_bytes = base64.b64decode(tsr_b64, validate=True)
                ok_tsr, info = _inspect_tsr_der(tsr_bytes, digest_hex)
                if ok_tsr:
                    tsa_anchor = _attach_rfc3161_tsr(tsa_anchor, tsr_bytes, tsa_url=str(out.get("tsa_url") or f"bazaar://{PD003_CARD_ID}"))
                    tsa_anchor.update({"tsa_source": f"bazaar:{PD003_CARD_ID}", "tsa_provider": str(out.get("tsa_provider") or PD003_CARD_ID), "pki_status": str(out.get("pki_status") or info["pki_status"]), "gen_time_utc": str(out.get("gen_time_utc") or info["gen_time_utc"]), "serial_number_hex": str(out.get("serial_number_hex") or info["serial_number_hex"]), "policy_oid": str(out.get("policy_oid") or info.get("policy_oid", "")), "digest_verified": True, "tsr_present": True, "bazaar_run_id": str(res.get("run_id") or ""), "bazaar_receipt_sig": str(res.get("receipt_sig") or "")})
                    used_cards.append(PD003_CARD_ID)
                    spend_micros += int(res.get("paid_micros") or 0)
                    fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": True})
                    tsa_anchor["fallback_chain"] = fallback_chain
                    updated["rfc3161_tsa"] = tsa_anchor
                    return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}
                fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": False, "reason": info.get("reason")})
            except Exception as exc:
                fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": False, "reason": str(exc)[:100]})
        else:
            fallback_chain.append({"source": f"bazaar:{PD003_CARD_ID}", "ok": False, "reason": str(res.get("error") or res.get("outcome") or "unavailable")[:120]})

    if tsa_mode in ("auto", "direct"):
        poster = http_poster or _default_http_post
        try:
            tsq_bytes = base64.b64decode(str(tsa_anchor.get("tsq_der_b64") or ""), validate=True)
        except Exception:
            tsq_bytes = b""
        if tsq_bytes:
            for provider, url in _DIRECT_TSA_ENDPOINTS:
                try:
                    status, tsr_bytes = poster(url, tsq_bytes, 4.0)
                    if status != 200:
                        fallback_chain.append({"source": f"direct:{provider}", "ok": False, "reason": f"http_{status}"})
                        continue
                    ok_tsr, info = _inspect_tsr_der(tsr_bytes, digest_hex)
                    if not ok_tsr:
                        fallback_chain.append({"source": f"direct:{provider}", "ok": False, "reason": info.get("reason", "invalid_tsr")})
                        continue
                    tsa_anchor = _attach_rfc3161_tsr(tsa_anchor, tsr_bytes, tsa_url=url)
                    tsa_anchor.update({"tsa_source": f"direct:{provider}", "tsa_provider": provider, "pki_status": info["pki_status"], "gen_time_utc": info["gen_time_utc"], "serial_number_hex": info["serial_number_hex"], "policy_oid": info.get("policy_oid", ""), "digest_verified": True, "tsr_present": True})
                    fallback_chain.append({"source": f"direct:{provider}", "ok": True})
                    tsa_anchor["fallback_chain"] = fallback_chain
                    updated["rfc3161_tsa"] = tsa_anchor
                    return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}
                except Exception as exc:
                    fallback_chain.append({"source": f"direct:{provider}", "ok": False, "reason": f"{type(exc).__name__}:{str(exc)[:80]}"})

    tsa_anchor.update({"tsa_source": "offline:sovereign_cosign_tsq", "tsa_provider": "sovereign_core.cosign.tsq", "pki_status": "offline_deterministic_tsq", "digest_verified": True, "tsr_present": False, "fallback_chain": fallback_chain})
    updated["rfc3161_tsa"] = tsa_anchor
    return updated, {"used_cards": used_cards, "spend_micros": spend_micros, "fallback_chain": fallback_chain}


# ---------------------------------------------------------------------------
# Discovery, Routing, Compliant Packaging & Hand Entrypoint
# ---------------------------------------------------------------------------


def _extract_security_md_signals(md_text: str) -> dict[str, Any]:
    contacts: list[str] = []
    policies: list[str] = []
    emails_seen: set[str] = set()
    urls_seen: set[str] = set()
    for m in _EMAIL_RE.finditer(md_text):
        email = m.group(1).strip()
        if email.lower() in _IGNORED_EMAILS or email.lower().endswith((".png", ".jpg", ".svg")):
            continue
        if email.lower() not in emails_seen:
            emails_seen.add(email.lower())
            contacts.append(f"mailto:{email}")
    for m in _LINK_RE.finditer(md_text):
        url = m.group(0).rstrip(".,);]>\"'")
        low = url.lower()
        if any(b in low for b in _BOUNTY_DOMAINS):
            if low not in urls_seen:
                urls_seen.add(low)
                contacts.append(url)
                policies.append(url)
        elif any(k in low for k in ("/security", "vulnerability", "disclosure")) and not low.endswith(".pdf"):
            if low not in urls_seen:
                urls_seen.add(low)
                policies.append(url)
    return {"contacts": contacts, "policies": policies}


def _host_matches_domain(candidate_url: str, domain: str) -> bool:
    if not candidate_url:
        return False
    raw = str(candidate_url).strip().lower()
    if "://" not in raw:
        raw = f"https://{raw}"
    host = (urllib.parse.urlsplit(raw).hostname or "").lower().lstrip("www.")
    base = domain.lower().lstrip("www.")
    return bool(host and (host == base or host.endswith("." + base)))


def _discover_domain_evidence(domain: str, *, getter: HttpGetFn, dns_resolver: Optional[DnsResolverFn] = None) -> dict[str, Any]:
    sec_candidates = [f"https://{domain}/.well-known/security.txt", f"https://{domain}/security.txt"]
    md_candidates = [f"https://{domain}/SECURITY.md", f"https://{domain}/.well-known/SECURITY.md"]
    results: dict[str, tuple[int, str, str, str]] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = {url: pool.submit(getter, url, 7.0) for url in (sec_candidates + md_candidates)}
        for url, fut in futs.items():
            try:
                results[url] = fut.result(timeout=8.5)
            except Exception as exc:
                results[url] = (0, url, "", str(exc))

    chosen_sec_url = ""
    parsed_sec: dict[str, Any] = parse_security_txt("")
    for url in sec_candidates:
        st, final_u, ct, body = results.get(url, (0, url, "", ""))
        if st == 200 and body.strip() and not _looks_like_html_or_waf(ct, body):
            cand = parse_security_txt(body)
            if cand["directive_count"] > 0:
                chosen_sec_url = final_u or url
                parsed_sec = cand
                break

    if not chosen_sec_url and not domain.startswith("www."):
        www_url = f"https://www.{domain}/.well-known/security.txt"
        try:
            st, final_u, ct, body = getter(www_url, 6.0)
            if st == 200 and body.strip() and not _looks_like_html_or_waf(ct, body):
                cand = parse_security_txt(body)
                if cand["directive_count"] > 0:
                    chosen_sec_url = final_u or www_url
                    parsed_sec = cand
        except Exception:
            pass

    security_md_url = ""
    security_md_body = ""
    for url in md_candidates:
        st, final_u, ct, body = results.get(url, (0, url, "", ""))
        if st == 200 and body.strip() and not _looks_like_html_or_waf(ct, body):
            if any(kw in body.lower() for kw in _SECURITY_MD_KEYWORDS):
                security_md_url = final_u or url
                security_md_body = body
                break

    contacts: list[str] = list(parsed_sec["contacts"])
    policies: list[str] = list(parsed_sec["policies"])
    for b_url in parsed_sec.get("bug_bounty") or []:
        if b_url not in contacts:
            contacts.append(b_url)
        if b_url not in policies:
            policies.append(b_url)

    corroborated_orgs: list[str] = []
    corroborated_repos: list[tuple[str, str]] = []
    checked_urls = list(sec_candidates + md_candidates)

    if not contacts or not security_md_url:
        brand_slug = domain.lower().lstrip("www.").split(".", 1)[0]
        probe_urls = [f"https://{domain}/security"]
        if not contacts:
            probe_urls.append(f"https://{domain}/")
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{1,38}", brand_slug):
            probe_urls.append(f"https://api.github.com/orgs/{brand_slug}")

        probe_res: dict[str, tuple[int, str, str, str]] = {}
        with ThreadPoolExecutor(max_workers=3) as pool:
            pfuts = {u: pool.submit(getter, u, 6.5) for u in probe_urls}
            for u, fut in pfuts.items():
                checked_urls.append(u)
                try:
                    probe_res[u] = fut.result(timeout=8.0)
                except Exception:
                    probe_res[u] = (0, u, "", "")

        for page_u in (f"https://{domain}/security", f"https://{domain}/"):
            st, final_u, _ct, body = probe_res.get(page_u, (0, page_u, "", ""))
            if st != 200 or not body:
                continue
            unescaped = html_lib.unescape(body)
            if page_u.endswith("/security") and not policies:
                policies.append(final_u or page_u)
            for m in _LINK_RE.finditer(unescaped):
                lnk = m.group(0).rstrip(".,);]>\"'")
                if any(bd in lnk.lower() for bd in _BOUNTY_DOMAINS):
                    if lnk not in contacts:
                        contacts.append(lnk)
                    if lnk not in policies:
                        policies.append(lnk)
            for m in _GITHUB_ORG_RE.finditer(unescaped):
                org, repo = m.group(1), m.group(2)
                if org and org.lower() not in ("site", "features", "pricing", "about", "topics", "orgs"):
                    if org not in corroborated_orgs:
                        corroborated_orgs.append(org)
                    if repo and (org, repo) not in corroborated_repos:
                        corroborated_repos.append((org, repo))

        gh_api_u = f"https://api.github.com/orgs/{brand_slug}"
        st, _fu, _ct, body = probe_res.get(gh_api_u, (0, gh_api_u, "", ""))
        if st == 200 and body.strip().startswith("{"):
            try:
                org_doc = json.loads(body)
                if _host_matches_domain(str(org_doc.get("blog") or ""), domain):
                    if brand_slug not in corroborated_orgs:
                        corroborated_orgs.insert(0, brand_slug)
                    org_email = str(org_doc.get("email") or "").strip()
                    if org_email and "security" in org_email.lower() and f"mailto:{org_email}" not in contacts:
                        contacts.append(f"mailto:{org_email}")
            except Exception:
                pass

        gh_raw_candidates: list[str] = []
        for org in corroborated_orgs[:2]:
            gh_raw_candidates.extend(
                [
                    f"https://raw.githubusercontent.com/{org}/.github/main/SECURITY.md",
                    f"https://raw.githubusercontent.com/{org}/.github/master/SECURITY.md",
                    f"https://raw.githubusercontent.com/{org}/bug-bounty/main/SECURITY.md",
                    f"https://raw.githubusercontent.com/{org}/bug-bounty/main/README.md",
                    f"https://raw.githubusercontent.com/{org}/bug-bounty/master/README.md",
                ]
            )
        for org, repo in corroborated_repos[:2]:
            gh_raw_candidates.extend(
                [
                    f"https://raw.githubusercontent.com/{org}/{repo}/main/SECURITY.md",
                    f"https://raw.githubusercontent.com/{org}/{repo}/master/SECURITY.md",
                    f"https://raw.githubusercontent.com/{org}/{repo}/main/README.md",
                ]
            )

        if gh_raw_candidates:
            uniq_gh = list(dict.fromkeys(gh_raw_candidates))[:10]
            gh_res: dict[str, tuple[int, str, str, str]] = {}
            with ThreadPoolExecutor(max_workers=4) as pool:
                gfuts = {u: pool.submit(getter, u, 6.0) for u in uniq_gh}
                for u, fut in gfuts.items():
                    checked_urls.append(u)
                    try:
                        gh_res[u] = fut.result(timeout=7.0)
                    except Exception:
                        gh_res[u] = (0, u, "", "")
            for u in uniq_gh:
                st, final_u, ct, body = gh_res.get(u, (0, u, "", ""))
                if st != 200 or not body.strip() or _looks_like_html_or_waf(ct, body):
                    continue
                sigs = _extract_security_md_signals(body)
                if not sigs["contacts"] and not u.endswith("SECURITY.md"):
                    continue
                if not security_md_url and (u.endswith("SECURITY.md") or sigs["contacts"]):
                    security_md_url = final_u or u
                    security_md_body = body
                for c in sigs["contacts"]:
                    if c not in contacts:
                        contacts.append(c)
                for p in sigs["policies"]:
                    if p not in policies:
                        policies.append(p)

    if security_md_body:
        sigs = _extract_security_md_signals(security_md_body)
        if not contacts:
            for c in sigs["contacts"]:
                if c not in contacts:
                    contacts.append(c)
        for p in sigs["policies"]:
            if p not in policies:
                policies.append(p)

    pgpkey = ""
    pgp_fingerprint = ""
    pgp_key_id = ""
    pgp_details: dict[str, Any] = {}
    encryption_urls = list(parsed_sec.get("encryption_urls") or [])
    for enc_uri in encryption_urls[:3]:
        fpr_match = _OPENPGP_FPR_RE.match(enc_uri.strip())
        if fpr_match:
            fpr_hex = fpr_match.group(1).upper()
            pgp_fingerprint = fpr_hex
            pgp_key_id = fpr_hex[-16:]
            vks_url = f"https://keys.openpgp.org/vks/v1/by-fingerprint/{fpr_hex}"
            try:
                st, _fu, _ct, body = getter(vks_url, 6.5)
                if st == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in body:
                    parsed_pgp = parse_openpgp_armored_keys(body)
                    if parsed_pgp.get("valid"):
                        pgpkey = parsed_pgp["armored_block"]
                        pgp_fingerprint = parsed_pgp["fingerprint"]
                        pgp_key_id = parsed_pgp["key_id"]
                        pgp_details = {k: v for k, v in parsed_pgp.items() if k != "armored_block"}
                        pgp_details["source_url"] = vks_url
                        break
            except Exception:
                pass
            pgp_details = {"valid": False, "source_url": enc_uri, "fingerprint_from_uri": fpr_hex}
            continue
        try:
            safe_enc_url = validate_https_url(enc_uri, dns_resolver=dns_resolver)
            st, final_u, _ct, body = getter(safe_enc_url, 7.0)
            if st == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in body:
                parsed_pgp = parse_openpgp_armored_keys(body)
                if parsed_pgp.get("valid"):
                    pgpkey = parsed_pgp["armored_block"]
                    pgp_fingerprint = parsed_pgp["fingerprint"]
                    pgp_key_id = parsed_pgp["key_id"]
                    pgp_details = {k: v for k, v in parsed_pgp.items() if k != "armored_block"}
                    pgp_details["source_url"] = final_u or safe_enc_url
                    break
        except (ValidationFailure, Exception):
            continue

    if not contacts:
        raise ValidationFailure(
            "NO_PUBLIC_SECURITY_CHANNEL_FOUND",
            f"No verified RFC 9116 Contact, bounty portal, or SECURITY.md contact found for {domain!r}; fail-closed $0.",
            extra={"domain": domain, "security_txt_url": chosen_sec_url, "security_md_url": security_md_url, "checked_urls": checked_urls},
        )

    return {
        "domain": domain,
        "contacts": contacts,
        "pgpkey": pgpkey,
        "pgp_fingerprint": pgp_fingerprint,
        "pgp_key_id": pgp_key_id,
        "pgp_details": pgp_details,
        "expires_utc": parsed_sec["expires_utc"],
        "is_expired": parsed_sec["is_expired"],
        "policy_url": policies[0] if policies else (security_md_url or chosen_sec_url),
        "security_md_url": security_md_url,
        "parsed_fields": {
            "security_txt_url": chosen_sec_url,
            "security_txt_sha256": parsed_sec["raw_sha256"],
            "pgp_signed_security_txt": parsed_sec["pgp_signed_security_txt"],
            "canonical": parsed_sec["canonical"],
            "policies": policies,
            "encryption_urls": encryption_urls,
            "preferred_languages": parsed_sec["preferred_languages"],
            "acknowledgments": parsed_sec["acknowledgments"],
            "hiring": parsed_sec["hiring"],
            "csaf": parsed_sec["csaf"],
            "expires_missing": parsed_sec["expires_missing"],
            "corroborated_github_orgs": corroborated_orgs,
            "checked_urls": checked_urls,
        },
    }


def _classify_disclosure_route(contacts: list[str], pgpkey: str, pgp_fingerprint: str) -> tuple[str, list[str], list[str]]:
    emails = [c[len("mailto:") :] for c in contacts if c.lower().startswith("mailto:")]
    bounty_portals = [c for c in contacts if any(bd in c.lower() for bd in _BOUNTY_DOMAINS)]
    web_forms = [c for c in contacts if c.lower().startswith("https://") and c not in bounty_portals]
    if emails and pgpkey and pgp_fingerprint:
        route = "encrypted_email_pgp"
    elif bounty_portals and emails:
        route = "bounty_portal_and_email"
    elif bounty_portals:
        route = "bounty_portal"
    elif emails:
        route = "direct_security_email"
    elif web_forms:
        route = "web_intake_form"
    else:
        route = "security_policy_only"
    return route, emails, bounty_portals + web_forms


def _validate_payout_address(raw: Any) -> str:
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str):
        raise ValidationFailure("INVALID_PAYOUT_ADDRESS", "payout_address must be a 0x EVM address string")
    addr = raw.strip()
    if not _EVM_ADDR_RE.match(addr) or addr.lower() == _ZERO_EVM_ADDR:
        raise ValidationFailure("INVALID_PAYOUT_ADDRESS", f"Invalid or zero EVM payout_address: {addr!r}")
    return addr


def _build_private_disclosure_draft(
    *,
    domain: str,
    mode: str,
    route: str,
    emails: list[str],
    portals: list[str],
    pgpkey: str,
    pgp_fingerprint: str,
    finding_summary: Mapping[str, Any],
    payout_address: str,
    encrypt_with_pgp: bool,
) -> dict[str, Any]:
    title = str(finding_summary.get("title") or "Coordinated Vulnerability Disclosure Inquiry").strip()[:160]
    severity = str(finding_summary.get("severity") or "UNSPECIFIED").strip().upper()[:32]
    affected = str(finding_summary.get("affected_component") or finding_summary.get("target") or domain).strip()[:200]
    summary = str(finding_summary.get("summary") or finding_summary.get("description") or "").strip()[:2000]
    impact = str(finding_summary.get("impact") or "").strip()[:1000]
    remediation = str(finding_summary.get("remediation") or "").strip()[:1000]
    cvss = str(finding_summary.get("cvss_vector") or "").strip()[:120]
    disclosure_days = max(7, min(int(finding_summary.get("disclosure_timeline_days") or 90), 180))

    lines = [
        f"Subject: [PRIVATE CVD] {domain} — {title} ({severity})",
        "",
        "PRIVACY & COORDINATED DISCLOSURE NOTICE:",
        "This communication is transmitted strictly via private vendor security channels in alignment with",
        "RFC 9116, EU Cyber Resilience Act (EU) 2024/2847 Art. 14, and NIS2 CVD timelines. No unpatched",
        "details or weaponized exploit material are published externally.",
        "",
        f"- Target Domain      : {domain}",
        f"- Affected Component : {affected}",
        f"- Assessed Severity  : {severity}" + (f" ({cvss})" if cvss else ""),
        f"- Embargo Window     : {disclosure_days} days coordinated remediation",
    ]
    if payout_address:
        lines.append(f"- Bounty Payout Addr : {payout_address} (Base/EVM)")
    if summary:
        lines.extend(["", "## Technical Summary", summary])
    if impact:
        lines.extend(["", "## Security Impact", impact])
    if remediation:
        lines.extend(["", "## Recommended Remediation", remediation])
    lines.append("")
    body_markdown = "\n".join(lines)

    pgp_encrypted_armored: Optional[str] = None
    pgp_encryption_status = "not_requested"
    if mode in ("package_draft", "send_private"):
        if pgpkey and pgp_fingerprint and encrypt_with_pgp:
            pgp_encrypted_armored, pgp_encryption_status = _try_gpg_encrypt_armored(pgpkey, body_markdown, pgp_fingerprint)
        elif not pgpkey:
            pgp_encryption_status = "no_pgp_key_published"

    return {
        "mode": mode,
        "framework": "RFC_9116 + EU_CRA_2024_2847_Art14 + NIS2_CVD",
        "private_only_redline": True,
        "public_0day_dump_prohibited": True,
        "target_route": route,
        "recipients_email": emails,
        "recipients_portal": portals,
        "primary_recipient_email": emails[0] if emails else "",
        "payout_address": payout_address,
        "subject": f"[PRIVATE CVD] {domain} — {title} ({severity})",
        "draft_body_markdown": body_markdown,
        "draft_body_sha256": sha256_hex(body_markdown.encode("utf-8")),
        "pgp_fingerprint": pgp_fingerprint,
        "pgp_encryption_status": pgp_encryption_status,
        "pgp_encrypted_armored": pgp_encrypted_armored,
        "cra_art14_sla_schedule": {"early_warning_hours": 24, "vulnerability_notification_hours": 72, "coordinated_embargo_days": disclosure_days},
        "agentmail_dispatch": {"card_id": AGENTMAIL_CARD_ID, "sent": False, "reason": "discover_or_package_draft_only" if mode != "send_private" else "pending_dispatch"},
    }


def resolve_and_package_disclosure(
    inputs: Mapping[str, Any],
    *,
    dns_resolver: Optional[DnsResolverFn] = None,
    http_getter: Optional[HttpGetFn] = None,
    http_poster: Optional[HttpPostFn] = None,
    bazaar_caller: Optional[BazaarCallerFn] = None,
    cache: Optional[ArchiveCache] = None,
    primary_key_dir: Optional[Path] = None,
    counterparty_key_dir: Optional[Path] = None,
) -> dict[str, Any]:
    if not isinstance(inputs, Mapping):
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_INPUT", "paid_micros": 0}
    req = {k: v for k, v in inputs.items() if not str(k).startswith("_")}
    if not req:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "EMPTY_INPUT", "paid_micros": 0}
    unknown = sorted(str(k) for k in req.keys() if k not in ALLOWED_INPUT_KEYS)
    if unknown:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "UNKNOWN_INPUT_KEYS", "detail": f"Unsupported keys: {', '.join(unknown[:10])}", "paid_micros": 0}

    try:
        domain = normalize_public_domain(req.get("domain"), dns_resolver=dns_resolver)
        payout_address = _validate_payout_address(req.get("payout_address"))
    except ValidationFailure as vf:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": vf.code, "detail": vf.detail, "paid_micros": 0}

    mode = str(req.get("mode") or "discover").strip().lower()
    if mode not in VALID_MODES:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_MODE", "paid_micros": 0}

    finding_raw = req.get("finding_summary")
    if finding_raw is not None and not isinstance(finding_raw, Mapping):
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_FINDING_SUMMARY", "paid_micros": 0}
    finding_summary = dict(finding_raw) if isinstance(finding_raw, Mapping) else {}

    include_tsa = req.get("include_tsa", True)
    if not isinstance(include_tsa, bool):
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_BOOL", "paid_micros": 0}
    tsa_mode = str(req.get("tsa_mode") or "auto").strip().lower()
    if tsa_mode not in VALID_TSA_MODES:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_TSA_MODE", "paid_micros": 0}
    tsa_budget_micros = req.get("tsa_budget_micros")
    if tsa_budget_micros is not None and (isinstance(tsa_budget_micros, bool) or not isinstance(tsa_budget_micros, int) or tsa_budget_micros < 0):
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_TSA_BUDGET", "paid_micros": 0}

    encrypt_with_pgp = bool(req.get("encrypt_with_pgp", mode in ("package_draft", "send_private")))
    bypass_cache = bool(req.get("bypass_cache", False) or req.get("force_live", False))
    ttl_sec = max(60, min(int(req.get("cache_ttl_sec") or DEFAULT_ARCHIVE_TTL_SEC), 2_592_000))
    nonce = str(req.get("nonce") or "").strip()[:128]
    expected_sha = req.get("expected_payload_sha256")
    if expected_sha is not None:
        if not isinstance(expected_sha, str) or not _HEX64_RE.match(expected_sha.strip()):
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_EXPECTED_SHA256", "paid_micros": 0}
        expected_sha = expected_sha.strip().lower()

    recipient_override = str(req.get("recipient_email") or "").strip()
    if mode == "send_private":
        if req.get("confirm_send_private") is not True:
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "CONFIRM_SEND_PRIVATE_REQUIRED", "paid_micros": 0}
        if not str(finding_summary.get("title") or "").strip() or not str(finding_summary.get("summary") or finding_summary.get("description") or finding_summary.get("impact") or "").strip():
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "MISSING_FINDING_SUMMARY", "paid_micros": 0}

    archive = cache or ArchiveCache()
    cache_key = ArchiveCache.make_key(domain=domain, mode=mode, finding_summary=finding_summary, payout_address=payout_address, encrypt_with_pgp=encrypt_with_pgp)
    if mode != "send_private" and not bypass_cache:
        cached = archive.get(cache_key)
        if isinstance(cached, dict) and cached.get("ok"):
            out = json.loads(json.dumps(cached))
            out["archive_cache_hit"] = True
            out["paid_micros"] = CACHE_HIT_PRICE_MICROS
            out["archive_cache"] = {"hit": True, "ttl_sec": ttl_sec, "discount_pct": 90, "effective_price_micros": CACHE_HIT_PRICE_MICROS, "original_receipt_id": out.get("receipt_id", "")}
            return out

    getter = http_getter or _build_default_http_get(dns_resolver=dns_resolver)
    try:
        evidence = _discover_domain_evidence(domain, getter=getter, dns_resolver=dns_resolver)
    except ValidationFailure as vf:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": vf.code, "detail": vf.detail, "paid_micros": 0, **vf.extra}

    route, emails, portals = _classify_disclosure_route(evidence["contacts"], evidence["pgpkey"], evidence["pgp_fingerprint"])
    payload_pkg = _build_private_disclosure_draft(
        domain=domain,
        mode=mode,
        route=route,
        emails=emails,
        portals=portals,
        pgpkey=evidence["pgpkey"],
        pgp_fingerprint=evidence["pgp_fingerprint"],
        finding_summary=finding_summary,
        payout_address=payout_address,
        encrypt_with_pgp=encrypt_with_pgp,
    )

    used_cards: list[str] = []
    spend_micros = 0
    if mode == "send_private":
        if not emails:
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": "NO_VERIFIED_EMAIL_ROUTE", "paid_micros": 0}
        target_email = emails[0]
        if recipient_override:
            if recipient_override.lower() not in {e.lower() for e in emails}:
                return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": "RECIPIENT_NOT_IN_VERIFIED_CONTACTS", "paid_micros": 0}
            target_email = recipient_override
        send_text = payload_pkg.get("pgp_encrypted_armored") or payload_pkg["draft_body_markdown"]
        caller = bazaar_caller or _default_bazaar_caller
        idem_send = f"pd011-send-{sha256_hex(canonical_json({'domain': domain, 'to': target_email, 'sub': payload_pkg['subject']}))[:16]}"
        am_res = caller(AGENTMAIL_CARD_ID, {"action": "send", "to": target_email, "subject": payload_pkg["subject"], "text": send_text}, AGENTMAIL_PRICE_MICROS, idem_send)
        if not am_res.get("ok"):
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": "AGENTMAIL_SEND_FAILED", "detail": str(am_res.get("error") or am_res.get("outcome"))[:200], "paid_micros": 0}
        used_cards.append(AGENTMAIL_CARD_ID)
        spend_micros += int(am_res.get("paid_micros") or 0)
        am_out = am_res.get("output") if isinstance(am_res.get("output"), dict) else {}
        payload_pkg["agentmail_dispatch"] = {"card_id": AGENTMAIL_CARD_ID, "sent": True, "to": target_email, "encrypted_body_used": bool(payload_pkg.get("pgp_encrypted_armored")), "bazaar_run_id": str(am_res.get("run_id") or ""), "message_id": str(am_out.get("message_id") or ""), "thread_id": str(am_out.get("thread_id") or "")}

    core_payload = {
        "schema": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "domain": domain,
        "mode": mode,
        "contacts": evidence["contacts"],
        "pgpkey_sha256": sha256_hex(evidence["pgpkey"].encode("utf-8")) if evidence["pgpkey"] else "",
        "pgp_fingerprint": evidence["pgp_fingerprint"],
        "pgp_key_id": evidence["pgp_key_id"],
        "expires_utc": evidence["expires_utc"],
        "is_expired": evidence["is_expired"],
        "policy_url": evidence["policy_url"],
        "security_md_url": evidence["security_md_url"],
        "disclosure_route": route,
        "draft_body_sha256": payload_pkg["draft_body_sha256"],
        "payout_address": payout_address,
    }
    payload_sha256 = sha256_hex(canonical_json(core_payload))
    if expected_sha and expected_sha != payload_sha256:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": "TAMPERED_PAYLOAD_DIGEST", "paid_micros": 0}
    receipt_id = f"rfc9116_{payload_sha256[:16]}"

    ephemeral_td = None
    if primary_key_dir is not None and counterparty_key_dir is not None:
        p_kdir, cp_kdir = Path(primary_key_dir), Path(counterparty_key_dir)
    else:
        ephemeral_td = tempfile.TemporaryDirectory(prefix="pd011_keys_")
        p_kdir, cp_kdir = Path(ephemeral_td.name) / PRIMARY_ROLE, Path(ephemeral_td.name) / COUNTERPARTY_ROLE

    try:
        cert = cosign_attestation(ADAPTER_NAME, domain, core_payload, primary_role=PRIMARY_ROLE, primary_key_dir=p_kdir, counterparty_role=COUNTERPARTY_ROLE, counterparty_key_dir=cp_kdir, nonce=nonce)
        cert, tsa_meta = resolve_tsa_stamp(cert, include_tsa=include_tsa, tsa_mode=tsa_mode, tsa_budget_micros=tsa_budget_micros, bazaar_caller=bazaar_caller, http_poster=http_poster)
        verified_ok, verify_reason = verify_cosigned_attestation(cert, expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE))
        if not verified_ok:
            return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "domain": domain, "error": "SELF_VERIFY_FAILED", "detail": verify_reason, "paid_micros": 0}
    finally:
        if ephemeral_td is not None:
            ephemeral_td.cleanup()

    for uc in tsa_meta["used_cards"]:
        if uc not in used_cards:
            used_cards.append(uc)
    spend_micros += int(tsa_meta["spend_micros"])

    p_info, cp_info = cert["primary"], cert["counterparty"]
    result: dict[str, Any] = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "card_id": CARD_ID,
        "hand_id": HAND_ID,
        "domain": domain,
        "contacts": evidence["contacts"],
        "pgpkey": evidence["pgpkey"],
        "pgp_fingerprint": evidence["pgp_fingerprint"],
        "pgp_key_id": evidence["pgp_key_id"],
        "pgp_details": evidence["pgp_details"],
        "expires_utc": evidence["expires_utc"],
        "is_expired": evidence["is_expired"],
        "policy_url": evidence["policy_url"],
        "security_md_url": evidence["security_md_url"],
        "disclosure_route": route,
        "private_disclosure_payload": payload_pkg,
        "receipt_id": receipt_id,
        "payload_sha256": cert["payload_sha256"],
        "witness": {
            "ed25519": {
                "schema": cert["schema"],
                "distinct_keys_verified": True,
                "self_verified": True,
                "verify_reason": verify_reason,
                "cert_id": cert["cert_id"],
                "issued_at": cert["issued_at"],
                "nonce": cert["nonce"],
                "primary_role": p_info["role"],
                "primary_key_fingerprint": p_info["key_fingerprint"],
                "primary_envelope_sha256": p_info["envelope_sha256"],
                "primary_signature_b64": p_info["signature_b64"],
                "primary_pub_key_pem": p_info["pub_key_pem"],
                "counterparty_role": cp_info["role"],
                "counterparty_key_fingerprint": cp_info["key_fingerprint"],
                "counterparty_envelope_sha256": cp_info["envelope_sha256"],
                "counterparty_signature_b64": cp_info["signature_b64"],
                "counterparty_pub_key_pem": cp_info["pub_key_pem"],
            },
            "rfc3161_tsa": cert["rfc3161_tsa"],
            "certificate": cert,
        },
        "parsed_fields": evidence["parsed_fields"],
        "hypergraph_composition": {"used_cards": used_cards, "spend_micros": spend_micros, "tsa_fallback_chain": tsa_meta["fallback_chain"], "agentmail_used": AGENTMAIL_CARD_ID in used_cards},
        "archive_cache_hit": False,
        "archive_cache": {"hit": False, "ttl_sec": ttl_sec, "discount_pct": 0, "effective_price_micros": LIST_PRICE_MICROS},
        "paid_micros": LIST_PRICE_MICROS,
        "issued_at_utc": utc_now_iso(),
    }
    if mode != "send_private":
        archive.put(cache_key, domain=domain, mode=mode, ttl_sec=ttl_sec, result=result)
    return result


def verify_disclosure_receipt(doc: Mapping[str, Any], *, ca_file: Optional[Path] = None) -> tuple[bool, str, dict[str, Any]]:
    if not isinstance(doc, Mapping):
        return False, "NOT_A_JSON_OBJECT", {}
    witness = doc.get("witness")
    if isinstance(witness, Mapping) and isinstance(witness.get("certificate"), Mapping):
        cert = dict(witness["certificate"])
        full_doc: Optional[Mapping[str, Any]] = doc
    elif doc.get("schema") == COSIGN_SCHEMA:
        cert = dict(doc)
        full_doc = None
    else:
        return False, "MISSING_WITNESS_CERTIFICATE", {}
    ok_sig, reason_sig = verify_cosigned_attestation(cert, expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE), ca_file=ca_file)
    if not ok_sig:
        return False, reason_sig, {}
    payload = cert.get("payload")
    if not isinstance(payload, Mapping) or payload.get("schema") != SCHEMA_VERSION:
        return False, "UNSUPPORTED_PD011_PAYLOAD_SCHEMA", {}
    if full_doc is not None:
        if not full_doc.get("ok") or full_doc.get("payload_sha256") != cert["payload_sha256"]:
            return False, "TOP_LEVEL_PAYLOAD_SHA256_MISMATCH", {}
        if full_doc.get("receipt_id") != f"rfc9116_{cert['payload_sha256'][:16]}":
            return False, "RECEIPT_ID_MISMATCH", {}
        for k in ("domain", "pgp_fingerprint", "expires_utc", "is_expired", "policy_url", "security_md_url", "disclosure_route", "contacts"):
            if full_doc.get(k) != payload.get(k):
                return False, f"TOP_LEVEL_FIELD_TAMPERED:{k}", {}
    tsa = cert.get("rfc3161_tsa") or {}
    tsr_b64 = tsa.get("tsr_der_b64")
    if tsr_b64:
        try:
            tsr_bytes = base64.b64decode(str(tsr_b64), validate=True)
        except Exception:
            return False, "INVALID_TSR_BASE64", {}
        if sha256_hex(tsr_bytes) != tsa.get("tsr_sha256"):
            return False, "TSR_SHA256_MISMATCH", {}
        ok_tsr, info = _inspect_tsr_der(tsr_bytes, cert["payload_sha256"])
        if not ok_tsr:
            return False, f"TSR_VERIFY_FAILED:{info.get('reason')}", {}
    return True, "VERIFIED_PD011_RFC9116_DISCLOSURE_WITNESS", {"receipt_id": f"rfc9116_{cert['payload_sha256'][:16]}", "domain": payload.get("domain"), "payload_sha256": cert["payload_sha256"]}


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stateless Causal Hand entrypoint invoked by `bazaar-hand-runner`."""
    context = dict(ctx or {})
    kwargs: dict[str, Any] = {}
    for k in ("dns_resolver", "http_getter", "http_poster", "bazaar_caller", "cache", "primary_key_dir", "counterparty_key_dir"):
        if context.get(k) is not None:
            kwargs[k] = context[k]
    return resolve_and_package_disclosure(dict(inputs or {}), **kwargs)
