"""Pure-stdlib Bilateral Distinct-Key Ed25519 + RFC 3161 TSQ/TSR Helper (`sovereign.cosign.v1`)."""

from __future__ import annotations

import base64
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

COSIGN_SCHEMA = "sovereign.cosign.v1"
RFC3161_SCHEMA = "rfc3161.tsq.v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ROLE_SAFE_RE = re.compile(r"[^a-z0-9_-]+")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize_role(role: str) -> str:
    slug = _ROLE_SAFE_RE.sub("_", role.strip().lower()).strip("_")
    if not slug:
        raise ValueError("Signer role must contain at least one alphanumeric character")
    return slug


def ensure_named_ed25519_keypair(key_dir: Path, role: str) -> tuple[Path, Path, str]:
    role_slug = sanitize_role(role)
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
                    subprocess.run(
                        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                        check=True,
                        capture_output=True,
                    )
                    os.chmod(priv, 0o600)
                    subprocess.run(
                        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                        check=True,
                        capture_output=True,
                    )
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    pub_bytes = pub.read_bytes()
    return priv, pub, sha256_hex(pub_bytes)[:16]


def sign_bytes_ed25519(data: bytes, priv_key_path: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="cb_cosign_") as td:
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        msg_path.write_bytes(data)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_key_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_path.read_bytes()).decode("ascii")


def verify_bytes_ed25519(data: bytes, signature_b64: str, pub_key_pem: str) -> tuple[bool, str]:
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False, "invalid_signature_base64"

    with tempfile.TemporaryDirectory(prefix="cb_covrfy_") as td:
        pub_path = Path(td) / "pub.pem"
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        pub_path.write_bytes(pub_key_pem.encode("utf-8"))
        msg_path.write_bytes(data)
        sig_path.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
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
            after_offset = line.split(" - ", 1)[1]
            hex_part = after_offset[:47].replace("-", " ")
            for tok in hex_part.split():
                if len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
                    hex_chunks.append(tok.lower())
    return hash_alg, ("".join(hex_chunks) if hex_chunks else None), nonce_hex


def build_rfc3161_tsq(digest_hex: str, *, include_nonce: bool = False, include_cert: bool = True) -> dict[str, Any]:
    norm_digest = digest_hex.strip().lower()
    if not _HEX64_RE.match(norm_digest):
        raise ValueError("digest_hex must be a 64-character lowercase SHA-256 hex digest")
    cmd = ["openssl", "ts", "-query", "-digest", norm_digest, "-sha256"]
    if include_cert:
        cmd.append("-cert")
    if not include_nonce:
        cmd.append("-no_nonce")
    with tempfile.TemporaryDirectory(prefix="cb_tsq_") as td:
        tsq_path = Path(td) / "request.tsq"
        cmd.extend(["-out", str(tsq_path)])
        subprocess.run(cmd, check=True, capture_output=True)
        tsq_bytes = tsq_path.read_bytes()
        inspect = subprocess.run(
            ["openssl", "ts", "-query", "-in", str(tsq_path), "-text"],
            check=True,
            capture_output=True,
            text=True,
        )
    hash_alg, msg_hex, nonce_hex = _parse_openssl_tsq_text(inspect.stdout)
    if hash_alg != "sha256" or msg_hex != norm_digest:
        raise RuntimeError(f"OpenSSL TSQ self-check failed: alg={hash_alg}, parsed_digest={msg_hex}")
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


def attach_rfc3161_tsr(anchor: dict[str, Any], tsr_bytes: bytes, *, tsa_url: str = "") -> dict[str, Any]:
    updated = dict(anchor)
    updated["tsr_der_b64"] = base64.b64encode(tsr_bytes).decode("ascii")
    updated["tsr_sha256"] = sha256_hex(tsr_bytes)
    updated["tsa_url"] = tsa_url or updated.get("tsa_url")
    return updated


def verify_rfc3161_anchor(anchor: dict[str, Any], expected_digest_hex: str) -> tuple[bool, str]:
    for k in ("schema", "hash_algorithm", "message_imprint_sha256", "tsq_der_b64", "tsq_sha256"):
        if k not in anchor:
            return False, f"rfc3161_missing_field:{k}"
    if anchor["schema"] != RFC3161_SCHEMA:
        return False, "rfc3161_unsupported_schema"
    norm_expected = expected_digest_hex.strip().lower()
    if str(anchor["message_imprint_sha256"]).lower() != norm_expected:
        return False, "rfc3161_digest_mismatch"
    try:
        tsq_bytes = base64.b64decode(str(anchor["tsq_der_b64"]), validate=True)
    except Exception:
        return False, "rfc3161_invalid_tsq_base64"
    if sha256_hex(tsq_bytes) != anchor["tsq_sha256"]:
        return False, "rfc3161_tsq_sha256_mismatch"
    if bytes.fromhex(norm_expected) not in tsq_bytes:
        return False, "rfc3161_der_digest_missing"
    with tempfile.TemporaryDirectory(prefix="cb_tsvrfy_") as td:
        tsq_path = Path(td) / "request.tsq"
        tsq_path.write_bytes(tsq_bytes)
        inspect = subprocess.run(["openssl", "ts", "-query", "-in", str(tsq_path), "-text"], capture_output=True, text=True)
        if inspect.returncode != 0:
            return False, "rfc3161_openssl_tsq_invalid"
        hash_alg, msg_hex, _ = _parse_openssl_tsq_text(inspect.stdout)
        if hash_alg != "sha256" or msg_hex != norm_expected:
            return False, "rfc3161_tsq_imprint_mismatch"
    return True, "VERIFIED_RFC3161_TSQ_OFFLINE"


def _primary_envelope_bytes(cert: dict[str, Any]) -> bytes:
    primary = cert["primary"]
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
            "primary_role": primary["role"],
            "primary_key_fingerprint": primary["key_fingerprint"],
            "expected_counterparty_role": cert["expected_counterparty_role"],
        }
    )


def _counterparty_envelope_bytes(cert: dict[str, Any]) -> bytes:
    primary = cert["primary"]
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
            "primary_envelope_sha256": primary["envelope_sha256"],
            "primary_signature_sha256": sha256_hex(str(primary["signature_b64"]).encode("ascii")),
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
    deterministic_tsq: bool = True,
) -> dict[str, Any]:
    p_role = sanitize_role(primary_role)
    cp_role = sanitize_role(counterparty_role)
    p_priv, p_pub, p_fp = ensure_named_ed25519_keypair(primary_key_dir, p_role)
    cp_priv, cp_pub, cp_fp = ensure_named_ed25519_keypair(counterparty_key_dir, cp_role)
    if p_fp == cp_fp:
        raise ValueError("same_key_self_cosign_forbidden: counterparty key must differ from primary key")

    payload_hash = sha256_hex(canonical_json(payload))
    tsa_anchor = build_rfc3161_tsq(payload_hash, include_nonce=not deterministic_tsq, include_cert=True)
    issued_at = utc_now_iso()
    full_nonce = f"{nonce}|{tsa_anchor['tsq_sha256']}" if nonce else tsa_anchor["tsq_sha256"]
    cert_id = f"{adapter.upper()}-{payload_hash[:12].upper()}"

    cert: dict[str, Any] = {
        "schema": COSIGN_SCHEMA,
        "status": "BILATERAL_COSIGNED",
        "cert_id": cert_id,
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
    cert["primary"]["signature_b64"] = sign_bytes_ed25519(p_env, p_priv)

    cp_env = _counterparty_envelope_bytes(cert)
    cert["counterparty"]["envelope_sha256"] = sha256_hex(cp_env)
    cert["counterparty"]["signature_b64"] = sign_bytes_ed25519(cp_env, cp_priv)
    return cert


def verify_cosigned_attestation(
    cert: dict[str, Any],
    *,
    require_distinct_keys: bool = True,
    expected_roles: tuple[str, str] | None = None,
) -> tuple[bool, str]:
    for k in (
        "schema",
        "cert_id",
        "adapter",
        "subject",
        "issued_at",
        "nonce",
        "payload_sha256",
        "expected_counterparty_role",
        "rfc3161_tsa",
        "primary",
        "counterparty",
        "payload",
    ):
        if k not in cert:
            return False, f"missing_field:{k}"
    if cert["schema"] != COSIGN_SCHEMA:
        return False, "unsupported_cosign_schema"
    recomputed = sha256_hex(canonical_json(cert["payload"]))
    if recomputed != cert["payload_sha256"]:
        return False, "payload_sha256_mismatch"
    ok_tsa, reason_tsa = verify_rfc3161_anchor(cert["rfc3161_tsa"], recomputed)
    if not ok_tsa:
        return False, reason_tsa

    primary = cert["primary"]
    cp = cert["counterparty"]
    if not isinstance(primary, dict) or not isinstance(cp, dict):
        return False, "invalid_signer_section"
    if cert.get("status") != "BILATERAL_COSIGNED":
        return False, "not_bilateral_cosigned"
    if cp.get("role") != cert["expected_counterparty_role"]:
        return False, "counterparty_role_mismatch"
    if expected_roles is not None:
        if primary.get("role") != sanitize_role(expected_roles[0]) or cp.get("role") != sanitize_role(expected_roles[1]):
            return False, "expected_roles_mismatch"

    p_pub = str(primary.get("pub_key_pem") or "")
    cp_pub = str(cp.get("pub_key_pem") or "")
    if sha256_hex(p_pub.encode("utf-8"))[:16] != primary.get("key_fingerprint"):
        return False, "primary_key_fingerprint_mismatch"
    if sha256_hex(cp_pub.encode("utf-8"))[:16] != cp.get("key_fingerprint"):
        return False, "counterparty_key_fingerprint_mismatch"
    if require_distinct_keys and cp.get("key_fingerprint") == primary.get("key_fingerprint"):
        return False, "same_key_self_cosign_forbidden"

    p_env = _primary_envelope_bytes(cert)
    if sha256_hex(p_env) != primary.get("envelope_sha256"):
        return False, "primary_envelope_sha256_mismatch"
    ok_p, msg_p = verify_bytes_ed25519(p_env, str(primary.get("signature_b64") or ""), p_pub)
    if not ok_p:
        return False, f"primary_{msg_p}"

    cp_env = _counterparty_envelope_bytes(cert)
    if sha256_hex(cp_env) != cp.get("envelope_sha256"):
        return False, "counterparty_envelope_sha256_mismatch"
    ok_cp, msg_cp = verify_bytes_ed25519(cp_env, str(cp.get("signature_b64") or ""), cp_pub)
    if not ok_cp:
        return False, f"counterparty_{msg_cp}"

    return True, "VERIFIED_BILATERAL_ED25519_RFC3161"
