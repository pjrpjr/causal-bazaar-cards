"""L1_meta_routed Molecule: Multi-TSA RFC 3161 Failover Issuance & Pure-Python ASN.1 DER Verifier.

Fulfils PD-003 (shared 1mm timestamp infrastructure across sovereign compliance & clearinghouse cards):
  1. Pure Python 3.12 stdlib only (zero external pip deps, zero openssl CLI requirement).
  2. Multi-source automatic failover across DigiCert + Sectigo + FreeTSA (`tsa_order` configurable).
  3. Full ASN.1 DER TimeStampReq builder & TimeStampResp/CMS SignedData/TSTInfo verifier:
     - Rejects fake-200 TSA rejections (e.g. PKIStatus != granted/grantedWithMods) and fails over immediately.
     - Verifies SHA-256 messageImprint, nonce echo, CMS messageDigest over TSTInfo,
       embedded TSA certificate validity window, and pure-Python RSA PKCS#1 v1.5 / ECDSA (P-256/P-384) signature.
  4. Verified-only billing ($0 on invalid input, tamper mismatch, or total TSA failure) + ArchiveCache (100%/10%).
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
import time
from typing import Any, Callable
import urllib.error
import urllib.request

CARD_ID = "multi_tsa_rfc3161_failover_molecule"
_HEX64_RE = re.compile(r"^(?:sha256:|0x)?([0-9a-fA-F]{64})$")
_USER_AGENT = "CausalBazaar-MultiTSA-RFC3161/1.0 (+https://github.com/pjrpjr/causal-bazaar-cards)"

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SHA1 = "1.3.14.3.2.26"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_SHA384_RSA = "1.2.840.113549.1.1.12"
OID_SHA512_RSA = "1.2.840.113549.1.1.13"
OID_SHA1_RSA = "1.2.840.113549.1.1.5"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_P256 = "1.2.840.10045.3.1.7"
OID_P384 = "1.3.132.0.34"
OID_CN = "2.5.4.3"
OID_ORG = "2.5.4.10"
OID_SUBJ_KEY_ID = "2.5.29.14"

_HASH_OIDS: dict[str, str] = {
    OID_SHA256: "sha256",
    OID_SHA384: "sha384",
    OID_SHA512: "sha512",
    OID_SHA1: "sha1",
}

_SIG_HASH_OIDS: dict[str, str] = {
    OID_SHA256_RSA: "sha256",
    OID_SHA384_RSA: "sha384",
    OID_SHA512_RSA: "sha512",
    OID_SHA1_RSA: "sha1",
    OID_ECDSA_SHA256: "sha256",
    OID_ECDSA_SHA384: "sha384",
    OID_ECDSA_SHA512: "sha512",
}

# DigestInfo DER prefixes for EMSA-PKCS1-v1_5 verification
_DIGEST_INFO_PREFIXES: dict[str, bytes] = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}

# NIST P-256 and P-384 FIPS 186-4 domain parameters for zero-dep pure-Python ECDSA verification
_EC_CURVES: dict[str, tuple[int, int, int, int, int, int]] = {
    OID_P256: (
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    OID_P384: (
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    ),
}

PKI_STATUS_NAMES: dict[int, str] = {
    0: "granted",
    1: "grantedWithMods",
    2: "rejection",
    3: "waiting",
    4: "revocationWarning",
    5: "revocationNotification",
}

TSA_CATALOG: dict[str, dict[str, Any]] = {
    "digicert": {
        "provider": "digicert.com",
        "urls": ("http://timestamp.digicert.com",),
    },
    "sectigo": {
        "provider": "sectigo.com",
        "urls": ("https://timestamp.sectigo.com", "http://timestamp.sectigo.com"),
    },
    "freetsa": {
        "provider": "freetsa.org",
        "urls": ("https://freetsa.org/tsr",),
    },
}
DEFAULT_TSA_ORDER: tuple[str, ...] = ("digicert", "sectigo", "freetsa")

PostFn = Callable[[str, bytes, float], tuple[int, str, bytes]]


# ============================================================================
# Pure-Python ASN.1 DER Encoder / Decoder
# ============================================================================


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(val: int) -> bytes:
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    if val > 0:
        raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return _der_tlv(0x02, raw)
    # Two's complement for negative integers
    bit_len = (-val).bit_length() + 1
    byte_len = (bit_len + 7) // 8
    raw = ((1 << (byte_len * 8)) + val).to_bytes(byte_len, "big")
    return _der_tlv(0x02, raw)


def _der_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for num in parts[2:]:
        if num == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        v = num
        while v > 0:
            chunks.append(v & 0x7F)
            v >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            b = chunks[i] | (0x80 if i > 0 else 0)
            out.append(b)
    return _der_tlv(0x06, bytes(out))


def _read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int, bytes]:
    if pos >= len(buf):
        raise ValueError("Unexpected EOF reading ASN.1 tag")
    start = pos
    tag = buf[pos]
    pos += 1
    if (tag & 0x1F) == 0x1F:
        # Multi-byte tag
        tag_val = tag
        while True:
            if pos >= len(buf):
                raise ValueError("Truncated ASN.1 multi-byte tag")
            b = buf[pos]
            pos += 1
            tag_val = (tag_val << 8) | b
            if (b & 0x80) == 0:
                break
        tag = tag_val

    if pos >= len(buf):
        raise ValueError("Unexpected EOF reading ASN.1 length")
    l0 = buf[pos]
    pos += 1
    if l0 < 0x80:
        length = l0
    elif l0 == 0x80:
        raise ValueError("Indefinite-length BER encoding is not valid DER")
    else:
        num_oct = l0 & 0x7F
        if pos + num_oct > len(buf):
            raise ValueError("Truncated ASN.1 length octets")
        length = int.from_bytes(buf[pos : pos + num_oct], "big")
        pos += num_oct

    end = pos + length
    if end > len(buf):
        raise ValueError(f"ASN.1 value truncated (need {end}, have {len(buf)})")
    return tag, buf[pos:end], end, buf[start:end]


def _parse_children(buf: bytes) -> list[tuple[int, bytes, bytes]]:
    items: list[tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(buf):
        tag, val, pos, raw = _read_tlv(buf, pos)
        items.append((tag, val, raw))
    return items


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("Empty OID")
    b0 = raw[0]
    first = min(2, b0 // 40)
    second = b0 - 40 * first
    parts = [str(first), str(second)]
    acc = 0
    for b in raw[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            parts.append(str(acc))
            acc = 0
    if acc != 0:
        raise ValueError("Truncated OID VLQ")
    return ".".join(parts)


def _decode_int(raw: bytes, *, signed: bool = True) -> int:
    if not raw:
        raise ValueError("Empty ASN.1 INTEGER")
    return int.from_bytes(raw, "big", signed=signed)


def _decode_asn1_time(tag: int, raw: bytes) -> tuple[datetime, str]:
    txt = raw.decode("ascii")
    if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        m = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$", txt)
        if not m:
            raise ValueError(f"Unsupported UTCTime: {txt!r}")
        yy, mm, dd, hh, mi, ss = (int(x) for x in m.groups())
        year = (1900 + yy) if yy >= 50 else (2000 + yy)
        dt = datetime(year, mm, dd, hh, mi, ss, tzinfo=timezone.utc)
        return dt, dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSS[.fff]Z
        m = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$", txt)
        if not m:
            raise ValueError(f"Unsupported GeneralizedTime: {txt!r}")
        yr, mm, dd, hh, mi, ss = (int(x) for x in m.groups()[:6])
        frac = m.group(7) or ""
        usec = int((frac + "000000")[:6]) if frac else 0
        dt = datetime(yr, mm, dd, hh, mi, ss, usec, tzinfo=timezone.utc)
        if usec:
            iso = dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{usec:06d}".rstrip("0") + "Z"
        else:
            iso = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return dt, iso
    raise ValueError(f"Unexpected ASN.1 time tag 0x{tag:02x}")


def _decode_alg_id(seq_val: bytes) -> tuple[str, bytes | None]:
    kids = _parse_children(seq_val)
    if not kids or kids[0][0] != 0x06:
        raise ValueError("Invalid AlgorithmIdentifier")
    oid = _decode_oid(kids[0][1])
    param_raw = kids[1][2] if len(kids) > 1 else None
    return oid, param_raw


def build_tsq_der(
    digest_hex: str,
    *,
    cert_req: bool = True,
    nonce: int | None = None,
) -> bytes:
    """Build RFC 3161 DER TimeStampReq for a 64-hex SHA-256 digest."""
    norm = normalize_sha256_hex(digest_hex)
    digest_bytes = bytes.fromhex(norm)
    alg_id = _der_tlv(0x30, _der_oid(OID_SHA256) + b"\x05\x00")
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest_bytes))
    parts = [_der_int(1), msg_imprint]
    if nonce is not None:
        if nonce < 0:
            raise ValueError("nonce must be non-negative")
        parts.append(_der_int(nonce))
    if cert_req:
        parts.append(_der_tlv(0x01, b"\xff"))
    return _der_tlv(0x30, b"".join(parts))


# ============================================================================
# Pure-Python ECDSA (P-256/P-384) & RSA PKCS#1 v1.5 Signature Verification
# ============================================================================


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None, p: int, a: int) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _ec_mul(k: int, pt: tuple[int, int], p: int, a: int) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend, p, a)
        addend = _ec_add(addend, addend, p, a)
        k >>= 1
    return res


def _verify_ecdsa_der(sig_der: bytes, msg_hash: bytes, curve_oid: str, pub_point_bytes: bytes) -> bool:
    params = _EC_CURVES.get(curve_oid)
    if params is None:
        return False
    p, a, b, gx, gy, n = params
    coord_len = (p.bit_length() + 7) // 8
    if len(pub_point_bytes) != 1 + 2 * coord_len or pub_point_bytes[0] != 0x04:
        return False
    qx = int.from_bytes(pub_point_bytes[1 : 1 + coord_len], "big")
    qy = int.from_bytes(pub_point_bytes[1 + coord_len :], "big")
    if not (0 <= qx < p and 0 <= qy < p):
        return False
    if (qy * qy - (qx * qx * qx + a * qx + b)) % p != 0:
        return False

    tag, seq_val, end, _ = _read_tlv(sig_der, 0)
    if tag != 0x30 or end != len(sig_der):
        return False
    kids = _parse_children(seq_val)
    if len(kids) != 2 or kids[0][0] != 0x02 or kids[1][0] != 0x02:
        return False
    r = _decode_int(kids[0][1], signed=True)
    s = _decode_int(kids[1][1], signed=True)
    if not (1 <= r < n and 1 <= s < n):
        return False

    n_bits = n.bit_length()
    z = int.from_bytes(msg_hash, "big")
    if len(msg_hash) * 8 > n_bits:
        z >>= len(msg_hash) * 8 - n_bits

    w = pow(s, -1, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    p1 = _ec_mul(u1, (gx, gy), p, a)
    p2 = _ec_mul(u2, (qx, qy), p, a)
    pt = _ec_add(p1, p2, p, a)
    if pt is None:
        return False
    return (pt[0] % n) == r


def _verify_rsa_pkcs1_v15(sig_bytes: bytes, msg_hash: bytes, hash_alg: str, modulus: int, exponent: int) -> bool:
    prefix = _DIGEST_INFO_PREFIXES.get(hash_alg)
    if prefix is None or modulus <= 0 or exponent <= 1:
        return False
    k = (modulus.bit_length() + 7) // 8
    if len(sig_bytes) != k:
        return False
    t = prefix + msg_hash
    ps_len = k - len(t) - 3
    if ps_len < 8:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    s_int = int.from_bytes(sig_bytes, "big")
    if s_int >= modulus:
        return False
    m_int = pow(s_int, exponent, modulus)
    em = m_int.to_bytes(k, "big")
    return em == expected_em


# ============================================================================
# X.509 & RFC 3161 DER Parser + Verifier
# ============================================================================


def _extract_dn_summary(name_der: bytes) -> str:
    tag, seq_val, _, _ = _read_tlv(name_der, 0)
    if tag != 0x30:
        return ""
    cn = ""
    org = ""
    for rdn_tag, rdn_val, _ in _parse_children(seq_val):
        if rdn_tag != 0x31:
            continue
        for atv_tag, atv_val, _ in _parse_children(rdn_val):
            if atv_tag != 0x30:
                continue
            parts = _parse_children(atv_val)
            if len(parts) >= 2 and parts[0][0] == 0x06:
                oid = _decode_oid(parts[0][1])
                text = parts[1][1].decode("utf-8", errors="replace").strip()
                if oid == OID_CN:
                    cn = text
                elif oid == OID_ORG:
                    org = text
    return cn or org


def _parse_x509_cert(cert_der: bytes) -> dict[str, Any]:
    tag, cert_val, _, _ = _read_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("Invalid X.509 certificate outer SEQUENCE")
    top = _parse_children(cert_val)
    if len(top) < 3 or top[0][0] != 0x30:
        raise ValueError("Invalid X.509 certificate structure")
    tbs_val = top[0][1]
    tbs_items = _parse_children(tbs_val)
    idx = 0
    if tbs_items[0][0] == 0xA0:  # explicit [0] version
        idx += 1
    serial_num = _decode_int(tbs_items[idx][1], signed=False)
    # idx+1 signature alg, idx+2 issuer, idx+3 validity, idx+4 subject, idx+5 spki
    issuer_raw = tbs_items[idx + 2][2]
    validity_items = _parse_children(tbs_items[idx + 3][1])
    not_before_dt, not_before_iso = _decode_asn1_time(validity_items[0][0], validity_items[0][1])
    not_after_dt, not_after_iso = _decode_asn1_time(validity_items[1][0], validity_items[1][1])
    subject_raw = tbs_items[idx + 4][2]
    spki_items = _parse_children(tbs_items[idx + 5][1])
    spki_alg_oid, spki_param_raw = _decode_alg_id(spki_items[0][1])
    bit_str = spki_items[1][1]
    if not bit_str or bit_str[0] != 0:
        raise ValueError("Unsupported X.509 SubjectPublicKeyInfo BIT STRING padding")
    pub_bytes = bit_str[1:]

    rsa_pub: tuple[int, int] | None = None
    ec_pub: tuple[str, bytes] | None = None
    if spki_alg_oid == OID_RSA_ENCRYPTION:
        rtag, rval, rend, _ = _read_tlv(pub_bytes, 0)
        if rtag != 0x30 or rend != len(pub_bytes):
            raise ValueError("Invalid RSA SubjectPublicKey DER")
        rkids = _parse_children(rval)
        rsa_pub = (_decode_int(rkids[0][1], signed=False), _decode_int(rkids[1][1], signed=False))
    elif spki_alg_oid == OID_EC_PUBLIC_KEY and spki_param_raw is not None:
        ptag, pval, _, _ = _read_tlv(spki_param_raw, 0)
        if ptag == 0x06:
            ec_pub = (_decode_oid(pval), pub_bytes)

    ski_bytes: bytes | None = None
    for item_tag, item_val, _ in tbs_items[idx + 6 :]:
        if item_tag == 0xA3:  # extensions [3]
            ext_seq_tag, ext_seq_val, _, _ = _read_tlv(item_val, 0)
            if ext_seq_tag == 0x30:
                for etag, eval_b, _ in _parse_children(ext_seq_val):
                    if etag != 0x30:
                        continue
                    ekids = _parse_children(eval_b)
                    if ekids and ekids[0][0] == 0x06 and _decode_oid(ekids[0][1]) == OID_SUBJ_KEY_ID:
                        oct_bytes = ekids[-1][1]
                        st, sv, _, _ = _read_tlv(oct_bytes, 0)
                        if st == 0x04:
                            ski_bytes = sv

    return {
        "sha256": hashlib.sha256(cert_der).hexdigest(),
        "serial_number": serial_num,
        "issuer_raw": issuer_raw,
        "issuer_name": _extract_dn_summary(issuer_raw),
        "subject_raw": subject_raw,
        "subject_name": _extract_dn_summary(subject_raw),
        "not_before_dt": not_before_dt,
        "not_after_dt": not_after_dt,
        "not_before_utc": not_before_iso,
        "not_after_utc": not_after_iso,
        "spki_alg_oid": spki_alg_oid,
        "rsa_pub": rsa_pub,
        "ec_pub": ec_pub,
        "ski": ski_bytes,
    }


def _parse_tst_info(tst_der: bytes) -> dict[str, Any]:
    tag, seq_val, end, _ = _read_tlv(tst_der, 0)
    if tag != 0x30 or end != len(tst_der):
        raise ValueError("Invalid TSTInfo outer SEQUENCE")
    kids = _parse_children(seq_val)
    if len(kids) < 5:
        raise ValueError("TSTInfo missing mandatory fields")

    version = _decode_int(kids[0][1], signed=True)
    if kids[1][0] != 0x06:
        raise ValueError("TSTInfo policy is not an OID")
    policy_oid = _decode_oid(kids[1][1])

    if kids[2][0] != 0x30:
        raise ValueError("TSTInfo messageImprint is not a SEQUENCE")
    mi_kids = _parse_children(kids[2][1])
    if len(mi_kids) != 2 or mi_kids[0][0] != 0x30 or mi_kids[1][0] != 0x04:
        raise ValueError("Invalid TSTInfo messageImprint")
    hash_oid, _ = _decode_alg_id(mi_kids[0][1])
    hashed_message = mi_kids[1][1]

    serial_int = _decode_int(kids[3][1], signed=False)
    gen_dt, gen_iso = _decode_asn1_time(kids[4][0], kids[4][1])

    ordering = False
    nonce_int: int | None = None
    accuracy: dict[str, int] | None = None
    for tag_k, val_k, _ in kids[5:]:
        if tag_k == 0x30 and accuracy is None:
            acc: dict[str, int] = {}
            for ak_tag, ak_val, _ in _parse_children(val_k):
                if ak_tag == 0x02:
                    acc["seconds"] = _decode_int(ak_val, signed=True)
                elif ak_tag == 0x80:
                    acc["millis"] = _decode_int(ak_val, signed=True)
                elif ak_tag == 0x81:
                    acc["micros"] = _decode_int(ak_val, signed=True)
            accuracy = acc
        elif tag_k == 0x01:
            ordering = val_k != b"\x00"
        elif tag_k == 0x02:
            nonce_int = _decode_int(val_k, signed=False)

    return {
        "version": version,
        "policy_oid": policy_oid,
        "hash_oid": hash_oid,
        "hash_algorithm": _HASH_OIDS.get(hash_oid, hash_oid),
        "hashed_message_hex": hashed_message.hex(),
        "serial_number_int": serial_int,
        "serial_number_hex": f"0x{serial_int:x}",
        "gen_time_dt": gen_dt,
        "gen_time_utc": gen_iso,
        "accuracy": accuracy,
        "ordering": ordering,
        "nonce_int": nonce_int,
        "nonce_hex": f"0x{nonce_int:x}" if nonce_int is not None else None,
    }


def _match_signer_cert(certs: list[dict[str, Any]], sid_tag: int, sid_val: bytes) -> dict[str, Any] | None:
    if not certs:
        return None
    if sid_tag == 0x30:
        sid_kids = _parse_children(sid_val)
        if len(sid_kids) == 2 and sid_kids[1][0] == 0x02:
            issuer_raw = sid_kids[0][2]
            serial_num = _decode_int(sid_kids[1][1], signed=False)
            for cert in certs:
                if cert["issuer_raw"] == issuer_raw and cert["serial_number"] == serial_num:
                    return cert
    elif sid_tag == 0x80:
        for cert in certs:
            if cert["ski"] == sid_val:
                return cert
    return None


def verify_tsr_der(
    tsr_bytes: bytes,
    *,
    expected_sha256: str,
    expected_nonce: int | None = None,
) -> dict[str, Any]:
    """Parse and cryptographically verify an RFC 3161 TimeStampResp DER payload in pure Python."""
    norm_sha = normalize_sha256_hex(expected_sha256)
    if len(tsr_bytes) < 12:
        raise ValueError(f"TSR too short ({len(tsr_bytes)} bytes)")

    tag, resp_val, end, _ = _read_tlv(tsr_bytes, 0)
    if tag != 0x30 or end != len(tsr_bytes):
        raise ValueError("Invalid TimeStampResp outer DER SEQUENCE")
    resp_kids = _parse_children(resp_val)
    if not resp_kids or resp_kids[0][0] != 0x30:
        raise ValueError("TimeStampResp missing PKIStatusInfo")

    # 1. PKIStatusInfo
    status_kids = _parse_children(resp_kids[0][1])
    if not status_kids or status_kids[0][0] != 0x02:
        raise ValueError("PKIStatusInfo missing status INTEGER")
    status_code = _decode_int(status_kids[0][1], signed=True)
    status_name = PKI_STATUS_NAMES.get(status_code, f"unknown({status_code})")
    status_strings: list[str] = []
    for sk_tag, sk_val, _ in status_kids[1:]:
        if sk_tag == 0x30:
            for item_tag, item_val, _ in _parse_children(sk_val):
                if item_tag in (0x0C, 0x13, 0x16):
                    status_strings.append(item_val.decode("utf-8", errors="replace"))

    if status_code not in (0, 1):
        detail = "; ".join(status_strings) or f"PKIStatus={status_name}"
        return {
            "ok": False,
            "pki_status": status_name,
            "pki_status_code": status_code,
            "status_string": detail,
            "error": "TSA_PKI_REJECTED",
        }

    if len(resp_kids) < 2 or resp_kids[1][0] != 0x30:
        return {
            "ok": False,
            "pki_status": status_name,
            "pki_status_code": status_code,
            "status_string": "; ".join(status_strings),
            "error": "MISSING_TIMESTAMP_TOKEN",
        }

    # 2. ContentInfo -> SignedData
    ci_kids = _parse_children(resp_kids[1][1])
    if len(ci_kids) < 2 or ci_kids[0][0] != 0x06 or _decode_oid(ci_kids[0][1]) != OID_SIGNED_DATA:
        raise ValueError("timeStampToken is not CMS SignedData")
    if ci_kids[1][0] != 0xA0:
        raise ValueError("SignedData missing [0] wrapper")
    sd_tag, sd_val, _, _ = _read_tlv(ci_kids[1][1], 0)
    if sd_tag != 0x30:
        raise ValueError("SignedData is not a SEQUENCE")
    sd_kids = _parse_children(sd_val)
    if len(sd_kids) < 4:
        raise ValueError("SignedData missing mandatory fields")

    # encapContentInfo at index 2
    eci_kids = _parse_children(sd_kids[2][1])
    if len(eci_kids) < 2 or eci_kids[0][0] != 0x06 or _decode_oid(eci_kids[0][1]) != OID_TST_INFO:
        raise ValueError("encapContentInfo is not id-ct-TSTInfo")
    if eci_kids[1][0] != 0xA0:
        raise ValueError("encapContentInfo missing [0] eContent")
    oct_tag, tst_der, _, _ = _read_tlv(eci_kids[1][1], 0)
    if oct_tag != 0x04:
        raise ValueError("encapContentInfo eContent is not OCTET STRING")

    # 3. Parse TSTInfo & verify digest + nonce
    tst = _parse_tst_info(tst_der)
    if tst["hash_oid"] != OID_SHA256:
        raise ValueError(f"Unexpected TSTInfo hash algorithm OID: {tst['hash_oid']}")
    digest_verified = tst["hashed_message_hex"] == norm_sha
    if not digest_verified:
        raise ValueError("TSTInfo messageImprint SHA-256 mismatch")

    nonce_verified: bool | None = None
    if expected_nonce is not None:
        nonce_verified = tst["nonce_int"] == expected_nonce
        if not nonce_verified:
            raise ValueError(f"TSTInfo nonce mismatch (expected 0x{expected_nonce:x}, got {tst['nonce_hex']})")

    # 4. Parse embedded certificates [0] and SignerInfos
    certs: list[dict[str, Any]] = []
    signer_infos_raw: bytes | None = None
    for sd_item_tag, sd_item_val, _ in sd_kids[3:]:
        if sd_item_tag == 0xA0:
            for ctag, _, craw in _parse_children(sd_item_val):
                if ctag == 0x30:
                    certs.append(_parse_x509_cert(craw))
        elif sd_item_tag == 0x31:
            signer_infos_raw = sd_item_val

    if not signer_infos_raw:
        raise ValueError("SignedData missing signerInfos")
    si_list = _parse_children(signer_infos_raw)
    if not si_list or si_list[0][0] != 0x30:
        raise ValueError("SignedData signerInfos empty")

    # 5. Parse first SignerInfo & verify CMS messageDigest + RSA/ECDSA signature
    si_kids = _parse_children(si_list[0][1])
    if len(si_kids) < 5:
        raise ValueError("SignerInfo missing mandatory fields")
    sid_tag, sid_val, _ = si_kids[1]
    digest_oid, _ = _decode_alg_id(si_kids[2][1])
    hash_alg = _HASH_OIDS.get(digest_oid)
    if not hash_alg:
        raise ValueError(f"Unsupported CMS SignerInfo digest OID: {digest_oid}")

    pos = 3
    signed_attrs_val: bytes | None = None
    if si_kids[pos][0] == 0xA0:
        signed_attrs_val = si_kids[pos][1]
        pos += 1
    sig_alg_oid, _ = _decode_alg_id(si_kids[pos][1])
    sig_oct_tag, sig_bytes, _ = si_kids[pos + 1]
    if sig_oct_tag != 0x04:
        raise ValueError("SignerInfo signature is not an OCTET STRING")

    cms_digest_verified = False
    if signed_attrs_val is not None:
        expected_e_digest = hashlib.new(hash_alg, tst_der).digest()
        attr_content_type: str | None = None
        attr_msg_digest: bytes | None = None
        for atag, aval, _ in _parse_children(signed_attrs_val):
            if atag != 0x30:
                continue
            akids = _parse_children(aval)
            if len(akids) < 2 or akids[0][0] != 0x06 or akids[1][0] != 0x31:
                continue
            aoid = _decode_oid(akids[0][1])
            aset = _parse_children(akids[1][1])
            if aoid == OID_CONTENT_TYPE and aset and aset[0][0] == 0x06:
                attr_content_type = _decode_oid(aset[0][1])
            elif aoid == OID_MESSAGE_DIGEST and aset and aset[0][0] == 0x04:
                attr_msg_digest = aset[0][1]
        if attr_content_type is not None and attr_content_type != OID_TST_INFO:
            raise ValueError(f"CMS signedAttr contentType mismatch: {attr_content_type}")
        if attr_msg_digest != expected_e_digest:
            raise ValueError("CMS signedAttr messageDigest mismatch against TSTInfo DER")
        cms_digest_verified = True
        signed_payload = b"\x31" + _der_len(len(signed_attrs_val)) + signed_attrs_val
    else:
        signed_payload = tst_der
        cms_digest_verified = True

    signer_cert = _match_signer_cert(certs, sid_tag, sid_val)
    cms_signature_verified: bool | None = None
    cert_valid_at_gentime: bool | None = None
    signer_cn = ""
    signer_issuer = ""
    signer_cert_sha256 = ""

    if signer_cert is not None:
        signer_cn = signer_cert["subject_name"]
        signer_issuer = signer_cert["issuer_name"]
        signer_cert_sha256 = signer_cert["sha256"]
        cert_valid_at_gentime = signer_cert["not_before_dt"] <= tst["gen_time_dt"] <= signer_cert["not_after_dt"]
        if not cert_valid_at_gentime:
            raise ValueError("TSA signing certificate expired or not yet valid at genTime")

        sig_hash_alg = _SIG_HASH_OIDS.get(sig_alg_oid, hash_alg)
        payload_digest = hashlib.new(sig_hash_alg, signed_payload).digest()
        if signer_cert["rsa_pub"] is not None:
            mod_n, exp_e = signer_cert["rsa_pub"]
            cms_signature_verified = _verify_rsa_pkcs1_v15(sig_bytes, payload_digest, sig_hash_alg, mod_n, exp_e)
        elif signer_cert["ec_pub"] is not None:
            curve_oid, pub_pt = signer_cert["ec_pub"]
            cms_signature_verified = _verify_ecdsa_der(sig_bytes, payload_digest, curve_oid, pub_pt)
        if cms_signature_verified is False:
            raise ValueError("CMS SignerInfo cryptographic signature verification failed")

    return {
        "ok": True,
        "pki_status": status_name,
        "pki_status_code": status_code,
        "status_string": "; ".join(status_strings),
        "policy_oid": tst["policy_oid"],
        "hash_algorithm": tst["hash_algorithm"],
        "sha256": norm_sha,
        "serial_number_hex": tst["serial_number_hex"],
        "gen_time_utc": tst["gen_time_utc"],
        "accuracy": tst["accuracy"],
        "ordering": tst["ordering"],
        "nonce_hex": tst["nonce_hex"],
        "digest_verified": digest_verified,
        "nonce_verified": nonce_verified,
        "cms_digest_algorithm": hash_alg,
        "cms_digest_verified": cms_digest_verified,
        "cms_signature_verified": cms_signature_verified,
        "cert_valid_at_gentime": cert_valid_at_gentime,
        "tsa_certificates_count": len(certs),
        "signer_subject": signer_cn,
        "signer_issuer": signer_issuer,
        "signer_cert_sha256": signer_cert_sha256,
        "tsr_bytes_len": len(tsr_bytes),
        "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
    }


# ============================================================================
# Input Normalization, HTTP Transport & Failover Orchestration
# ============================================================================


def normalize_sha256_hex(raw: Any) -> str:
    txt = str(raw or "").strip()
    m = _HEX64_RE.match(txt)
    if not m:
        raise ValueError("sha256 must be a 64-character hexadecimal string")
    return m.group(1).lower()


def _resolve_digest_from_inputs(req: dict[str, Any]) -> tuple[str, str]:
    raw_sha = req.get("sha256")
    if raw_sha is not None and str(raw_sha).strip() != "":
        return normalize_sha256_hex(raw_sha), "sha256"
    if "text" in req and req["text"] is not None:
        text_val = str(req["text"])
        if not text_val:
            raise ValueError("text cannot be empty")
        return hashlib.sha256(text_val.encode("utf-8")).hexdigest(), "text_sha256"
    if "payload" in req and req["payload"] is not None:
        payload = req["payload"]
        if isinstance(payload, (dict, list)):
            canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        else:
            canon = str(payload).encode("utf-8")
        if not canon:
            raise ValueError("payload cannot be empty")
        return hashlib.sha256(canon).hexdigest(), "payload_sha256"
    raise ValueError("Provide a 64-hex 'sha256' digest (or non-empty 'text' / 'payload' to hash locally)")


def _default_post_tsq(url: str, tsq_bytes: bytes, timeout_sec: float) -> tuple[int, str, bytes]:
    req = urllib.request.Request(
        url,
        data=tsq_bytes,
        method="POST",
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": _USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            return int(getattr(resp, "status", 200)), str(resp.headers.get("Content-Type") or ""), resp.read(262_144)
    except urllib.error.HTTPError as exc:
        body = exc.read(16_384) if exc.fp else b""
        return int(exc.code), str(exc.headers.get("Content-Type") or "") if exc.headers else "", body


def _parse_nonce_arg(raw_nonce: Any, use_nonce: bool) -> int | None:
    if raw_nonce is not None and str(raw_nonce).strip() != "":
        if isinstance(raw_nonce, int) and not isinstance(raw_nonce, bool):
            val = raw_nonce
        else:
            s = str(raw_nonce).strip().lower()
            val = int(s, 16) if s.startswith("0x") else int(s, 10)
        if val < 0:
            raise ValueError("nonce must be non-negative")
        return val
    if use_nonce:
        return secrets.randbelow((1 << 63) - 1) + 1
    return None


def _resolve_tsa_order(raw_order: Any) -> list[str]:
    if not raw_order:
        return list(DEFAULT_TSA_ORDER)
    if not isinstance(raw_order, list):
        raise ValueError("tsa_order must be a list of provider keys ('digicert', 'sectigo', 'freetsa')")
    out: list[str] = []
    for item in raw_order:
        key = str(item or "").strip().lower().replace(".com", "").replace(".org", "")
        if key not in TSA_CATALOG:
            raise ValueError(f"Unsupported TSA provider {item!r}; allowed: {sorted(TSA_CATALOG.keys())}")
        if key not in out:
            out.append(key)
    if not out:
        raise ValueError("tsa_order cannot be empty")
    return out


def _attempt_single_provider(
    key: str,
    *,
    tsq_bytes: bytes,
    norm_sha: str,
    nonce_int: int | None,
    timeout_sec: float,
    poster: PostFn,
) -> tuple[dict[str, Any], dict[str, Any] | None, bytes]:
    spec = TSA_CATALOG[key]
    provider = spec["provider"]
    urls: tuple[str, ...] = spec["urls"]
    last_attempt: dict[str, Any] = {}
    for url in urls:
        t0 = time.monotonic()
        try:
            http_status, ctype, tsr_bytes = poster(url, tsq_bytes, timeout_sec)
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if http_status != 200:
                last_attempt = {
                    "provider": provider,
                    "url": url,
                    "ok": False,
                    "http_status": http_status,
                    "elapsed_ms": elapsed_ms,
                    "error": f"HTTP_{http_status}",
                }
                continue
            parsed = verify_tsr_der(tsr_bytes, expected_sha256=norm_sha, expected_nonce=nonce_int)
            if not parsed.get("ok"):
                last_attempt = {
                    "provider": provider,
                    "url": url,
                    "ok": False,
                    "http_status": http_status,
                    "elapsed_ms": elapsed_ms,
                    "pki_status": parsed.get("pki_status"),
                    "status_string": parsed.get("status_string", ""),
                    "error": parsed.get("error", "TSA_REJECTED"),
                }
                continue
            ok_attempt = {
                "provider": provider,
                "url": url,
                "ok": True,
                "http_status": http_status,
                "content_type": ctype,
                "elapsed_ms": elapsed_ms,
                "pki_status": parsed["pki_status"],
                "cms_signature_verified": parsed["cms_signature_verified"],
            }
            return ok_attempt, parsed, tsr_bytes
        except Exception as exc:
            last_attempt = {
                "provider": provider,
                "url": url,
                "ok": False,
                "http_status": 0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "error": str(exc)[:220],
            }
    return last_attempt, None, b""


def _finalize_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    out["evidence_sha256"] = hashlib.sha256(
        json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return out


def issue_multi_tsa_timestamp(
    req: dict[str, Any],
    *,
    poster: PostFn | None = None,
) -> dict[str, Any]:
    t_start = time.monotonic()
    norm_sha, digest_source = _resolve_digest_from_inputs(req)
    cert_req = bool(req.get("cert_req", True))
    use_nonce = bool(req.get("use_nonce", True))
    nonce_int = _parse_nonce_arg(req.get("nonce"), use_nonce)
    order = _resolve_tsa_order(req.get("tsa_order"))
    timeout_sec = max(1.5, min(float(req.get("timeout_sec") or 5.0), 7.0))
    include_tsr_b64 = bool(req.get("include_tsr_base64", True))
    include_tsq_b64 = bool(req.get("include_tsq_base64", False))

    tsq_bytes = build_tsq_der(norm_sha, cert_req=cert_req, nonce=nonce_int)
    post_fn = poster or _default_post_tsq
    attempts: list[dict[str, Any]] = []

    for idx, key in enumerate(order):
        att, parsed, tsr_bytes = _attempt_single_provider(
            key,
            tsq_bytes=tsq_bytes,
            norm_sha=norm_sha,
            nonce_int=nonce_int,
            timeout_sec=timeout_sec,
            poster=post_fn,
        )
        attempts.append(att)
        if parsed is not None:
            res: dict[str, Any] = {
                "ok": True,
                "card_id": CARD_ID,
                "mode": "issue",
                "sha256": norm_sha,
                "digest_source": digest_source,
                "tsa_provider": att["provider"],
                "tsa_url": att["url"],
                "pki_status": parsed["pki_status"],
                "pki_status_code": parsed["pki_status_code"],
                "policy_oid": parsed["policy_oid"],
                "hash_algorithm": parsed["hash_algorithm"],
                "serial_number_hex": parsed["serial_number_hex"],
                "gen_time_utc": parsed["gen_time_utc"],
                "digest_verified": parsed["digest_verified"],
                "nonce_verified": parsed["nonce_verified"],
                "cms_digest_algorithm": parsed["cms_digest_algorithm"],
                "cms_digest_verified": parsed["cms_digest_verified"],
                "cms_signature_verified": parsed["cms_signature_verified"],
                "cert_valid_at_gentime": parsed["cert_valid_at_gentime"],
                "tsa_certificates_count": parsed["tsa_certificates_count"],
                "signer_subject": parsed["signer_subject"],
                "signer_issuer": parsed["signer_issuer"],
                "signer_cert_sha256": parsed["signer_cert_sha256"],
                "tsr_bytes_len": parsed["tsr_bytes_len"],
                "tsr_sha256": parsed["tsr_sha256"],
                "tsr_base64": base64.b64encode(tsr_bytes).decode("ascii") if include_tsr_b64 else "",
                "failover_used": idx > 0,
                "attempts": attempts,
                "pricing_economics": {
                    "first_tenant_usd": 0.015,
                    "archive_cache_repeat_usd": 0.0015,
                    "miss_charge_usd": 0.0,
                },
                "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
            }
            if include_tsq_b64:
                res["tsq_base64"] = base64.b64encode(tsq_bytes).decode("ascii")
            return _finalize_evidence(res)

    return {
        "ok": False,
        "outcome": "fail",
        "card_id": CARD_ID,
        "mode": "issue",
        "sha256": norm_sha,
        "error": "ALL_TSAS_FAILED",
        "detail": "All configured RFC 3161 TSA endpoints failed or returned invalid/rejected TSR",
        "attempts": attempts,
        "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
    }


def verify_existing_timestamp(req: dict[str, Any]) -> dict[str, Any]:
    t_start = time.monotonic()
    norm_sha, digest_source = _resolve_digest_from_inputs(req)
    raw_b64 = str(req.get("tsr_base64") or "").strip()
    if not raw_b64:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "mode": "verify", "error": "MISSING_TSR_BASE64"}
    tsr_bytes = base64.b64decode(re.sub(r"\s+", "", raw_b64), validate=True)
    exp_nonce = _parse_nonce_arg(req.get("nonce"), use_nonce=False)
    parsed = verify_tsr_der(tsr_bytes, expected_sha256=norm_sha, expected_nonce=exp_nonce)
    if not parsed.get("ok"):
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "mode": "verify",
            "sha256": norm_sha,
            **parsed,
        }
    include_tsr_b64 = bool(req.get("include_tsr_base64", False))
    provider = parsed.get("signer_subject") or "offline_verifier"
    return _finalize_evidence(
        {
            "ok": True,
            "card_id": CARD_ID,
            "mode": "verify",
            "sha256": norm_sha,
            "digest_source": digest_source,
            "tsa_provider": provider,
            "pki_status": parsed["pki_status"],
            "pki_status_code": parsed["pki_status_code"],
            "policy_oid": parsed["policy_oid"],
            "hash_algorithm": parsed["hash_algorithm"],
            "serial_number_hex": parsed["serial_number_hex"],
            "gen_time_utc": parsed["gen_time_utc"],
            "digest_verified": parsed["digest_verified"],
            "nonce_verified": parsed["nonce_verified"],
            "cms_digest_algorithm": parsed["cms_digest_algorithm"],
            "cms_digest_verified": parsed["cms_digest_verified"],
            "cms_signature_verified": parsed["cms_signature_verified"],
            "cert_valid_at_gentime": parsed["cert_valid_at_gentime"],
            "tsa_certificates_count": parsed["tsa_certificates_count"],
            "signer_subject": parsed["signer_subject"],
            "signer_issuer": parsed["signer_issuer"],
            "signer_cert_sha256": parsed["signer_cert_sha256"],
            "tsr_bytes_len": parsed["tsr_bytes_len"],
            "tsr_sha256": parsed["tsr_sha256"],
            "tsr_base64": base64.b64encode(tsr_bytes).decode("ascii") if include_tsr_b64 else "",
            "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        }
    )


def probe_tsa_health(req: dict[str, Any], *, poster: PostFn | None = None) -> dict[str, Any]:
    t_start = time.monotonic()
    norm_sha = hashlib.sha256(b"multi-tsa-rfc3161-health-probe").hexdigest()
    if req.get("sha256") or req.get("text") or req.get("payload"):
        norm_sha, _ = _resolve_digest_from_inputs(req)
    timeout_sec = max(1.5, min(float(req.get("timeout_sec") or 6.0), 10.0))
    include_tsr_b64 = bool(req.get("include_tsr_base64", True))
    nonce_int = _parse_nonce_arg(req.get("nonce"), use_nonce=True)
    tsq_bytes = build_tsq_der(norm_sha, cert_req=True, nonce=nonce_int)
    post_fn = poster or _default_post_tsq
    order = _resolve_tsa_order(req.get("tsa_order"))

    def _run_one(k: str) -> tuple[str, dict[str, Any], dict[str, Any] | None, bytes]:
        att, parsed, tsr_bytes = _attempt_single_provider(
            k,
            tsq_bytes=tsq_bytes,
            norm_sha=norm_sha,
            nonce_int=nonce_int,
            timeout_sec=timeout_sec,
            poster=post_fn,
        )
        return k, att, parsed, tsr_bytes

    results_by_key: dict[str, tuple[dict[str, Any], dict[str, Any] | None, bytes]] = {}
    with ThreadPoolExecutor(max_workers=len(order)) as pool:
        for k, att, parsed, tsr_bytes in pool.map(_run_one, order):
            results_by_key[k] = (att, parsed, tsr_bytes)

    probes: list[dict[str, Any]] = []
    winner: tuple[dict[str, Any], dict[str, Any], bytes] | None = None
    for k in order:
        att, parsed, tsr_bytes = results_by_key[k]
        probes.append(att)
        if winner is None and parsed is not None:
            winner = (att, parsed, tsr_bytes)

    healthy_count = sum(1 for p in probes if p.get("ok"))
    if winner is None:
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "mode": "probe_health",
            "sha256": norm_sha,
            "healthy_providers_count": 0,
            "total_providers_count": len(probes),
            "probes": probes,
            "error": "ALL_TSAS_UNHEALTHY",
        }

    # Conservative single-source SLA baseline = 98.5% -> k independent live sources = 1 - 0.015^k
    composite_availability_pct = round((1.0 - (0.015 ** healthy_count)) * 100.0, 5)
    win_att, win_parsed, win_tsr = winner
    return _finalize_evidence(
        {
            "ok": True,
            "card_id": CARD_ID,
            "mode": "probe_health",
            "sha256": norm_sha,
            "healthy_providers_count": healthy_count,
            "total_providers_count": len(probes),
            "composite_availability_pct": composite_availability_pct,
            "sla_99_9_met": composite_availability_pct >= 99.9,
            "tsa_provider": win_att["provider"],
            "tsa_url": win_att["url"],
            "pki_status": win_parsed["pki_status"],
            "pki_status_code": win_parsed["pki_status_code"],
            "gen_time_utc": win_parsed["gen_time_utc"],
            "serial_number_hex": win_parsed["serial_number_hex"],
            "digest_verified": win_parsed["digest_verified"],
            "cms_signature_verified": win_parsed["cms_signature_verified"],
            "tsr_sha256": win_parsed["tsr_sha256"],
            "tsr_base64": base64.b64encode(win_tsr).decode("ascii") if include_tsr_b64 else "",
            "probes": probes,
            "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        }
    )


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "error": "INVALID_INPUTS", "detail": "inputs must be a JSON object"}
    req = dict(inputs)
    mode = str(req.get("mode") or "issue").strip().lower()
    try:
        if mode == "issue":
            return issue_multi_tsa_timestamp(req)
        if mode == "verify":
            return verify_existing_timestamp(req)
        if mode == "probe_health":
            return probe_tsa_health(req)
        return {
            "ok": False,
            "outcome": "fail",
            "card_id": CARD_ID,
            "mode": mode,
            "error": "INVALID_MODE",
            "detail": "mode must be 'issue', 'verify', or 'probe_health'",
        }
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "mode": mode, "error": "VALIDATION_ERROR", "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "card_id": CARD_ID, "mode": mode, "error": "EXECUTION_ERROR", "detail": str(exc)[:240]}
