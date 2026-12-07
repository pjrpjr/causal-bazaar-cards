"""Isolated unit tests for PD-011 RFC 9116 Security Disclosure Router Causal Hand."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
from pathlib import Path
import socket
import tempfile
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_rfc9116_security_txt_disclosure_atom", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _public_dns_ok(host: str, port: int):
    _ = host, port
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]


def _crc24_openpgp(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _synthetic_pgp_v4(uid: str = "security@acme-protocol.org") -> tuple[str, str]:
    created = (1_700_000_000).to_bytes(4, "big")
    n_mpi = (2048).to_bytes(2, "big") + b"\x80" + (b"\x11" * 255)
    e_mpi = (17).to_bytes(2, "big") + b"\x01\x00\x01"
    pk_body = bytes([4]) + created + bytes([1]) + n_mpi + e_mpi
    fpr = hashlib.sha1(b"\x99" + len(pk_body).to_bytes(2, "big") + pk_body).hexdigest().upper()
    pkt6 = bytes([0x99]) + len(pk_body).to_bytes(2, "big") + pk_body
    uid_b = uid.encode("utf-8")
    pkt13 = bytes([0xB4, len(uid_b)]) + uid_b
    raw = pkt6 + pkt13
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    crc_b64 = base64.b64encode(_crc24_openpgp(raw).to_bytes(3, "big")).decode("ascii")
    return "\n".join(["-----BEGIN PGP PUBLIC KEY BLOCK-----", ""] + lines + [f"={crc_b64}", "-----END PGP PUBLIC KEY BLOCK-----"]), fpr


class TestCard(unittest.TestCase):
    def test_ssrf_and_send_private_fail_closed(self) -> None:
        mod = _load_handler()
        for bad in ("127.0.0.1", "169.254.169.254", "localhost", "http://coinbase.com", ""):
            res = mod.handle({"domain": bad})
            self.assertFalse(res["ok"])
            self.assertEqual(res["paid_micros"], 0)

    def test_rfc9116_pgp_archive_cache_and_tamper_verify(self) -> None:
        mod = _load_handler()
        armor, expected_fpr = _synthetic_pgp_v4("security@acme-protocol.org")
        sec_txt = (
            "Contact: mailto:security@acme-protocol.org\n"
            "Encryption: https://acme-protocol.org/.well-known/pgp-key.txt\n"
            "Policy: https://acme-protocol.org/security-policy\n"
            "Expires: 2028-12-31T23:59:59Z\n"
        )

        def fake_get(url: str, timeout: float):
            _ = timeout
            if url == "https://acme-protocol.org/.well-known/security.txt":
                return 200, url, "text/plain", sec_txt
            if url == "https://acme-protocol.org/.well-known/pgp-key.txt":
                return 200, url, "application/pgp-keys", armor
            return 404, url, "text/plain", ""

        with tempfile.TemporaryDirectory() as td:
            cache = mod.ArchiveCache(Path(td) / "cache.sqlite3")
            inp = {"domain": "acme-protocol.org", "mode": "package_draft", "finding_summary": {"title": "Auth bypass", "severity": "high", "summary": "Detail"}, "include_tsa": False, "encrypt_with_pgp": False}
            cold = mod.handle(inp, {"dns_resolver": _public_dns_ok, "http_getter": fake_get, "cache": cache})
            self.assertTrue(cold["ok"], cold)
            self.assertEqual(cold["pgp_fingerprint"], expected_fpr)
            self.assertEqual(cold["disclosure_route"], "encrypted_email_pgp")
            self.assertEqual(cold["paid_micros"], mod.LIST_PRICE_MICROS)
            ok_v, msg_v, _ = mod.verify_disclosure_receipt(cold)
            self.assertTrue(ok_v, msg_v)

            tampered = copy.deepcopy(cold)
            tampered["contacts"] = ["mailto:evil@attacker.example"]
            ok_bad, _, _ = mod.verify_disclosure_receipt(tampered)
            self.assertFalse(ok_bad)

            warm = mod.handle(inp, {"dns_resolver": _public_dns_ok, "http_getter": fake_get, "cache": cache})
            self.assertTrue(warm["ok"])
            self.assertTrue(warm["archive_cache_hit"])
            self.assertEqual(warm["paid_micros"], mod.CACHE_HIT_PRICE_MICROS)


if __name__ == "__main__":
    unittest.main()
