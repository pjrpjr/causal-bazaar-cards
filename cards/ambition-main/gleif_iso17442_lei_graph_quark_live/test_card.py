#!/usr/bin/env python3
"""Isolated unit test suite for PD-001 `gleif_iso17442_lei_graph_quark`."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for val in parts[2:]:
        if val == 0:
            out.append(0)
            continue
        buf = []
        while val > 0:
            buf.append(val & 0x7F)
            val >>= 7
        for i in range(len(buf) - 1, -1, -1):
            out.append(buf[i] | (0x80 if i > 0 else 0))
    return _tlv(0x06, bytes(out))


def _build_test_tsr_der(sha256_hex: str, *, pki_status: int = 0) -> bytes:
    """Build a minimal valid ASN.1 DER TimeStampResp matching RFC 3161 structure."""
    digest = bytes.fromhex(sha256_hex)
    alg_sha256 = _tlv(0x30, _encode_oid("2.16.840.1.101.3.4.2.1") + _tlv(0x05, b""))
    msg_imprint = _tlv(0x30, alg_sha256 + _tlv(0x04, digest))
    tst_info = _tlv(
        0x30,
        _tlv(0x02, b"\x01")
        + _encode_oid("1.2.3.4.5")
        + msg_imprint
        + _tlv(0x02, b"\x12\x34\x56")
        + _tlv(0x18, b"20261207175500Z"),
    )
    encap = _tlv(0x30, _encode_oid("1.2.840.113549.1.9.16.1.4") + _tlv(0xA0, _tlv(0x04, tst_info)))
    signed_data = _tlv(0x30, _tlv(0x02, b"\x03") + _tlv(0x31, b"") + encap)
    content_info = _tlv(0x30, _encode_oid("1.2.840.113549.1.7.2") + _tlv(0xA0, signed_data))
    status_info = _tlv(0x30, _tlv(0x02, bytes([pki_status])))
    return _tlv(0x30, status_info + content_info)


APPLE_RECORD = {
    "meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}},
    "data": {
        "type": "lei-records",
        "id": "HWUPKR0MPOU8FGXBT394",
        "attributes": {
            "lei": "HWUPKR0MPOU8FGXBT394",
            "entity": {
                "legalName": {"name": "Apple Inc.", "language": "en"},
                "otherNames": [{"name": "Apple Computer, Inc.", "type": "PREVIOUS_LEGAL_NAME"}],
                "transliteratedOtherNames": [],
                "legalAddress": {"city": "Glendale", "region": "US-CA", "country": "US", "postalCode": "91203"},
                "headquartersAddress": {"city": "Cupertino", "region": "US-CA", "country": "US", "postalCode": "95014"},
                "registeredAt": {"id": "RA000598"},
                "registeredAs": "806592",
                "jurisdiction": "US-CA",
                "category": "GENERAL",
                "legalForm": {"id": "H1UM", "other": None},
                "status": "ACTIVE",
                "creationDate": "1977-01-03T00:00:00Z",
                "successorEntity": {"lei": None, "name": None},
                "successorEntities": [],
            },
            "registration": {
                "initialRegistrationDate": "2012-06-06T15:53:00Z",
                "lastUpdateDate": "2026-03-03T16:34:33Z",
                "status": "ISSUED",
                "nextRenewalDate": "2027-03-08T17:27:20Z",
                "managingLou": "5493001KJTIIGC8Y1R12",
                "corroborationLevel": "FULLY_CORROBORATED",
            },
            "bic": ["APLEUS66XXX"],
            "mic": None,
            "ocid": None,
            "permid": "4295905573",
            "spglobal": ["24937"],
            "conformityFlag": "CONFORMING",
        },
        "relationships": {
            "direct-parent": {
                "links": {
                    "reporting-exception": "https://api.gleif.org/api/v1/lei-records/HWUPKR0MPOU8FGXBT394/direct-parent-reporting-exception"
                }
            },
            "ultimate-parent": {
                "links": {
                    "reporting-exception": "https://api.gleif.org/api/v1/lei-records/HWUPKR0MPOU8FGXBT394/ultimate-parent-reporting-exception"
                }
            },
        },
    },
}

APPLE_EXCEPTION = {
    "data": {
        "type": "reporting-exceptions",
        "attributes": {
            "lei": "HWUPKR0MPOU8FGXBT394",
            "category": "DIRECT_ACCOUNTING_CONSOLIDATION_PARENT",
            "reason": "NATURAL_PERSONS",
            "reference": None,
        },
    }
}

JPM_INDIA_RECORD = {
    "meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}},
    "data": {
        "type": "lei-records",
        "id": "549300L8XFJMOEY4U819",
        "attributes": {
            "lei": "549300L8XFJMOEY4U819",
            "entity": {
                "legalName": {"name": "J.P. MORGAN SECURITIES INDIA PRIVATE LIMITED", "language": "en"},
                "otherNames": [],
                "transliteratedOtherNames": [],
                "legalAddress": {"city": "Mumbai", "region": "IN-MH", "country": "IN", "postalCode": "400098"},
                "headquartersAddress": {"city": "Mumbai", "region": "IN-MH", "country": "IN", "postalCode": "400098"},
                "registeredAt": {"id": "RA000394"},
                "registeredAs": "U67120MH1998PTC114084",
                "jurisdiction": "IN",
                "category": "GENERAL",
                "legalForm": {"id": "8888", "other": "Private Limited"},
                "status": "ACTIVE",
                "creationDate": "1998-03-19T00:00:00Z",
                "successorEntity": {"lei": None, "name": None},
                "successorEntities": [],
            },
            "registration": {
                "initialRegistrationDate": "2014-03-17T00:00:00Z",
                "lastUpdateDate": "2026-04-01T00:00:00Z",
                "status": "ISSUED",
                "nextRenewalDate": "2027-04-01T00:00:00Z",
                "managingLou": "5493001KJTIIGC8Y1R12",
                "corroborationLevel": "FULLY_CORROBORATED",
            },
            "bic": None,
            "conformityFlag": "CONFORMING",
        },
        "relationships": {
            "direct-parent": {
                "links": {
                    "lei-record": "https://api.gleif.org/api/v1/lei-records/549300L8XFJMOEY4U819/direct-parent",
                    "relationship-record": "https://api.gleif.org/api/v1/lei-records/549300L8XFJMOEY4U819/direct-parent-relationship",
                }
            },
            "ultimate-parent": {
                "links": {
                    "lei-record": "https://api.gleif.org/api/v1/lei-records/549300L8XFJMOEY4U819/ultimate-parent",
                    "relationship-record": "https://api.gleif.org/api/v1/lei-records/549300L8XFJMOEY4U819/ultimate-parent-relationship",
                }
            },
        },
    },
}

JPM_DP_RECORD = {
    "meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}},
    "data": {
        "type": "lei-records",
        "id": "549300MW265RRCSDUE83",
        "attributes": {
            "lei": "549300MW265RRCSDUE83",
            "entity": {"legalName": {"name": "J.P. Morgan International Finance Limited"}, "jurisdiction": "US-DE", "status": "ACTIVE"},
            "registration": {"status": "ISSUED", "managingLou": "5493001KJTIIGC8Y1R12"},
            "bic": None,
        },
    },
}

JPM_UP_RECORD = {
    "meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}},
    "data": {
        "type": "lei-records",
        "id": "8I5DZWZKVSZI1NUHU748",
        "attributes": {
            "lei": "8I5DZWZKVSZI1NUHU748",
            "entity": {"legalName": {"name": "JPMORGAN CHASE & CO."}, "jurisdiction": "US-DE", "status": "ACTIVE"},
            "registration": {"status": "ISSUED", "managingLou": "529900T8BM49AURSDO55"},
            "bic": ["HAMQUS31XXX"],
        },
    },
}

JPM_REL_RECORD = {
    "data": {
        "type": "relationship-records",
        "attributes": {
            "relationship": {
                "type": "IS_DIRECTLY_CONSOLIDATED_BY",
                "status": "ACTIVE",
                "accountingStandard": "US_GAAP",
            },
            "registration": {"status": "PUBLISHED"},
        },
    }
}


class GleifLeiGraphQuarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test_gleif_cache.sqlite3"
        self.http_calls: list[str] = []
        self.tsa_calls: list[str] = []

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _mock_http(self, url: str, timeout: float) -> tuple[int, dict]:
        _ = timeout
        self.http_calls.append(url)
        if url.endswith("/lei-records/HWUPKR0MPOU8FGXBT394"):
            return 200, APPLE_RECORD
        if url.endswith("/lei-records/HWUPKR0MPOU8FGXBT394/direct-parent-reporting-exception"):
            return 200, APPLE_EXCEPTION
        if url.endswith("/lei-records/HWUPKR0MPOU8FGXBT394/ultimate-parent-reporting-exception"):
            return 200, {
                "data": {
                    "type": "reporting-exceptions",
                    "attributes": {
                        "lei": "HWUPKR0MPOU8FGXBT394",
                        "category": "ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT",
                        "reason": "NATURAL_PERSONS",
                        "reference": None,
                    },
                }
            }
        if "filter[entity.names]=" in url and "Morgan" in url:
            return 200, {"meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}}, "data": [JPM_INDIA_RECORD["data"]]}
        if "filter[fulltext]=" in url and "Morgan" in url:
            return 200, {"meta": {"goldenCopy": {"publishDate": "2026-12-07T08:00:00Z"}}, "data": [JPM_INDIA_RECORD["data"]]}
        if "filter[" in url and "Nonexistent" in url:
            return 200, {"data": []}
        if url.endswith("/lei-records/549300L8XFJMOEY4U819/direct-parent"):
            return 200, JPM_DP_RECORD
        if url.endswith("/lei-records/549300L8XFJMOEY4U819/ultimate-parent"):
            return 200, JPM_UP_RECORD
        if url.endswith("/lei-records/549300L8XFJMOEY4U819/direct-parent-relationship") or url.endswith(
            "/lei-records/549300L8XFJMOEY4U819/ultimate-parent-relationship"
        ):
            return 200, JPM_REL_RECORD
        if url.endswith("/lei-records/549300L8XFJMOEY4U819"):
            return 200, JPM_INDIA_RECORD
        return 404, {"errors": [{"status": "404", "title": "Not Found"}]}

    def _mock_tsa_ok(self, sha256_hex: str, include_b64: bool, timeout: float) -> dict:
        _ = (include_b64, timeout)
        self.tsa_calls.append(sha256_hex)
        tsr_der = _build_test_tsr_der(sha256_hex)
        return {
            "ok": True,
            "_transport": "bazaar_hand_runner",
            "tsa_provider": "digicert.com",
            "tsa_url": "http://timestamp.digicert.com",
            "pki_status": "granted",
            "pki_status_code": 0,
            "gen_time_utc": "2026-12-07T17:55:00Z",
            "serial_number_hex": "123456",
            "policy_oid": "1.2.3.4.5",
            "message_imprint_sha256": sha256_hex,
            "digest_verified": True,
            "cms_signature_verified": True,
            "failover_used": False,
            "tsr_sha256": hashlib.sha256(tsr_der).hexdigest(),
            "tsr_base64": base64.b64encode(tsr_der).decode("ascii"),
        }

    def test_mod97_math_valid_and_invalid(self) -> None:
        self.assertTrue(handler.validate_lei_mod97("HWUPKR0MPOU8FGXBT394")["valid"])
        self.assertTrue(handler.validate_lei_mod97("8I5DZWZKVSZI1NUHU748")["valid"])
        self.assertTrue(handler.validate_lei_mod97("549300L8XFJMOEY4U819")["valid"])
        self.assertTrue(handler.validate_lei_mod97("549300CLHGIPTCYHQ143")["valid"])

        bad_pitfall = handler.validate_lei_mod97("INR2EJN1ERAN0W5ZP900")
        self.assertFalse(bad_pitfall["valid"])
        self.assertNotEqual(bad_pitfall["mod97_remainder"], 1)

        bad_digit = handler.validate_lei_mod97("HWUPKR0MPOU8FGXBT395")
        self.assertFalse(bad_digit["valid"])
        self.assertEqual(bad_digit["expected_check_digits"], "94")

        bad_shape = handler.validate_lei_mod97("SHORT123")
        self.assertFalse(bad_shape["valid"])
        self.assertFalse(bad_shape["format_ok"])

    def test_invalid_lei_fails_closed_at_zero_with_zero_network(self) -> None:
        res = handler.handle(
            {"lei": "INR2EJN1ERAN0W5ZP900"},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertFalse(res["ok"])
        self.assertFalse(res["mod97_valid"])
        self.assertEqual(res["error"], "INVALID_LEI_MOD97")
        self.assertEqual(res["paid_micros"], 0)
        self.assertEqual(self.http_calls, [])
        self.assertEqual(self.tsa_calls, [])

    def test_missing_inputs_fails_closed_at_zero(self) -> None:
        res = handler.handle({}, http_getter=self._mock_http, tsa_invoker=self._mock_tsa_ok, cache_db_path=self.db_path)
        self.assertFalse(res["ok"])
        self.assertEqual(res["paid_micros"], 0)
        self.assertEqual(res["error"], "MISSING_LEI_OR_COMPANY_NAME")

    def test_direct_lei_lookup_with_reporting_exception_and_archive_cache(self) -> None:
        cold = handler.handle(
            {"lei": "HWUPKR0MPOU8FGXBT394", "include_parents": True},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertTrue(cold["ok"])
        self.assertEqual(cold["lei"], "HWUPKR0MPOU8FGXBT394")
        self.assertTrue(cold["mod97_valid"])
        self.assertEqual(cold["entity_status"], "ISSUED")
        self.assertEqual(cold["legal_name"], "Apple Inc.")
        self.assertEqual(cold["jurisdiction"], "US-CA")
        self.assertEqual(cold["bic"], ["APLEUS66XXX"])
        self.assertIsNone(cold["direct_parent_lei"])
        self.assertIsNone(cold["ultimate_parent_lei"])
        self.assertEqual(cold["parent_graph"]["direct_parent"]["reporting_exception"]["reason"], "NATURAL_PERSONS")
        self.assertTrue(cold["rfc3161_tsr"]["ok"])
        self.assertTrue(cold["rfc3161_tsr"]["digest_verified"])
        self.assertFalse(cold["cache_hit"])
        self.assertEqual(cold["archive_cache_discount_pct"], 0)
        self.assertEqual(cold["paid_micros"], 10_000)
        self.assertEqual(cold["used_cards"], ["multi_tsa_rfc3161_failover_molecule"])

        http_before = len(self.http_calls)
        tsa_before = len(self.tsa_calls)

        # Second call with lowercase + spaces hits SQLite WAL ArchiveCache at 10% ($0.001 = 1000 micros)
        warm = handler.handle(
            {"lei": " hwupkr0mpou8fgxbt394 "},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertTrue(warm["ok"])
        self.assertTrue(warm["cache_hit"])
        self.assertEqual(warm["archive_cache_discount_pct"], 90)
        self.assertEqual(warm["paid_micros"], 1_000)
        self.assertEqual(warm["gleif_sha256"], cold["gleif_sha256"])
        self.assertEqual(warm["rfc3161_tsr"]["tsr_sha256"], cold["rfc3161_tsr"]["tsr_sha256"])
        self.assertEqual(len(self.http_calls), http_before)
        self.assertEqual(len(self.tsa_calls), tsa_before)

    def test_company_name_search_and_parent_graph(self) -> None:
        res = handler.handle(
            {"company_name": "J.P. Morgan Securities India", "include_parents": True},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["lei"], "549300L8XFJMOEY4U819")
        self.assertEqual(res["direct_parent_lei"], "549300MW265RRCSDUE83")
        self.assertEqual(res["direct_parent_legal_name"], "J.P. Morgan International Finance Limited")
        self.assertEqual(res["ultimate_parent_lei"], "8I5DZWZKVSZI1NUHU748")
        self.assertEqual(res["ultimate_parent_legal_name"], "JPMORGAN CHASE & CO.")
        self.assertGreaterEqual(len(res["matched_candidates"]), 1)
        self.assertEqual(res["paid_micros"], 10_000)

    def test_lei_company_name_mismatch_fails_closed_zero(self) -> None:
        res = handler.handle(
            {"lei": "HWUPKR0MPOU8FGXBT394", "company_name": "Microsoft Corporation"},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "LEI_COMPANY_NAME_MISMATCH")
        self.assertEqual(res["paid_micros"], 0)
        self.assertEqual(self.tsa_calls, [])

    def test_missing_entity_search_fails_closed_zero(self) -> None:
        res = handler.handle(
            {"company_name": "ZzzNonexistentCorp999999"},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "ENTITY_NOT_FOUND_IN_GLEIF")
        self.assertEqual(res["paid_micros"], 0)

    def test_tampered_tsa_imprint_fails_closed_and_is_not_cached(self) -> None:
        def _bad_tsa(sha256_hex: str, include_b64: bool, timeout: float) -> dict:
            _ = (sha256_hex, include_b64, timeout)
            wrong_hex = "0" * 64
            bad_der = _build_test_tsr_der(wrong_hex)
            return {
                "ok": True,
                "tsa_provider": "tampered",
                "message_imprint_sha256": sha256_hex,
                "tsr_sha256": hashlib.sha256(bad_der).hexdigest(),
                "tsr_base64": base64.b64encode(bad_der).decode("ascii"),
            }

        res = handler.handle(
            {"lei": "HWUPKR0MPOU8FGXBT394"},
            http_getter=self._mock_http,
            tsa_invoker=_bad_tsa,
            cache_db_path=self.db_path,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "RFC3161_TSA_FAILED")
        self.assertEqual(res["paid_micros"], 0)
        # Ensure failed output was NOT cached
        res2 = handler.handle(
            {"lei": "HWUPKR0MPOU8FGXBT394"},
            http_getter=self._mock_http,
            tsa_invoker=self._mock_tsa_ok,
            cache_db_path=self.db_path,
        )
        self.assertTrue(res2["ok"])
        self.assertFalse(res2["cache_hit"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
