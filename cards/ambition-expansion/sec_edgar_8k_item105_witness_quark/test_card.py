"""Comprehensive unit & adversarial test suite for PD-002 SEC EDGAR 8-K Item 1.05 Witness Quark.

Run strictly with zero unclosed resources:
    python3 -W error::ResourceWarning -m unittest -v test_card.py
"""

from __future__ import annotations

import base64
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, Optional, Tuple
import unittest

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


def _build_synthetic_tsr(
    digest_hex: str,
    *,
    pki_status: int = 0,
    serial_bytes: bytes = b"\x01\x23\x45\x67\x89\xab",
    gen_time: bytes = b"20261207160503Z",
    omit_token: bool = False,
) -> bytes:
    """Construct a minimal structurally valid ASN.1 DER RFC 3161 TimeStampResp for offline tests."""
    status_info = handler._der_tlv(0x30, handler._der_tlv(0x02, bytes([pki_status])))
    if omit_token:
        return handler._der_tlv(0x30, status_info)

    alg_id = handler._der_tlv(0x30, handler._SHA256_OID_DER + b"\x05\x00")
    msg_imprint = handler._der_tlv(0x30, alg_id + handler._der_tlv(0x04, bytes.fromhex(digest_hex)))
    policy_oid = bytes.fromhex("06082b06010505070b01")
    tst_info = handler._der_tlv(
        0x30,
        b"\x02\x01\x01"
        + policy_oid
        + msg_imprint
        + handler._der_integer_from_bytes(serial_bytes)
        + handler._der_tlv(0x18, gen_time),
    )
    encap = handler._der_tlv(
        0x30,
        handler._TSTINFO_OID_DER + handler._der_tlv(0xA0, handler._der_tlv(0x04, tst_info)),
    )
    signed_data = handler._der_tlv(0x30, b"\x02\x01\x03" + handler._der_tlv(0x31, b"") + encap)
    cms_signed_data_oid = bytes.fromhex("06092a864886f70d010702")
    content_info = handler._der_tlv(0x30, cms_signed_data_oid + handler._der_tlv(0xA0, signed_data))
    return handler._der_tlv(0x30, status_info + content_info)


class TestSECHolidayCalendarAndClock(unittest.TestCase):
    def test_all_11_holidays_2026_and_observed_boundaries(self) -> None:
        h2026 = handler.sec_holidays_for_year(2026)
        self.assertEqual(len(h2026), 11)
        self.assertIn(date(2026, 1, 1), h2026)   # New Year's
        self.assertIn(date(2026, 1, 19), h2026)  # MLK
        self.assertIn(date(2026, 2, 16), h2026)  # Washington's Birthday
        self.assertIn(date(2026, 5, 25), h2026)  # Memorial Day
        self.assertIn(date(2026, 6, 19), h2026)  # Juneteenth
        self.assertIn(date(2026, 7, 3), h2026)   # July 4, 2026 is Sat -> observed Fri July 3!
        self.assertIn(date(2026, 9, 7), h2026)   # Labor Day
        self.assertIn(date(2026, 10, 12), h2026) # Columbus Day (SEC closed)
        self.assertIn(date(2026, 11, 11), h2026) # Veterans Day (SEC closed)
        self.assertIn(date(2026, 11, 26), h2026) # Thanksgiving
        self.assertIn(date(2026, 12, 25), h2026) # Christmas

    def test_year_boundary_observed_new_years_dec31(self) -> None:
        # Jan 1, 2028 is Saturday -> observed Friday Dec 31, 2027
        h2027 = handler.sec_holidays_for_year(2027)
        self.assertIn(date(2027, 12, 31), h2027)
        self.assertEqual(h2027[date(2027, 12, 31)], "New Year's Day")
        self.assertFalse(handler.is_sec_business_day(date(2027, 12, 31)))
        # 4 SEC business days from Tue Dec 28, 2027:
        # 1: Wed Dec 29, 2: Thu Dec 30, (Fri Dec 31 observed NYD, Sat/Sun skip), 3: Mon Jan 3, 4: Tue Jan 4, 2028
        self.assertEqual(handler.add_sec_business_days(date(2027, 12, 28), 4), date(2028, 1, 4))

    def test_rvrf_juneteenth_2026_exact_4_business_day_boundary(self) -> None:
        # Real case: RVRF reportDate=2026-06-19 (Fri Juneteenth), filingDate=2026-06-25 (Thu)
        self.assertEqual(handler.add_sec_business_days(date(2026, 6, 19), 4), date(2026, 6, 25))
        self.assertEqual(handler.count_sec_business_days(date(2026, 6, 19), date(2026, 6, 25)), 4)
        self.assertEqual(handler.subtract_sec_business_days(date(2026, 6, 25), 4), date(2026, 6, 18))

    def test_july_4_observed_2026_span(self) -> None:
        # Start Thu Jul 2, 2026 -> Fri Jul 3 (observed Independence Day), Sat/Sun skip ->
        # BD1 Mon Jul 6, BD2 Tue Jul 7, BD3 Wed Jul 8, BD4 Thu Jul 9
        self.assertEqual(handler.add_sec_business_days(date(2026, 7, 2), 4), date(2026, 7, 9))
        hols = handler.holidays_in_range(date(2026, 7, 2), date(2026, 7, 9))
        self.assertEqual(hols, [{"date": "2026-07-03", "name": "Independence Day"}])


class TestItem105TokenParsing(unittest.TestCase):
    def test_exact_item105_matching(self) -> None:
        self.assertEqual(handler.parse_item_tokens("1.05,9.01"), ["1.05", "9.01"])
        self.assertEqual(handler.parse_item_tokens(["1.05", "7.01", "9.01"]), ["1.05", "7.01", "9.01"])
        self.assertTrue(handler.is_form_8k_item105("8-K", ["1.05"]))
        self.assertTrue(handler.is_form_8k_item105("8-K/A", ["1.05", "9.01"]))
        # Reject false positives
        self.assertFalse(handler.is_form_8k_item105("8-K", ["11.05", "1.050", "8.01"]))
        self.assertFalse(handler.is_form_8k_item105("10-K", ["1.05"]))


class TestRFC3161ASN1PureStdlib(unittest.TestCase):
    def test_tsq_valid_under_openssl_and_tsr_verification(self) -> None:
        digest = hashlib.sha256(b"pd002-rfc3161-test").hexdigest()
        tsq = handler.build_rfc3161_tsq(digest, nonce_bytes=b"\x11\x22\x33\x44\x55\x66\x77\x88")
        if shutil.which("openssl"):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "req.tsq"
                p.write_bytes(tsq)
                proc = subprocess.run(
                    ["openssl", "ts", "-query", "-in", str(p), "-text"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("Hash Algorithm: sha256", proc.stdout)
                self.assertIn("Certificate required: yes", proc.stdout)

        # Verify valid TSR
        good_tsr = _build_synthetic_tsr(digest, pki_status=0)
        v = handler.verify_rfc3161_tsr(good_tsr, digest)
        self.assertTrue(v["ok"])
        self.assertEqual(v["pki_status"], 0)
        self.assertTrue(v["digest_verified"])
        self.assertEqual(v["gen_time_utc"], "2026-12-07T16:05:03Z")
        self.assertEqual(v["serial_number_hex"], "0123456789AB")

        # Reject PKIStatus=2 (like FreeTSA 55-byte error)
        rej_tsr = _build_synthetic_tsr(digest, pki_status=2, omit_token=True)
        vr = handler.verify_rfc3161_tsr(rej_tsr, digest)
        self.assertFalse(vr["ok"])
        self.assertIn("PKI_STATUS_REJECTED_2", vr["error"])

        # Reject tampered digest
        wrong_digest = hashlib.sha256(b"tampered").hexdigest()
        vt = handler.verify_rfc3161_tsr(good_tsr, wrong_digest)
        self.assertFalse(vt["ok"])
        self.assertEqual(vt["error"], "TSR_DIGEST_MISMATCH")

    def test_multi_tsa_failover_skips_rejected_primary(self) -> None:
        digest = hashlib.sha256(b"pd002-failover").hexdigest()
        calls = []

        def fake_tsa_post(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
            _ = (tsq, timeout)
            calls.append(url)
            if "digicert" in url:
                return 200, _build_synthetic_tsr(digest, pki_status=2, omit_token=True)
            return 200, _build_synthetic_tsr(digest, pki_status=0)

        res = handler.issue_rfc3161_timestamp(digest, tsa_post_fn=fake_tsa_post)
        self.assertTrue(res["ok"])
        self.assertEqual(res["tsa_provider"], "sectigo.com")
        self.assertEqual(len(calls), 2)
        self.assertTrue(res["digest_verified"])
        self.assertGreater(len(base64.b64decode(res["tsr_base64"])), 30)


class TestPD002EndToEndAndFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="pd002_test_")
        self.db_path = Path(self._td.name) / "cache.sqlite3"
        # Reset in-memory ticker cache between tests
        with handler._TICKER_MEM_LOCK:
            handler._TICKER_MEM_CACHE["fetched_at"] = 0.0
            handler._TICKER_MEM_CACHE["by_ticker"] = {}
            handler._TICKER_MEM_CACHE["by_cik"] = {}

    def tearDown(self) -> None:
        self._td.cleanup()

    def _make_mock_env(
        self,
        *,
        submissions_status: int = 200,
        efts_status: int = 200,
        tsa_fail_all: bool = False,
        include_overflow: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, int]]:
        counts = {"tickers": 0, "submissions": 0, "overflow": 0, "efts": 0, "tsa": 0}
        tickers_payload = {
            "0": {"cik_str": 731766, "ticker": "UNH", "title": "UNITEDHEALTH GROUP INC"},
            "1": {"cik_str": 1641601, "ticker": "RVRF", "title": "River Financial Corp"},
            "2": {"cik_str": 1535527, "ticker": "CRWD", "title": "CrowdStrike Holdings, Inc."},
        }
        unh_sub = {
            "cik": "0000731766",
            "entityType": "operating",
            "sic": "6324",
            "sicDescription": "HOSPITAL & MEDICAL SERVICE PLANS",
            "name": "UNITEDHEALTH GROUP INC",
            "tickers": ["UNH"],
            "exchanges": ["NYSE"],
            "filings": {
                "recent": {
                    "accessionNumber": [
                        "0000731766-26-000999",
                        "0000731766-24-000085",
                        "0000731766-24-000045",
                    ],
                    "filingDate": ["2026-10-15", "2024-03-08", "2024-02-22"],
                    "reportDate": ["2026-10-15", "2024-02-21", "2024-02-21"],
                    "acceptanceDateTime": [
                        "2026-10-15T12:00:00.000Z",
                        "2024-03-08T22:13:56.000Z",
                        "2024-02-22T21:08:47.000Z",
                    ],
                    "form": ["8-K", "8-K/A", "8-K"],
                    "items": ["2.02,9.01", "1.05,9.01", "1.05"],
                    "primaryDocument": ["earnings.htm", "unh-20240221.htm", "unh-20240221.htm"],
                    "primaryDocDescription": ["8-K", "8-K/A", "8-K"],
                },
                "files": (
                    [{"name": "CIK0000731766-submissions-001.json", "filingFrom": "2023-12-01", "filingTo": "2024-02-20"}]
                    if include_overflow
                    else []
                ),
            },
        }
        overflow_sub = {
            "accessionNumber": ["0000731766-24-000010"],
            "filingDate": ["2024-01-25"],
            "reportDate": ["2024-01-22"],
            "acceptanceDateTime": ["2024-01-25T18:00:00.000Z"],
            "form": ["8-K"],
            "items": ["1.05"],
            "primaryDocument": ["old-105.htm"],
            "primaryDocDescription": ["8-K"],
        }
        crwd_sub = {
            "cik": "0001535527",
            "entityType": "operating",
            "sic": "7372",
            "sicDescription": "SERVICES-PREPACKAGED SOFTWARE",
            "name": "CrowdStrike Holdings, Inc.",
            "tickers": ["CRWD"],
            "exchanges": ["Nasdaq"],
            "filings": {
                "recent": {
                    "accessionNumber": ["0001535527-26-000011"],
                    "filingDate": ["2026-09-01"],
                    "reportDate": ["2026-09-01"],
                    "acceptanceDateTime": ["2026-09-01T20:00:00.000Z"],
                    "form": ["8-K"],
                    "items": ["2.02"],
                    "primaryDocument": ["crwd.htm"],
                    "primaryDocDescription": ["8-K"],
                },
                "files": [],
            },
        }
        efts_unh = {
            "hits": {
                "total": {"value": 2, "relation": "eq"},
                "hits": [
                    {
                        "_source": {
                            "ciks": ["0000731766"],
                            "form": "8-K",
                            "file_date": "2024-02-22",
                            "items": ["1.05"],
                            "adsh": "0000731766-24-000045",
                        }
                    },
                    {
                        "_source": {
                            "ciks": ["0000731766"],
                            "form": "8-K/A",
                            "file_date": "2024-03-08",
                            "items": ["1.05", "9.01"],
                            "adsh": "0000731766-24-000085",
                        }
                    },
                ],
            }
        }

        def fake_sec_get(url: str) -> Tuple[int, Optional[Any], str, str]:
            if "company_tickers.json" in url:
                counts["tickers"] += 1
                raw = json.dumps(tickers_payload).encode()
                return 200, tickers_payload, handler.sha256_hex(raw), ""
            if "submissions-001.json" in url:
                counts["overflow"] += 1
                raw = json.dumps(overflow_sub).encode()
                return 200, overflow_sub, handler.sha256_hex(raw), ""
            if "CIK0000731766.json" in url:
                counts["submissions"] += 1
                if submissions_status != 200:
                    return submissions_status, None, "", f"HTTP {submissions_status}"
                raw = json.dumps(unh_sub).encode()
                return 200, unh_sub, handler.sha256_hex(raw), ""
            if "CIK0001535527.json" in url:
                counts["submissions"] += 1
                raw = json.dumps(crwd_sub).encode()
                return 200, crwd_sub, handler.sha256_hex(raw), ""
            if "efts.sec.gov" in url:
                counts["efts"] += 1
                if efts_status != 200:
                    return efts_status, None, "", f"HTTP {efts_status}"
                if "0000731766" in url:
                    raw = json.dumps(efts_unh).encode()
                    return 200, efts_unh, handler.sha256_hex(raw), ""
                empty = {"hits": {"total": {"value": 0}, "hits": []}}
                return 200, empty, handler.sha256_hex(json.dumps(empty)), ""
            return 404, None, "", "HTTP 404: Not Found"

        def fake_tsa_post(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
            _ = (url, timeout)
            counts["tsa"] += 1
            if tsa_fail_all:
                return 503, b""
            # Extract 32-byte digest from TSQ (after 04 20)
            idx = tsq.find(b"\x04\x20")
            dig_hex = tsq[idx + 2 : idx + 34].hex()
            return 200, _build_synthetic_tsr(dig_hex, pki_status=0)

        ctx = {
            "sec_get_fn": fake_sec_get,
            "tsa_post_fn": fake_tsa_post,
            "cache_db_path": self.db_path,
            "now_utc": datetime(2026, 12, 7, 16, 10, 0, tzinfo=timezone.utc),
        }
        return ctx, counts

    def test_live_witness_and_archive_cache_100pct_to_10pct_discount(self) -> None:
        ctx, counts = self._make_mock_env()
        # 1st call: live 100% ($0.0080 / 8000 micros)
        r1 = handler.handle({"ticker": "UNH", "days_back": 1095}, ctx=ctx)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["cik"], "0000731766")
        self.assertEqual(r1["company_name"], "UNITEDHEALTH GROUP INC")
        self.assertEqual(len(r1["recent_8k_item105_filings"]), 2)
        self.assertEqual(r1["accession_numbers"], ["0000731766-24-000085", "0000731766-24-000045"])
        self.assertEqual(r1["filing_timestamps_utc"], ["2024-03-08T22:13:56Z", "2024-02-22T21:08:47Z"])
        self.assertEqual(r1["statutory_4_business_day_clock"]["status"], "COMPLIANT_WITHIN_4_BUSINESS_DAYS")
        self.assertEqual(r1["statutory_4_business_day_clock"]["business_days_elapsed"], 1)
        self.assertEqual(r1["evidence"]["efts_corroboration"]["status"], "corroborated")
        self.assertEqual(r1["recent_8k_item105_filings"][1]["source"], "submissions+efts")
        self.assertTrue(r1["rfc3161_tsr"]["ok"])
        self.assertTrue(r1["rfc3161_tsr"]["digest_verified"])
        self.assertEqual(r1["rfc3161_tsr"]["digest_sha256"], r1["capture_sha256"])
        self.assertFalse(r1["archive_cache"]["cache_hit"])
        self.assertEqual(r1["archive_cache"]["discount_pct"], 0)
        self.assertEqual(r1["billing"]["paid_micros"], 8000)
        self.assertEqual(counts["submissions"], 1)

        # 2nd call: ArchiveCache 10% ($0.0008 / 800 micros) with immutable original capture_sha256!
        r2 = handler.handle({"cik": "731766", "days_back": 1095}, ctx=ctx)
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["archive_cache"]["cache_hit"])
        self.assertEqual(r2["archive_cache"]["discount_pct"], 90)
        self.assertEqual(r2["archive_cache"]["original_capture_sha256"], r1["capture_sha256"])
        self.assertEqual(r2["capture_sha256"], r1["capture_sha256"])
        self.assertEqual(r2["billing"]["paid_micros"], 800)
        self.assertEqual(r2["billing"]["pricing_tier"], "archive_cache_10pct")
        self.assertEqual(counts["submissions"], 1)  # Zero extra SEC calls!

    def test_clean_issuer_zero_item105_witness(self) -> None:
        ctx, _ = self._make_mock_env()
        r = handler.handle({"ticker": "CRWD"}, ctx=ctx)
        self.assertTrue(r["ok"])
        self.assertEqual(r["cik"], "0001535527")
        self.assertEqual(r["recent_8k_item105_filings"], [])
        self.assertEqual(r["statutory_4_business_day_clock"]["status"], "NO_ITEM105_DISCLOSURES_IN_WINDOW")
        self.assertTrue(r["rfc3161_tsr"]["ok"])

    def test_explicit_materiality_date_breach_detection(self) -> None:
        ctx, _ = self._make_mock_env()
        # UNH filed initial 8-K on 2024-02-22; if materiality was determined 2024-02-12 -> deadline 2024-02-16 -> BREACH!
        r = handler.handle({"ticker": "UNH", "materiality_determination_date": "2024-02-12"}, ctx=ctx)
        self.assertTrue(r["ok"])
        self.assertEqual(r["statutory_4_business_day_clock"]["status"], "BREACH_EXCEEDED_4_BUSINESS_DAYS")
        self.assertFalse(r["statutory_4_business_day_clock"]["within_4_business_days"])

    def test_efts_transient_500_degrades_gracefully_and_required_fails_closed(self) -> None:
        ctx, _ = self._make_mock_env(efts_status=500)
        r_ok = handler.handle({"ticker": "UNH"}, ctx=ctx)
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["evidence"]["efts_corroboration"]["status"], "unavailable_transient")

        r_fail = handler.handle({"ticker": "UNH", "efts_required": True, "force_live": True}, ctx=ctx)
        self.assertFalse(r_fail["ok"])
        self.assertEqual(r_fail["error"], "SEC_EFTS_UPSTREAM_ERROR")
        self.assertEqual(r_fail["billing"]["paid_micros"], 0)

    def test_fail_closed_zero_charge_adversarial_matrix(self) -> None:
        ctx, _ = self._make_mock_env()
        bad_inputs = [
            ("not_a_dict", "INVALID_INPUT_MUST_BE_JSON_OBJECT"),
            ({}, "MISSING_CIK_OR_TICKER"),
            ({"cik": "0000000000"}, "INVALID_CIK"),
            ({"cik": "abc123"}, "INVALID_CIK"),
            ({"cik": True}, "INVALID_CIK"),
            ({"ticker": "INVALID_ZZZ999"}, "INVALID_TICKER"),
            ({"ticker": "ZZZZ99"}, "UNKNOWN_SEC_TICKER"),
            ({"cik": "0000789019", "ticker": "UNH"}, "CIK_TICKER_MISMATCH"),
            ({"ticker": "UNH", "days_back": -5}, "INVALID_DAYS_BACK"),
            ({"ticker": "UNH", "days_back": True}, "INVALID_DAYS_BACK"),
            ({"ticker": "UNH", "days_back": 99999}, "INVALID_DAYS_BACK"),
            ({"ticker": "UNH", "materiality_determination_date": "not-a-date"}, "INVALID_MATERIALITY_DATE"),
            ({"ticker": "UNH", "ag_delay_days": 999}, "INVALID_AG_DELAY_DAYS"),
            ({"cik": "0009999999"}, "SEC_CIK_NOT_FOUND"),
        ]
        for payload, expected_err in bad_inputs:
            res = handler.handle(payload, ctx=ctx)  # type: ignore[arg-type]
            self.assertFalse(res["ok"], f"Expected fail-closed for {payload!r}")
            self.assertEqual(res["error"], expected_err)
            self.assertEqual(res["billing"]["paid_micros"], 0)
            self.assertEqual(res["billing"]["effective_price_micros"], 0)

        # SEC 403 fail-closed
        ctx403, _ = self._make_mock_env(submissions_status=403)
        r403 = handler.handle({"cik": "0000731766"}, ctx=ctx403)
        self.assertFalse(r403["ok"])
        self.assertEqual(r403["error"], "SEC_SUBMISSIONS_UPSTREAM_ERROR")
        self.assertEqual(r403["billing"]["paid_micros"], 0)

        # All-TSA failure fail-closed
        ctx_tsa_fail, _ = self._make_mock_env(tsa_fail_all=True)
        r_tsa = handler.handle({"cik": "0000731766"}, ctx=ctx_tsa_fail)
        self.assertFalse(r_tsa["ok"])
        self.assertEqual(r_tsa["error"], "RFC3161_TSA_ISSUANCE_FAILED")
        self.assertEqual(r_tsa["billing"]["paid_micros"], 0)

    def test_overflow_submissions_file_traversal(self) -> None:
        ctx, counts = self._make_mock_env(include_overflow=True)
        r = handler.handle({"ticker": "UNH", "days_back": 1095}, ctx=ctx)
        self.assertTrue(r["ok"])
        self.assertEqual(counts["overflow"], 1)
        self.assertIn("CIK0000731766-submissions-001.json", r["evidence"]["overflow_files_checked"])
        self.assertIn("0000731766-24-000010", r["accession_numbers"])
        self.assertEqual(r["item105_filings_count"], 3)


if (CARD_DIR / "pd002_runner.py").is_file():
    import pd002_runner  # noqa: E402

    class TestPD002RunnerAdapter(unittest.TestCase):
        def test_adapter_dynamic_pricing_and_fail_closed(self) -> None:
            def fake_fn(inp: Dict[str, Any]) -> Dict[str, Any]:
                mode = inp.get("mode")
                if mode == "live":
                    return {
                        "ok": True,
                        "cik": "0000731766",
                        "item105_filings_count": 2,
                        "rfc3161_tsr": {"tsa_provider": "digicert.com"},
                        "archive_cache": {"cache_hit": False},
                        "billing": {"paid_micros": 8000},
                    }
                if mode == "cache":
                    return {
                        "ok": True,
                        "cik": "0000731766",
                        "item105_filings_count": 2,
                        "rfc3161_tsr": {"tsa_provider": "digicert.com"},
                        "archive_cache": {"cache_hit": True},
                        "billing": {"paid_micros": 800},
                    }
                return handler._fail("SEC_CIK_NOT_FOUND", "not found")

            adapter = pd002_runner.PD002QuarkAdapter(fake_fn, timeout_sec=5.0)
            try:
                r_live = adapter.execute({"mode": "live"}, {})
                self.assertEqual(r_live.outcome, "ok")
                self.assertEqual(r_live.paid_micros, 8000)

                r_cache = adapter.execute({"mode": "cache"}, {})
                self.assertEqual(r_cache.outcome, "ok")
                self.assertEqual(r_cache.paid_micros, 800)

                r_fail = adapter.execute({"mode": "fail"}, {})
                self.assertEqual(r_fail.outcome, "fail")
                self.assertEqual(r_fail.paid_micros, 0)

                r_bad = adapter.execute("not_a_dict", {})
                self.assertEqual(r_bad.outcome, "fail")
                self.assertEqual(r_bad.paid_micros, 0)
            finally:
                adapter.close()


if __name__ == "__main__":
    unittest.main()
