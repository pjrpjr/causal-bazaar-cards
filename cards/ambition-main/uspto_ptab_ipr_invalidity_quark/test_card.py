"""Hermetic unit test suite for PD-009: uspto_ptab_ipr_invalidity_quark."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any, Dict, Optional, Tuple

import handler


def _build_der_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        len_b = bytes([n])
    elif n <= 0xFF:
        len_b = bytes([0x81, n])
    else:
        len_b = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + len_b + value


def _build_valid_tsr_b64(digest_hex: str, pki_status: int = 0) -> str:
    """Construct a minimal valid ASN.1 DER TimeStampResp embedding SHA-256 imprint."""
    status_seq = _build_der_tlv(0x30, _build_der_tlv(0x02, bytes([pki_status])))
    sha256_oid = bytes.fromhex("0609608648016503040201")
    alg_seq = _build_der_tlv(0x30, sha256_oid + b"\x05\x00")
    imprint = _build_der_tlv(0x30, alg_seq + _build_der_tlv(0x04, bytes.fromhex(digest_hex)))
    padding_sig = _build_der_tlv(0x04, b"pd009-cms-witness-padding-block-0123456789")
    token_seq = _build_der_tlv(0x30, imprint + padding_sig)
    resp = _build_der_tlv(0x30, status_seq + token_seq)
    return base64.b64encode(resp).decode("ascii")


_SAMPLE_GP_HTML = """<!DOCTYPE html>
<html>
<head><title>US7713930B2 - Acidic insulin preparations having improved stability - Google Patents</title></head>
<body>
<table>
<tr itemprop="backwardReferencesOrig" itemscope>
  <td><a href="/patent/US5656722A/en"><span itemprop="publicationNumber">US5656722A</span></a> <span itemprop="examinerCited">*</span></td>
  <td itemprop="priorityDate">1994-06-01</td>
  <td itemprop="publicationDate">1997-08-12</td>
  <td><span itemprop="assigneeOriginal">Hoechst AG</span></td>
  <td itemprop="title">Insulin glargine composition</td>
</tr>
<tr itemprop="backwardReferencesOrig" itemscope>
  <td><a href="/patent/US4444444A/en"><span itemprop="publicationNumber">US4444444A</span></a></td>
  <td itemprop="priorityDate">1982-01-01</td>
  <td itemprop="publicationDate">1984-04-24</td>
  <td><span itemprop="assigneeOriginal">Eli Lilly</span></td>
  <td itemprop="title">Acidic formulation</td>
</tr>
<tr itemprop="backwardReferencesOrig" itemscope>
  <td><a href="/patent/EP0368187A1/en"><span itemprop="publicationNumber">EP0368187A1</span></a> †</td>
  <td itemprop="priorityDate">1988-11-01</td>
  <td itemprop="publicationDate">1990-05-16</td>
  <td><span itemprop="assigneeOriginal">Novo Nordisk</span></td>
  <td itemprop="title">Zn insulin analog</td>
</tr>
<tr itemprop="detailedNonPatentLiterature" itemscope>
  <td itemprop="title">Owens et al., Diabetes Care 2000, Lantus stability *</td>
</tr>
<tr itemprop="forwardReferencesOrig" itemscope>
  <td><span itemprop="publicationNumber">US9991111B2</span></td>
  <td itemprop="publicationDate">2018-01-01</td>
  <td><span itemprop="assigneeOriginal">Sanofi</span></td>
  <td itemprop="title">Improved insulin</td>
</tr>
</table>
</body>
</html>
"""


class TestUsptoPtabIprInvalidityQuark(unittest.TestCase):
    def test_patent_normalization_and_fail_closed_formats(self) -> None:
        self.assertEqual(handler.normalize_us_patent_number("US8387612B2")["compact_id"], "US8387612B2")
        self.assertEqual(handler.normalize_us_patent_number("US 8,387,612 B2")["hyphen_id"], "US-8387612-B2")
        self.assertEqual(handler.normalize_us_patent_number("8387612")["core"], "8387612")
        self.assertEqual(handler.normalize_us_patent_number("RE44165")["compact_id"], "USRE44165")
        self.assertEqual(handler.normalize_us_patent_number("USRE44165E1")["hyphen_id"], "US-RE44165-E1")
        self.assertEqual(handler.normalize_us_patent_number("US20200123456A1")["core"], "20200123456")

        for bad in ("", "   ", "EP1234567B1", "CN109296971B", "123", "US12", "US8387612;ls", None, 12345):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    handler.normalize_us_patent_number(bad)  # type: ignore[arg-type]

    def test_fail_closed_invalid_inputs_zero_network_zero_charge(self) -> None:
        calls = []

        def _never_http(*args: Any) -> Tuple[int, str]:
            calls.append(args)
            return 500, ""

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            r1 = handler.handle({"patent_number": "EP1234567B1"}, http_fn=_never_http, cache_db_path=db)
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["paid_micros"], 0)
            self.assertEqual(calls, [])

            r2 = handler.handle({"patent_number": "US8387612B2", "unexpected_key": 1}, http_fn=_never_http, cache_db_path=db)
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["error"], "UNKNOWN_INPUT_KEYS")
            self.assertEqual(r2["paid_micros"], 0)

            r3 = handler.handle({}, http_fn=_never_http, cache_db_path=db)
            self.assertFalse(r3["ok"])
            self.assertEqual(r3["error"], "MISSING_PATENT_NUMBER")
            self.assertEqual(r3["paid_micros"], 0)

    def test_high_risk_ptab_prior_art_ed25519_tsa_and_archive_cache(self) -> None:
        http_calls = []

        def fake_http(url: str, method: str, body: Optional[Dict[str, Any]], headers: Dict[str, str], timeout: float) -> Tuple[int, str]:
            http_calls.append((method, url))
            if url.endswith("/patents/US-7713930-B2"):
                return 200, json.dumps({
                    "found": True,
                    "_source": {
                        "publication_number": "US-7713930-B2",
                        "title": "Acidic insulin preparations having improved stability",
                        "assignee_current": ["Sanofi-Aventis Deutschland GmbH"],
                        "assignee_original": ["Sanofi-Aventis Deutschland GmbH"],
                        "filing_date": "2008-11-18T00:00:00",
                        "grant_date": "2010-05-11T00:00:00",
                        "expiration_date": "2023-06-18T00:00:00",
                        "examiner": ["Nixon, Mark"],
                        "is_challenged": "true",
                        "is_litigated": "true",
                        "rating_validity": "C",
                        "num_cit_pat": 12,
                        "num_cit_npl": 4,
                        "num_cit_pat_forward": 18,
                    },
                })
            if url.endswith("/cases/ptab/_search"):
                return 200, json.dumps({
                    "hits": {
                        "hits": [
                            {
                                "_source": {
                                    "case_number": "IPR2017-01528",
                                    "type": "IPR",
                                    "up_status_concat": "Final Written Decision",
                                    "claim_outcome_at_institution": "All Claims Instituted",
                                    "claim_outcome_at_fwd": "All Claims Unpatentable",
                                    "filing_date": "2017-06-05T00:00:00.000Z",
                                }
                            }
                        ]
                    }
                })
            if url.endswith("/patents/US-7713930-B2/cases"):
                return 200, json.dumps({"ptab": [{"case_number": "IPR2017-01528"}], "prosecution": []})
            if url.endswith("/cases/ptab/IPR2017-01528"):
                return 200, json.dumps({
                    "_source": {
                        "case_number": "IPR2017-01528",
                        "type": "IPR",
                        "up_status_concat": "Final Written Decision",
                        "up_institution_outcome": "Instituted - Granted",
                        "claim_outcome_at_institution": "All Claims Instituted",
                        "claim_outcome_at_fwd": "All Claims Unpatentable",
                        "filing_date": "2017-06-05T00:00:00.000Z",
                        "up_institution_date": "2017-12-13T00:00:00.000Z",
                        "up_termination_date": "2018-12-12T00:00:00.000Z",
                        "petitioners": ["Mylan Pharmaceuticals Inc."],
                        "patent_owners": ["Sanofi-Aventis Deutschland GmbH"],
                        "judges": {"author": ["R. A. Pollock"], "panel": ["R. A. Pollock"]},
                        "filings": [
                            {
                                "docket_number": 12,
                                "up_type": "Institution Decision",
                                "docket_text": "Institution Decision Granting Review",
                                "filing_date": "2017-12-13",
                                "full_text": "We institute an inter partes review as to claims 1-20 of the 930 patent under 35 U.S.C. § 103.",
                            },
                            {
                                "docket_number": 87,
                                "up_type": "Final Decision",
                                "docket_text": "Final Written Decision Finding Claims 1-20 Unpatentable",
                                "filing_date": "2018-12-12",
                                "full_text": "FINAL WRITTEN DECISION Finding Claims 1-20 Unpatentable under 35 U.S.C. § 103.",
                            },
                            {
                                "docket_number": 1006,
                                "type": "Exhibit",
                                "docket_text": "Lougheed et al., Physical Stability of Insulin, Diabetes 32:424 (1983)",
                                "filing_date": "2017-06-05",
                            },
                        ],
                    }
                })
            if "/pqai/patent" in url:
                return 200, json.dumps({"results": [{"id": "WO1998012345A1", "publication_id": "WO1998012345A1", "type": "patent", "title": "Stabilized insulin formulation"}]})
            if "patents.google.com/patent/US7713930B2/en" in url:
                return 200, _SAMPLE_GP_HTML
            return 404, "{}"

        sub_calls = []

        def fake_sub(card_id: str, inp: Dict[str, Any], max_micros: int, idem_key: str, timeout: float) -> Dict[str, Any]:
            sub_calls.append((card_id, inp))
            tsr_b64 = _build_valid_tsr_b64(inp["sha256"])
            return {
                "ok": True,
                "card_id": card_id,
                "transport": "store_v2_live",
                "run_id": "r_test_tsa_001",
                "receipt_sig": "sig_test_001",
                "paid_micros": 15000,
                "output": {
                    "ok": True,
                    "tsa_provider": "digicert.com",
                    "pki_status": "granted",
                    "gen_time_utc": "2026-12-07T18:00:00Z",
                    "serial_number_hex": "0xabc123",
                    "cms_signature_verified": True,
                    "tsr_base64": tsr_b64,
                },
            }

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db = td_path / "cache.sqlite3"
            kdir = td_path / "keys"

            # Cold call (gateway underscore metadata stripped cleanly)
            r1 = handler.handle(
                {"patent_number": "US7713930B2", "include_prior_art": True, "_max_price_micros": 40000, "_run_id": "r_gw_1"},
                http_fn=fake_http,
                subcard_invoker=fake_sub,
                cache_db_path=db,
                key_dir=kdir,
            )
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["patent_number"], "US7713930B2")
            self.assertEqual(r1["ptab_trials_count"], 1)
            self.assertEqual(r1["invalidity_risk_tier"], "HIGH")
            self.assertEqual(r1["trials"][0]["trial_number"], "IPR2017-01528")
            self.assertEqual(r1["trials"][0]["challenged_claims"], list(range(1, 21)))
            self.assertIn("35 U.S.C. § 103", r1["trials"][0]["asserted_grounds"])
            self.assertFalse(r1["cache_hit"])
            self.assertEqual(r1["archive_cache_discount_pct"], 0)
            self.assertEqual(r1["paid_micros"], 40000)
            self.assertTrue(r1["witness"]["tsa"]["ok"])
            self.assertTrue(r1["witness"]["tsa"]["digest_verified"])
            self.assertEqual(r1["witness"]["tsa"]["sibling_run_id"], "r_test_tsa_001")
            self.assertTrue(r1["witness"]["ed25519"]["ok"])
            self.assertTrue(r1["witness"]["ed25519"]["self_verified"])

            # Verify examiner, third-party, PTAB exhibit, and PQAI references present
            cited_bys = {item["cited_by"] for item in r1["asserted_prior_art"]}
            self.assertIn("ptab_petitioner", cited_bys)
            self.assertIn("examiner", cited_bys)
            self.assertIn("third_party", cited_bys)
            self.assertIn("semantic_pqai", cited_bys)

            # Warm repeat call -> 10% ArchiveCache price ($0.004) with 0 new network calls
            calls_before = len(http_calls)
            r2 = handler.handle(
                {"patent_number": "US7713930B2", "include_prior_art": True},
                http_fn=fake_http,
                subcard_invoker=fake_sub,
                cache_db_path=db,
                key_dir=kdir,
            )
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["cache_hit"])
            self.assertEqual(r2["archive_cache_discount_pct"], 90)
            self.assertEqual(r2["paid_micros"], 4000)
            self.assertEqual(len(http_calls), calls_before)
            self.assertEqual(r2["evidence_sha256"], r1["evidence_sha256"])

    def test_tampered_tsa_fails_closed_and_is_not_cached(self) -> None:
        def fake_http(url: str, method: str, body: Optional[Dict[str, Any]], headers: Dict[str, str], timeout: float) -> Tuple[int, str]:
            if url.endswith("/patents/US-8387612-B2"):
                return 200, json.dumps({"found": True, "_source": {"publication_number": "US-8387612-B2", "title": "Heating unit"}})
            if url.endswith("/cases/ptab/_search"):
                return 200, json.dumps({"hits": {"hits": []}})
            if url.endswith("/cases"):
                return 200, json.dumps({"ptab": [], "prosecution": []})
            if "/pqai/patent" in url:
                return 200, json.dumps({"results": []})
            return 404, ""

        def bad_tsa(card_id: str, inp: Dict[str, Any], max_micros: int, idem_key: str, timeout: float) -> Dict[str, Any]:
            wrong_digest = "0" * 64
            return {
                "ok": True,
                "card_id": card_id,
                "output": {"ok": True, "tsr_base64": _build_valid_tsr_b64(wrong_digest)},
            }

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            r = handler.handle({"patent_number": "US8387612B2"}, http_fn=fake_http, subcard_invoker=bad_tsa, cache_db_path=db)
            self.assertFalse(r["ok"])
            self.assertEqual(r["error"], "TSA_DER_VERIFICATION_FAILED")
            self.assertEqual(r["paid_micros"], 0)

    def test_google_patents_503_failover_to_us_zero_ram_fetch_and_nonexistent_patent(self) -> None:
        invoked_siblings = []

        def fake_http_503(url: str, method: str, body: Optional[Dict[str, Any]], headers: Dict[str, str], timeout: float) -> Tuple[int, str]:
            if "patents.google.com" in url:
                return 503, "Service Unavailable"
            if url.endswith("/patents/US-8387612-B2"):
                return 200, json.dumps({"found": True, "_source": {"publication_number": "US-8387612-B2", "title": "Heating unit", "citations_pat": ["US-5462740-A"]}})
            if url.endswith("/cases/ptab/_search"):
                return 200, json.dumps({"hits": {"hits": []}})
            if url.endswith("/cases"):
                return 200, json.dumps({"ptab": [], "prosecution": []})
            if "/pqai/patent" in url:
                return 200, json.dumps({"results": []})
            return 404, ""

        def fake_sub(card_id: str, inp: Dict[str, Any], max_micros: int, idem_key: str, timeout: float) -> Dict[str, Any]:
            invoked_siblings.append(card_id)
            if card_id == handler.SIBLING_WEB_CARD_ID:
                return {
                    "ok": True,
                    "card_id": card_id,
                    "run_id": "r_web_1",
                    "paid_micros": 20000,
                    "output": {"ok": True, "title": "US8387612B2 - Heating unit - Google Patents", "markdown": "# US8387612B2"},
                }
            return {
                "ok": True,
                "card_id": card_id,
                "run_id": "r_tsa_1",
                "paid_micros": 15000,
                "output": {"ok": True, "tsr_base64": _build_valid_tsr_b64(inp["sha256"])},
            }

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cache.sqlite3"
            kdir = Path(td) / "keys"
            res = handler.handle(
                {"patent_number": "US8387612B2"},
                http_fn=fake_http_503,
                subcard_invoker=fake_sub,
                cache_db_path=db,
                key_dir=kdir,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["invalidity_risk_tier"], "LOW")
            self.assertIn(handler.SIBLING_WEB_CARD_ID, invoked_siblings)
            self.assertIn(handler.SIBLING_TSA_CARD_ID, invoked_siblings)

            # Nonexistent patent fails closed at $0
            res_404 = handler.handle(
                {"patent_number": "US99999999B2"},
                http_fn=lambda *a: (404, "{}"),
                subcard_invoker=lambda *a: {"ok": False},
                cache_db_path=db,
                key_dir=kdir,
            )
            self.assertFalse(res_404["ok"])
            self.assertEqual(res_404["error"], "PATENT_NOT_FOUND")
            self.assertEqual(res_404["paid_micros"], 0)


if __name__ == "__main__":
    unittest.main()
