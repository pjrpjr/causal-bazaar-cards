"""Isolated unit & adversarial test suite for PD-010 (`fda_505b2_paragraph_iv_litigation_molecule`).

Runs 100% offline with zero network calls and zero ResourceWarnings under:
  python3 -W error::ResourceWarning -m unittest -v test_card.py
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler as mod  # noqa: E402


def _build_synthetic_ob_zip() -> bytes:
    products = "\n".join(
        [
            "Ingredient~DF;Route~Trade_Name~Applicant~Strength~Appl_Type~Appl_No~Product_No~TE_Code~Approval_Date~RLD~RS~Type~Applicant_Full_Name",
            "LOXAPINE~POWDER;INHALATION~ADASUVE~NOVA PNEUMA~10MG~N~022549~001~~Dec 21, 2012~Yes~Yes~RX~NOVA PNEUMA INC",
            "GEPIRONE HYDROCHLORIDE~TABLET, EXTENDED RELEASE;ORAL~EXXUA~FABRE KRAMER~18.2MG~N~021164~001~~Sep 22, 2023~Yes~Yes~RX~FABRE KRAMER PHARMACEUTICALS INC",
            "DEFERIPRONE~TABLET;ORAL~FERRIPROX~CHIESI~500MG~N~021825~001~AB~Oct 14, 2011~Yes~Yes~RX~CHIESI USA INC",
            "APIXABAN~TABLET;ORAL~ELIQUIS~BRISTOL MYERS SQUIBB~5MG~N~202155~002~AB~Dec 28, 2012~Yes~Yes~RX~BRISTOL MYERS SQUIBB CO",
            "APIXABAN~TABLET;ORAL~APIXABAN~MICRO LABS~5MG~A~210001~001~AB~Dec 23, 2019~No~No~RX~MICRO LABS LTD",
            "RIVAROXABAN~TABLET;ORAL~XARELTO~JANSSEN~20MG~N~022406~003~~Jul 1, 2011~Yes~Yes~RX~JANSSEN PHARMACEUTICALS INC",
        ]
    )
    patents = "\n".join(
        [
            "Appl_Type~Appl_No~Product_No~Patent_No~Patent_Expire_Date_Text~Drug_Substance_Flag~Drug_Product_Flag~Patent_Use_Code~Delist_Flag~Submission_Date",
            "N~022549~001~8387612~Oct 23, 2026~~Y~~~Mar 29, 2013",
            "N~021164~001~7538116~Sep 2, 2030~~Y~~~Oct 20, 2023",
            "N~202155~002~9326945~Feb 24, 2031~~Y~U-1365~~Jun 1, 2016",
            "N~202155~002~6967208~Nov 21, 2026~Y~Y~~~Jan 10, 2013",
            "N~022406~003~9539218~Feb 13, 2034~~Y~U-2010~~Feb 1, 2017",
        ]
    )
    exclusivities = "\n".join(
        [
            "Appl_Type~Appl_No~Product_No~Exclusivity_Code~Exclusivity_Date",
            "N~021164~001~NCE~Sep 22, 2028",
            "N~021825~001~ODE-417~Apr 30, 2028",
            "N~202155~002~PED~Aug 24, 2031",
            "N~022406~003~GAIN~Dec 31, 2029",
        ]
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("products.txt", products)
        zf.writestr("patent.txt", patents)
        zf.writestr("exclusivity.txt", exclusivities)
    return buf.getvalue()


def _build_synthetic_piv_xlsx() -> bytes:
    shared = [
        "10/27/2026 Paragraph IV List Updates (Public)",
        "DRUG NAME",
        "DOSAGE FORM",
        "STRENGTH",
        "RLD/NDA",
        "DATE OF SUBMISSION",
        "NUMBER OF ANDAs SUBMITTED",
        "180-DAY STATUS",
        "180-DAY DECISION POSTING DATE",
        "DATE OF FIRST APPLICANTAPPROVAL",
        "DATE OF FIRST COMMERCIAL MARKETING BY FTF",
        "EXPIRATION DATE OF LAST QUALIFYING PATENT",
        "Apixaban ",
        "Tablets",
        "2.5 mg and 5 mg",
        "Eliquis\n202155",
        "Eligible",
        "Rivaroxaban",
        "2.5 mg",
        "Xarelto\n22406",
        "Extinguished",
        "Semaglutide ",
        "Injection",
        "2 mg/1.5 mL",
        "Ozempic\n209637",
    ]
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s.replace('&', '&amp;')}</t></si>" for s in shared)
        + "</sst>"
    )
    # Row 5 tests sparse cell jump from F5 -> K5 (skipping G..J) exactly like real FDA Ozempic row!
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>1</v></c><c r="B2" t="s"><v>2</v></c><c r="C2" t="s"><v>3</v></c>'
        '<c r="D2" t="s"><v>4</v></c><c r="E2" t="s"><v>5</v></c><c r="F2" t="s"><v>6</v></c>'
        '<c r="G2" t="s"><v>7</v></c><c r="H2" t="s"><v>8</v></c><c r="I2" t="s"><v>9</v></c>'
        '<c r="J2" t="s"><v>10</v></c><c r="K2" t="s"><v>11</v></c>'
        "</row>"
        '<row r="3">'
        '<c r="A3" t="s"><v>12</v></c><c r="B3" t="s"><v>13</v></c><c r="C3" t="s"><v>14</v></c>'
        '<c r="D3" t="s"><v>15</v></c><c r="E3"><v>42732</v></c><c r="F3"><v>25</v></c>'
        '<c r="G3" t="s"><v>16</v></c><c r="H3"><v>43844</v></c><c r="I3"><v>43822</v></c>'
        '<c r="K3"><v>47903</v></c>'
        "</row>"
        '<row r="4">'
        '<c r="A4" t="s"><v>17</v></c><c r="B4" t="s"><v>13</v></c><c r="C4" t="s"><v>18</v></c>'
        '<c r="D4" t="s"><v>19</v></c><c r="E4"><v>43423</v></c><c r="F4"><v>4</v></c>'
        '<c r="G4" t="s"><v>20</v></c><c r="H4"><v>45719</v></c><c r="K4"><v>45609</v></c>'
        "</row>"
        '<row r="5">'
        '<c r="A5" t="s"><v>21</v></c><c r="B5" t="s"><v>22</v></c><c r="C5" t="s"><v>23</v></c>'
        '<c r="D5" t="s"><v>24</v></c><c r="E5"><v>44536</v></c><c r="F5"><v>7</v></c>'
        '<c r="K5"><v>48751</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


def _build_synthetic_tsr(digest_hex: str, *, pki_status: int = 0) -> bytes:
    """Build a valid minimal ASN.1 DER RFC 3161 TimeStampResp matching digest_hex."""
    digest_bytes = bytes.fromhex(digest_hex)
    alg_id = mod._der_tlv(0x30, mod._SHA256_OID_DER + b"\x05\x00")
    msg_imprint = mod._der_tlv(0x30, alg_id + mod._der_tlv(0x04, digest_bytes))
    policy_oid = mod._der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x01")
    serial = mod._der_integer_from_bytes(b"\x12\x34\x56\x78")
    gen_time = mod._der_tlv(0x18, b"20261208014500Z")
    tst_info = mod._der_tlv(0x30, b"\x02\x01\x01" + policy_oid + msg_imprint + serial + gen_time)
    encap = mod._der_tlv(0x30, mod._TSTINFO_OID_DER + mod._der_tlv(0xA0, mod._der_tlv(0x04, tst_info)))
    signed_data = mod._der_tlv(0x30, b"\x02\x01\x03" + mod._der_tlv(0x31, b"") + encap)
    ci_oid = mod._der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
    ts_token = mod._der_tlv(0x30, ci_oid + mod._der_tlv(0xA0, signed_data))
    status_info = mod._der_tlv(0x30, mod._der_tlv(0x02, bytes([pki_status])))
    return mod._der_tlv(0x30, status_info + ts_token)


def _atom_feed(entries: list[tuple[str, str, str, str]]) -> bytes:
    parts = ['<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">']
    for title, href, pub, summary in entries:
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        parts.append(
            f"<entry><title>{esc(title)}</title>"
            f'<link href="{esc(href)}" rel="alternate"/>'
            f"<id>{esc(href)}</id><published>{esc(pub)}</published>"
            f"<summary>{esc(summary)}</summary></entry>"
        )
    parts.append("</feed>")
    return "".join(parts).encode("utf-8")


class TestPD010FDAPIVLitigationMolecule(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pd010_test_")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "pd010_test.sqlite3"
        self.seed_path = self.tmp_dir / "pd010_ed25519.seed"
        self.ob_zip = _build_synthetic_ob_zip()
        self.piv_xlsx = _build_synthetic_piv_xlsx()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_fake_http(self, *, fail_ob: bool = False, fail_cl: bool = False):
        piv_page = b'<a href="/media/194880/download?attachment">Paragraph IV Patent Certifications (PPIV) as of October 27, 2026</a>'

        def fake_get(url: str, *, allowed_hosts, max_bytes, timeout=15.0, headers=None, retries=1):
            if "media/76860/download" in url:
                if fail_ob:
                    return 503, b"", {}, "HTTP 503: Service Unavailable"
                return 200, self.ob_zip, {"last-modified": "Fri, 13 Nov 2026 16:03:15 GMT"}, ""
            if "patent-certifications-and-suitability-petitions" in url:
                return 200, piv_page, {}, ""
            if "media/194880/download" in url:
                return 200, self.piv_xlsx, {"last-modified": "Fri, 30 Oct 2026 17:35:18 GMT"}, ""
            if "courtlistener.com" in url:
                if fail_cl:
                    return 503, b"", {}, "HTTP 503: Upstream Unavailable"
                if "apixaban" in url.lower() or "9%2C326%2C945" in url or "eliquis" in url.lower():
                    if "/api/rest/v4/" in url:
                        payload = {
                            "results": [
                                {
                                    "docket_id": 75017581,
                                    "caseName": "Bristol-Myers Squibb Company v. TAHO Pharmaceuticals Limited",
                                    "docketNumber": "1:26-cv-01374-UNA",
                                    "court": "District of Delaware",
                                    "docket_absolute_url": "/docket/75017581/bristol-myers-squibb-company-v-taho-pharmaceuticals-limited/",
                                    "dateFiled": "2026-10-26",
                                    "snippet": "Action under 35 U.S.C. 271(e)(2) relating to Eliquis (apixaban) Patent No. 9,326,945.",
                                }
                            ]
                        }
                        return 200, json.dumps(payload).encode("utf-8"), {}, ""
                    xml_bytes = _atom_feed(
                        [
                            (
                                "Bristol-Myers Squibb Company v. TAHO Pharmaceuticals Limited",
                                "https://www.courtlistener.com/docket/75017581/1/bristol-myers-squibb-company-v-taho-pharmaceuticals-limited/",
                                "2026-10-26T00:00:00-04:00",
                                "Case 1:26-cv-01374-UNA IN THE UNITED STATES DISTRICT COURT FOR THE DISTRICT OF DELAWARE "
                                "Action under 35 U.S.C. 271(e)(2) regarding Eliquis (apixaban) U.S. Patent No. 9,326,945 ANDA.",
                            ),
                            (
                                "United States v. Swett",
                                "https://www.courtlistener.com/docket/72319829/36/united-states-v-swett/",
                                "2026-11-10T00:00:00-05:00",
                                "Patient transitioned to apixaban (Eliquis) 5 mg twice daily.",
                            ),
                            (
                                "Burch v. Dignity Health",
                                "https://www.courtlistener.com/docket/75006996/1/burch-v-thomas-md/",
                                "2026-10-23T00:00:00-07:00",
                                "Medical malpractice medication verification for apixaban.",
                            ),
                        ]
                    )
                    return 200, xml_bytes, {}, ""
                if "8%2C387%2C612" in url or "adasuve" in url.lower() or "loxapine" in url.lower():
                    # Adversarial noise: Juul e-cig vape patent & prisoner medical record (MUST be excluded!)
                    xml_bytes = _atom_feed(
                        [
                            (
                                "Juul Labs Inc v. EZfumes",
                                "https://www.courtlistener.com/docket/60001111/1/juul-labs-inc-v-ezfumes/",
                                "2025-05-01T00:00:00-04:00",
                                "E-cigarette vaporizer patent litigation citing 8,387,612.",
                            ),
                            (
                                "Couch v. State of CA",
                                "https://www.courtlistener.com/docket/68256654/36/couch-v-state-of-ca/",
                                "2025-04-01T00:00:00-07:00",
                                "Department of Corrections medication record mentioning Adasuve loxapine.",
                            ),
                        ]
                    )
                    return 200, xml_bytes, {}, ""
                return 200, _atom_feed([]), {}, ""
            return 404, b"", {}, "Not Found"

        return fake_get

    def _make_fake_tsa(self, *, reject: bool = False):
        def fake_tsa_post(url: str, tsq: bytes, timeout: float):
            if reject:
                return 503, b""
            # Extract 32-byte digest from TSQ
            _, outer, _ = mod._der_read_tlv(tsq, 0)
            parts = mod._der_iter_children(outer)
            imprint_parts = mod._der_iter_children(parts[1][1])
            digest_hex = imprint_parts[1][1].hex()
            return 200, _build_synthetic_tsr(digest_hex, pki_status=0)

        return fake_tsa_post

    def test_01_ed25519_rfc8032_and_openssl_interop(self) -> None:
        digest = hashlib.sha256(b"pd010-fda-piv-witness-vector").hexdigest()
        res = mod.sign_witness_ed25519(digest, seed_path=self.seed_path)
        self.assertTrue(res["signed"])
        self.assertTrue(res["self_verified"])
        self.assertEqual(res["algorithm"], "Ed25519")
        sig = base64.b64decode(res["signature_b64"])
        self.assertEqual(len(sig), 64)
        seed = bytes.fromhex(self.seed_path.read_text(encoding="ascii").strip())
        pk = mod.ed25519_public_from_seed(seed)
        self.assertTrue(mod.ed25519_verify(pk, digest.encode("ascii"), sig))
        # Tampered digest MUST fail verification
        bad_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        self.assertFalse(mod.ed25519_verify(pk, bad_digest.encode("ascii"), sig))

        # Cross-verify with system OpenSSL when present
        if shutil.which("openssl"):
            pub_p = self.tmp_dir / "pub.pem"
            msg_p = self.tmp_dir / "msg.bin"
            sig_p = self.tmp_dir / "sig.bin"
            pub_p.write_text(res["pubkey_pem"], encoding="ascii")
            msg_p.write_bytes(digest.encode("ascii"))
            sig_p.write_bytes(sig)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_p),
                    "-rawin",
                    "-in",
                    str(msg_p),
                    "-sigfile",
                    str(sig_p),
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"OpenSSL verify failed: {proc.stdout} {proc.stderr}")

    def test_02_rfc3161_der_builder_and_verifier(self) -> None:
        digest = hashlib.sha256(b"pd010-tsr-test").hexdigest()
        tsq = mod.build_rfc3161_tsq(digest)
        self.assertTrue(tsq.startswith(b"\x30"))
        valid_tsr = _build_synthetic_tsr(digest, pki_status=0)
        ver = mod.verify_rfc3161_tsr(valid_tsr, digest)
        self.assertTrue(ver["ok"])
        self.assertTrue(ver["digest_verified"])
        self.assertEqual(ver["gen_time_utc"], "2026-12-08T01:45:00Z")
        self.assertEqual(ver["serial_number_hex"], "12345678")
        # Wrong digest MUST fail closed
        wrong = hashlib.sha256(b"tampered").hexdigest()
        ver_bad = mod.verify_rfc3161_tsr(valid_tsr, wrong)
        self.assertFalse(ver_bad["ok"])
        self.assertEqual(ver_bad["error"], "TSR_DIGEST_MISMATCH")
        # Rejected PKIStatus=2 MUST fail closed
        rej_tsr = _build_synthetic_tsr(digest, pki_status=2)
        ver_rej = mod.verify_rfc3161_tsr(rej_tsr, digest)
        self.assertFalse(ver_rej["ok"])
        self.assertEqual(ver_rej["error"], "PKI_STATUS_REJECTED_2")

    def test_03_exclusivity_decoder_full_taxonomy(self) -> None:
        for code, expected_family, blocks_505b2_sub in [
            ("NCE", "NCE", True),
            ("NCE*", "NCE", True),
            ("ODE", "ODE", False),
            ("ODE*", "ODE", False),
            ("ODE-417", "ODE", False),
            ("PED", "PED", False),
            ("GAIN", "GAIN", True),
            ("CGT", "CGT", False),
            ("NP", "NCI_3YR", False),
            ("NPP", "NCI_3YR", False),
            ("NS", "NCI_3YR", False),
            ("NDF", "NCI_3YR", False),
            ("I-958", "NCI_3YR", False),
            ("M-14", "NCI_3YR", False),
            ("D-188", "NCI_3YR", False),
            ("RTO", "NCI_3YR", False),
            ("PC", "PC_180D", False),
            ("W", "WAIVED", False),
        ]:
            info = mod.decode_exclusivity_code(code)
            self.assertEqual(info["family"], expected_family, msg=f"code={code}")
            self.assertEqual(info["blocks_505b2_submission"], blocks_505b2_sub, msg=f"code={code}")

    def test_04_piv_xlsx_sparse_column_alignment_and_dates(self) -> None:
        title, rows = mod.parse_fda_piv_xlsx(self.piv_xlsx)
        self.assertIn("10/27/2026", title)
        self.assertEqual(len(rows), 3)
        eliquis = rows[0]
        self.assertEqual(eliquis["appl_no"], "202155")
        self.assertEqual(eliquis["rld_name"], "Eliquis")
        self.assertEqual(eliquis["submission_date"], "2016-12-28")
        self.assertEqual(eliquis["first_applicant_andas_count"], 25)
        self.assertEqual(eliquis["exclusivity_180_day_status"], "Eligible")
        self.assertEqual(eliquis["last_qualifying_patent_expiry"], "2031-02-24")
        xarelto = rows[1]
        self.assertEqual(xarelto["appl_no"], "022406")  # Zero-padded!
        ozempic = rows[2]
        self.assertEqual(ozempic["appl_no"], "209637")
        # Sparse column jump F5 -> K5 MUST put 48751 in last_qualifying_patent_expiry, NOT 180-day status!
        self.assertEqual(ozempic["exclusivity_180_day_status"], "")
        self.assertEqual(ozempic["last_qualifying_patent_expiry"], "2033-06-21")

    def test_05_clear_verdict_adasuve_and_noise_rejection(self) -> None:
        ctx = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(),
            "tsa_post_fn": self._make_fake_tsa(),
        }
        res = mod.handle(
            {"appl_no": "022549", "patent_id": "US8387612B2", "drug_name": "ADASUVE", "reference_date": "2026-12-08"},
            ctx=ctx,
        )
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["appl_no"], "022549")
        self.assertEqual(res["drug_name"], "ADASUVE")
        self.assertEqual(res["active_ingredient"], "LOXAPINE")
        self.assertEqual(res["entry_clearance_verdict"], "CLEAR")
        self.assertEqual(res["piv_certifications"], [])
        self.assertEqual(res["exclusivity_blocks"], [])
        # Juul vape + prisoner medical record MUST be filtered out!
        self.assertEqual(res["hatch_waxman_dockets"], [])
        self.assertTrue(res["witness"]["ed25519"]["signed"])
        self.assertTrue(res["witness"]["tsa"]["ok"])
        self.assertEqual(res["billing"]["paid_micros"], mod.LIST_PRICE_MICROS)
        self.assertFalse(res["archive_cache"]["cache_hit"])

        # ArchiveCache repeat hit -> 90% discount ($0.0030) with bit-identical witness!
        # Also verify Causal Bazaar MCP framework metadata keys (_max_price_micros, _estimated_usd) are cleanly accepted
        res2 = mod.handle(
            {
                "appl_no": "022549",
                "patent_id": "US8387612B2",
                "drug_name": "ADASUVE",
                "reference_date": "2026-12-08",
                "_max_price_micros": 30000,
                "_estimated_usd": 0.03,
            },
            ctx=ctx,
        )
        self.assertTrue(res2["ok"])
        self.assertTrue(res2["archive_cache"]["cache_hit"])
        self.assertEqual(res2["archive_cache"]["discount_pct"], 90)
        self.assertEqual(res2["billing"]["paid_micros"], mod.CACHE_HIT_PRICE_MICROS)
        self.assertEqual(res2["witness"]["sha256"], res["witness"]["sha256"])
        self.assertEqual(res2["witness"]["ed25519"]["signature_b64"], res["witness"]["ed25519"]["signature_b64"])

    def test_06_gated_verdict_nce_and_ode(self) -> None:
        ctx = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(),
            "tsa_post_fn": self._make_fake_tsa(),
        }
        # EXXUA: active NCE (Sep 22, 2028) + active patent (Sep 2, 2030) -> GATED
        res_nce = mod.handle({"appl_no": "021164", "reference_date": "2026-12-08"}, ctx=ctx)
        self.assertTrue(res_nce["ok"])
        self.assertEqual(res_nce["entry_clearance_verdict"], "GATED")
        self.assertEqual(len(res_nce["exclusivity_blocks"]), 1)
        self.assertEqual(res_nce["exclusivity_blocks"][0]["code_family"], "NCE")
        self.assertEqual(res_nce["exclusivity_blocks"][0]["nce_minus_1_filing_date"], "2027-09-22")
        self.assertEqual(res_nce["verdict_rationale"]["earliest_unblocked_505b2_submission_date"], "2027-09-22")
        self.assertEqual(res_nce["verdict_rationale"]["earliest_unblocked_505b2_approval_date"], "2030-09-02")

        # FERRIPROX: active ODE-417 (Apr 30, 2028), 0 patents -> GATED (lookup by drug_name only!)
        res_ode = mod.handle({"drug_name": "FERRIPROX", "reference_date": "2026-12-08"}, ctx=ctx)
        self.assertTrue(res_ode["ok"])
        self.assertEqual(res_ode["appl_no"], "021825")
        self.assertEqual(res_ode["entry_clearance_verdict"], "GATED")
        self.assertEqual(res_ode["exclusivity_blocks"][0]["code_family"], "ODE")
        self.assertTrue(res_ode["exclusivity_blocks"][0]["is_active"])

    def test_07_litigated_verdict_and_sibling_tsa_composition(self) -> None:
        def fake_sibling_tsa(digest_hex: str):
            tsr = _build_synthetic_tsr(digest_hex, pki_status=0)
            return {
                "ok": True,
                "source": f"sibling_card:{mod.SIBLING_TSA_CARD_ID}",
                "tsa_provider": "digicert.com",
                "pki_status": 0,
                "pki_status_label": "GRANTED",
                "digest_algorithm": "sha256",
                "digest_sha256": digest_hex,
                "digest_verified": True,
                "gen_time_utc": "2026-12-08T01:45:00Z",
                "serial_number_hex": "12345678",
                "tsr_bytes_len": len(tsr),
                "tsr_sha256": mod.sha256_hex(tsr),
                "tsr_base64": base64.b64encode(tsr).decode("ascii"),
            }

        ctx = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(),
            "sibling_tsa_fn": fake_sibling_tsa,
        }
        # Lookup by patent_id ONLY -> resolves NDA 202155 ELIQUIS!
        res = mod.handle({"patent_id": "US9326945B2", "reference_date": "2026-12-08"}, ctx=ctx)
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["appl_no"], "202155")
        self.assertEqual(res["drug_name"], "ELIQUIS")
        self.assertEqual(res["entry_clearance_verdict"], "LITIGATED")
        self.assertEqual(len(res["piv_certifications"]), 1)
        self.assertEqual(res["piv_certifications"][0]["first_applicant_andas_count"], 25)
        # Only BMS v. TAHO should survive (United States v. Swett & Burch v. Dignity Health filtered!)
        self.assertEqual(len(res["hatch_waxman_dockets"]), 1)
        self.assertEqual(res["hatch_waxman_dockets"][0]["docket_id"], "75017581")
        self.assertEqual(res["hatch_waxman_dockets"][0]["case_number"], "1:26-cv-01374-UNA")
        self.assertEqual(res["hatch_waxman_dockets"][0]["hatch_waxman_confidence"], "HIGH")
        self.assertTrue(res["composed_nodes"][0]["used"])
        self.assertEqual(res["composed_nodes"][0]["card_id"], mod.SIBLING_TSA_CARD_ID)

        # Also test BYOK CourtListener v4 JSON path
        res_v4 = mod.handle(
            {"appl_no": "202155", "reference_date": "2026-12-08", "force_live": True, "courtlistener_api_token": "tok_test_123456"},
            ctx=ctx,
        )
        self.assertTrue(res_v4["ok"])
        self.assertEqual(res_v4["sources"]["courtlistener_recap"]["channel"], "courtlistener_rest_v4")
        self.assertEqual(len(res_v4["hatch_waxman_dockets"]), 1)

    def test_08_verified_only_fail_closed_zero_charge(self) -> None:
        ctx = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(),
            "tsa_post_fn": self._make_fake_tsa(),
        }
        # 1. Non-dict input
        r1 = mod.handle("not-a-dict", ctx=ctx)
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["billing"]["paid_micros"], 0)
        # 2. Unknown key
        r2 = mod.handle({"appl_no": "022549", "evil_key": 1}, ctx=ctx)
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"], "UNKNOWN_INPUT_KEYS")
        self.assertEqual(r2["billing"]["paid_micros"], 0)
        # 3. Missing identifiers
        r3 = mod.handle({}, ctx=ctx)
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["error"], "MISSING_TARGET_IDENTIFIER")
        self.assertEqual(r3["billing"]["paid_micros"], 0)
        # 4. Malformed appl_no
        r4 = mod.handle({"appl_no": "DROP TABLE"}, ctx=ctx)
        self.assertFalse(r4["ok"])
        self.assertEqual(r4["error"], "INVALID_IDENTIFIER")
        self.assertEqual(r4["billing"]["paid_micros"], 0)
        # 5. Malformed patent_id
        r5 = mod.handle({"patent_id": "BADPAT"}, ctx=ctx)
        self.assertFalse(r5["ok"])
        self.assertEqual(r5["error"], "INVALID_IDENTIFIER")
        # 6. Zero match across all 3 authoritative sources
        r6 = mod.handle({"appl_no": "999999"}, ctx=ctx)
        self.assertFalse(r6["ok"])
        self.assertEqual(r6["error"], "NO_MATCH_IN_FDA_ORANGE_BOOK_OR_PIV")
        self.assertEqual(r6["billing"]["paid_micros"], 0)
        # 7. Upstream FDA 503 -> fail-closed $0
        ctx_ob503 = {
            "cache_db_path": str(self.tmp_dir / "ob503.sqlite3"),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(fail_ob=True),
            "tsa_post_fn": self._make_fake_tsa(),
        }
        r7 = mod.handle({"appl_no": "022549"}, ctx=ctx_ob503)
        self.assertFalse(r7["ok"])
        self.assertEqual(r7["error"], "FDA_ORANGE_BOOK_UNAVAILABLE")
        self.assertEqual(r7["billing"]["paid_micros"], 0)
        # 8. Upstream CourtListener 503 -> fail-closed $0
        ctx_cl503 = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(fail_cl=True),
            "tsa_post_fn": self._make_fake_tsa(),
        }
        r8 = mod.handle({"appl_no": "022549", "force_live": True}, ctx=ctx_cl503)
        self.assertFalse(r8["ok"])
        self.assertEqual(r8["error"], "COURTLISTENER_UPSTREAM_UNAVAILABLE")
        self.assertEqual(r8["billing"]["paid_micros"], 0)
        # 9. TSA failure -> fail-closed $0
        ctx_tsafail = {
            "cache_db_path": str(self.db_path),
            "ed25519_seed_path": str(self.seed_path),
            "http_get_fn": self._make_fake_http(),
            "tsa_post_fn": self._make_fake_tsa(reject=True),
        }
        r9 = mod.handle({"appl_no": "022549", "force_live": True}, ctx=ctx_tsafail)
        self.assertFalse(r9["ok"])
        self.assertEqual(r9["error"], "RFC3161_TSA_FAILED")
        self.assertEqual(r9["billing"]["paid_micros"], 0)


if __name__ == "__main__":
    unittest.main()
