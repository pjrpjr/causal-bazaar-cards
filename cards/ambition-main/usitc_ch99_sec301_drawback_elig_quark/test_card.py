"""Unit tests for PD-017 USITC Ch.99 + 19 CFR 190.3 Drawback Eligibility Quark."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from handler import handle, normalize_hts_query, parse_mfn_rate_pct


FAKE_USITC = {
    "8504.40": [
        {"htsno": "8504.40.40.00", "description": "Speed drive controllers", "general": "Free", "special": "", "other": "35%", "footnotes": []},
    ],
    "8541.43": [
        {"htsno": "8541.43.00", "description": "Photovoltaic cells assembled in modules", "general": "Free", "special": "", "other": "35%", "footnotes": []},
        {"htsno": "9903.45.40", "description": "Solar safeguard", "general": "Applicable + 15%", "footnotes": []},
    ],
    "8471.50": [
        {"htsno": "8471.50.01", "description": "Processing units", "general": "Free", "special": "", "other": "35%", "footnotes": []},
    ],
    "7318.15": [
        {"htsno": "7318.15.20", "description": "Bolts of iron or steel", "general": "Free", "special": "", "other": "3.5%", "footnotes": [{"value": "See 9903.90.09."}]},
    ],
    "9903.88.01": [{"htsno": "9903.88.01", "general": "Applicable + 25%", "description": "List 1"}],
    "9903.88.03": [{"htsno": "9903.88.03", "general": "Applicable + 25%", "description": "List 3"}],
    "9903.01.25": [{"htsno": "9903.01.25", "general": "Applicable + 10%", "description": "Reciprocal"}],
}

FAKE_ECFR_TITLES = json.dumps({"titles": [{"number": 19, "up_to_date_as_of": "2026-12-03"}]}).encode()
FAKE_ECFR_XML = (
    b'<DIV8 N="190.3"><HEAD>19 CFR 190.3 Duties subject or not subject to drawback.</HEAD>'
    b'<P>(a) Drawback is allowable under 19 U.S.C. 1313.</P>'
    b'<P>(b)(1) Antidumping and countervailing duties are not eligible for drawback under 19 U.S.C. 1677h.</P></DIV8>'
)
FAKE_FR = json.dumps({"results": [{"document_number": "2025-03598", "publication_date": "2025-02-18", "title": "Adjusting Imports of Steel (Section 232) and Antidumping Notice", "html_url": "https://www.federalregister.gov/d/2025-03598"}]}).encode()


def _fake_http(url: str, **_: object) -> bytes:
    if "hts.usitc.gov" in url:
        kw = url.split("keyword=")[1].split("&")[0]
        return json.dumps(FAKE_USITC.get(kw, [])).encode()
    if "titles.json" in url:
        return FAKE_ECFR_TITLES
    if "title-19.xml" in url:
        return FAKE_ECFR_XML
    if "7318" in url or "8541" in url:
        return FAKE_FR
    return b'{"results": []}'


class TestUsitcDrawbackQuark(unittest.TestCase):
    def test_fail_closed_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "c.sqlite3"
            for bad in ("", "   ", "99", "0000.00", "BAD$$HTS", "9999.99"):
                res = handle({"hts_or_keyword": bad}, db_path=db, http_get=_fake_http)
                self.assertFalse(res["ok"], f"expected fail for {bad!r}")
                self.assertEqual(res["paid_micros"], 0)

    def test_four_acceptance_codes_and_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "c.sqlite3"
            r1 = handle({"hts_or_keyword": "8504.40", "country_iso2": "CN"}, db_path=db, http_get=_fake_http)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["hts8"], "8504.40.40")
            self.assertTrue(r1["sec301_active"])
            self.assertTrue(r1["drawback_eligible_19cfr190_3"])
            self.assertFalse(r1["cache_hit"])
            self.assertEqual(r1["paid_micros"], 10_000)

            # Warm ArchiveCache repeat -> 90% off ($0.001)
            r1_warm = handle({"hts_or_keyword": "8504.40", "country_iso2": "CN"}, db_path=db, http_get=_fake_http)
            self.assertTrue(r1_warm["ok"])
            self.assertTrue(r1_warm["cache_hit"])
            self.assertEqual(r1_warm["archive_cache_discount_pct"], 90)
            self.assertEqual(r1_warm["paid_micros"], 1_000)

            # 7318.15 steel bolts: Sec.232 + AD/CVD drawback bar
            r4 = handle({"hts_or_keyword": "7318.15", "country_iso2": "CN"}, db_path=db, http_get=_fake_http)
            self.assertTrue(r4["ok"])
            self.assertTrue(r4["sec232_active"])
            self.assertTrue(r4["ad_cvd_active"])
            self.assertFalse(r4["drawback_eligible_19cfr190_3"])
            self.assertIn("19 CFR", r4["ecfr_citation"])
            self.assertEqual(len(r4["evidence_sha256"]), 64)

            # 8541.43 solar modules: Sec.201 + AD/CVD bar for CN
            r2 = handle({"hts_or_keyword": "8541.43", "country_iso2": "CN"}, db_path=db, http_get=_fake_http)
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["sec201_active"])
            self.assertTrue(r2["ad_cvd_active"])
            self.assertFalse(r2["drawback_eligible_19cfr190_3"])

            # 8471.50 processing units: Sec.301 eligible
            r3 = handle({"hts_or_keyword": "8471.50", "country_iso2": "CN"}, db_path=db, http_get=_fake_http)
            self.assertTrue(r3["ok"])
            self.assertTrue(r3["sec301_active"])
            self.assertTrue(r3["drawback_eligible_19cfr190_3"])

    def test_helpers(self) -> None:
        self.assertEqual(normalize_hts_query("850440")[0], "8504.40")
        self.assertEqual(parse_mfn_rate_pct("Free"), 0.0)
        self.assertEqual(parse_mfn_rate_pct("3.7%"), 3.7)


if __name__ == "__main__":
    unittest.main()
