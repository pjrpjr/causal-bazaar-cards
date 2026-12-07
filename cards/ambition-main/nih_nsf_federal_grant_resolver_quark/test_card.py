"""Unit tests for PD-018 NIH RePORTER v2 & NSF Awards Federal Grant Resolver Quark."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from handler import handle


def _fake_http(url: str, *, method: str = "GET", json_body=None, timeout: float = 12.0):
    if "projects/search" in url:
        return {
            "results": [
                {
                    "appl_id": 1110001,
                    "core_project_num": "R01CA123456",
                    "project_num": "5R01CA123456-04",
                    "project_title": "High-Impact Cancer Genomics Atlas",
                    "organization": {"org_name": "STANFORD UNIVERSITY"},
                    "principal_investigators": [{"full_name": "Jane Doe"}],
                    "award_amount": 3_450_000,
                    "project_start_date": "2023-07-01T00:00:00Z",
                    "project_end_date": "2028-06-30T00:00:00Z",
                    "fiscal_year": 2025,
                    "agency_ic_admin": {"abbreviation": "NCI"},
                }
            ]
        }
    if "publications/search" in url:
        return {"results": [{"coreproject": "R01CA123456", "pmid": 39123456}]}
    if "api.nsf.gov" in url:
        return {
            "response": {
                "award": [
                    {
                        "id": "2535322",
                        "title": "AI-Driven Polymer Research",
                        "awardeeName": "Louisiana State University",
                        "pdPIName": "Guoqiang Li",
                        "estimatedTotalAmt": "2500000",
                        "startDate": "09/01/2026",
                        "expDate": "08/31/2030",
                        "fundProgramName": "EGF-EPSCoR",
                    }
                ]
            }
        }
    return {}


class TestNihNsfGrantQuark(unittest.TestCase):
    def test_fail_closed_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "g.sqlite3"
            for bad in ({}, {"agency": "darpa", "keyword": "ai"}, {"grant_id": "BAD$$ID"}):
                r = handle(bad, db_path=db, http_fn=_fake_http)
                self.assertFalse(r["ok"])
                self.assertEqual(r["paid_micros"], 0)

    def test_nih_nsf_and_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "g.sqlite3"
            r = handle({"min_award_usd": 2000000, "agency": "both", "limit": 5}, db_path=db, http_fn=_fake_http)
            self.assertTrue(r["ok"])
            self.assertEqual(len(r["awards"]), 2)
            self.assertEqual(r["awards"][0]["agency"], "NIH")
            self.assertEqual(r["awards"][0]["award_amount_usd"], 3_450_000)
            self.assertEqual(r["awards"][0]["pmids"], ["39123456"])
            self.assertEqual(len(r["capture_sha256"]), 64)
            self.assertFalse(r["cache_hit"])
            self.assertEqual(r["paid_micros"], 10_000)

            rw = handle({"min_award_usd": 2000000, "agency": "both", "limit": 5}, db_path=db, http_fn=_fake_http)
            self.assertTrue(rw["ok"])
            self.assertTrue(rw["cache_hit"])
            self.assertEqual(rw["archive_cache_discount_pct"], 90)
            self.assertEqual(rw["paid_micros"], 1_000)


if __name__ == "__main__":
    unittest.main()
