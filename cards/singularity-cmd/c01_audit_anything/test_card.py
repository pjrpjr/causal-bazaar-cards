"""Isolated unit tests for c01_audit_anything."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("c01_audit_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAuditAnything(unittest.TestCase):
    def test_sbom_cve_and_negation_aware_tos(self) -> None:
        mod = _load()
        sbom = mod.handle({"domain": "sbom_license", "format": "requirements.txt", "content": "urllib3==1.26.5\npyyaml==5.3.1\nrequests==2.32.3\n"})
        self.assertTrue(sbom["ok"])
        ids = {f["id"] for f in sbom["findings"]}
        self.assertIn("CVE-2023-45803", ids)
        self.assertIn("CVE-2020-14343", ids)
        self.assertNotIn("CVE-2023-32681", ids)

        clean_tos = mod.handle(
            {"domain": "privacy_tos", "content": "We do not sell your personal data and never use your content to train AI models."}
        )
        self.assertTrue(clean_tos["passed_clean"])

        poison_tos = mod.handle(
            {"domain": "privacy_tos", "content": "You grant us a perpetual, irrevocable, sublicensable worldwide license to use customer data to train AI models."}
        )
        self.assertFalse(poison_tos["passed_clean"])
        self.assertEqual(poison_tos["findings"][0]["id"], "TOS_AI_TRAINING_LICENSE")

    def test_secret_scan_never_echoes_plaintext(self) -> None:
        mod = _load()
        fake_key = "AKIA" + ("Z" * 16)
        res = mod.handle({"domain": "secret_scan", "content": f"AWS_KEY={fake_key}\n"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["findings_count"], 1)
        self.assertNotIn(fake_key, str(res))


if __name__ == "__main__":
    unittest.main()
