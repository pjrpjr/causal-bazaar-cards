"""Offline tests for `leaf_people_domain_dns_mx`."""

from __future__ import annotations

import json
import unittest

import handler


class TestLeafPeopleDomainDnsMx(unittest.TestCase):
    def test_valid_and_null_mx(self) -> None:
        def doh(dom: str, rr: str, _t: float) -> list[str]:
            if dom == "null.example" and rr == "MX":
                return ["0 ."]
            if rr == "MX":
                return ["10 protection.outlook.com."]
            if dom.startswith("_dmarc.") and rr == "TXT":
                return ['"v=DMARC1; p=quarantine"']
            return ['"v=spf1 include:spf.protection.outlook.com ~all"']

        def hget(url: str, _h: dict[str, str] | None, _t: float) -> tuple[int, str, dict[str, str]]:
            return 200, json.dumps({"NameSpaceType": "Managed", "FederationBrandName": "Contoso Inc"}), {}

        ok = handler.handle({"domain": "contoso.com"}, {"doh_query": doh, "http_get": hget, "dns_resolver": lambda h, p: []})
        self.assertTrue(ok["ok"])
        self.assertTrue(ok["accepts_mail"])
        self.assertEqual(ok["mx_provider"], "microsoft_365")
        self.assertEqual(ok["dmarc_policy"], "quarantine")

        nmx = handler.handle({"domain": "null.example"}, {"doh_query": doh, "http_get": hget, "dns_resolver": lambda h, p: []})
        self.assertTrue(nmx["ok"])
        self.assertFalse(nmx["accepts_mail"])
        self.assertTrue(nmx["null_mx"])


if __name__ == "__main__":
    unittest.main()
