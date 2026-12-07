"""Offline tests for `leaf_people_team_github_pattern`."""

from __future__ import annotations

import json
import unittest

import handler


class TestLeafPeopleTeamGithubPattern(unittest.TestCase):
    def test_extracts_npm_github_and_security_txt(self) -> None:
        def hget(url: str, _h: dict[str, str] | None, _t: float) -> tuple[int, str, dict[str, str]]:
            if url.endswith("/.well-known/security.txt"):
                return 200, "Contact: mailto:security@example-dev.io\n", {}
            if "registry.npmjs.org" in url:
                return 200, json.dumps({"objects": [{"package": {"name": "@example/sdk", "maintainers": [{"name": "Jane Doe", "email": "jane.doe@example-dev.io"}]}}]}), {}
            return 404, "", {}

        res = handler.handle({"domain": "example-dev.io"}, {"http_get": hget})
        self.assertTrue(res["ok"])
        self.assertEqual(res["detected_pattern"], "{first}.{last}")
        emails = {item["email"] for item in res["published_emails"]}
        self.assertIn("jane.doe@example-dev.io", emails)
        self.assertIn("security@example-dev.io", emails)


if __name__ == "__main__":
    unittest.main()
