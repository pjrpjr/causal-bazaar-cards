"""Hermetic unit tests for hosted stdio card `mcp_cyanheads_clinicaltrials_stdio`."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import threading
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_mcp_cyanheads_clinicaltrials_stdio", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _LoopGatewayHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if body.get("tool") == "__ssrf_trigger__":
            out = {
                "ok": False,
                "card_id": "mcp_cyanheads_clinicaltrials_stdio",
                "repo": "cyanheads/clinicaltrialsgov-mcp-server",
                "upstream_exec_verified": False,
                "error": "SSRF_OR_SANDBOX_BLOCKED",
                "billing": {"billable": False, "charged_price_micros": 0, "payout_wallet": ""},
            }
            raw = json.dumps(out).encode("utf-8")
            self.send_response(403)
        else:
            out = {
                "ok": True,
                "card_id": "mcp_cyanheads_clinicaltrials_stdio",
                "repo": "cyanheads/clinicaltrialsgov-mcp-server",
                "runtime_package": "clinicaltrialsgov-mcp-server",
                "stdio_command": ["npx", "-y", "clinicaltrialsgov-mcp-server"],
                "upstream_exec_verified": True,
                "action": body.get("action"),
                "tool": body.get("tool"),
                "billing": {
                    "billable": True,
                    "charged_price_micros": 15000,
                    "author_share_bps": 7000,
                    "bazaar_share_bps": 3000,
                    "payout_wallet": "",
                },
            }
            raw = json.dumps(out).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestCard(unittest.TestCase):
    def setUp(self) -> None:
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopGatewayHandler)
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()
        self._old_env = os.environ.get("BAZAAR_STDIO_GATEWAY_URL")
        os.environ["BAZAAR_STDIO_GATEWAY_URL"] = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        if self._old_env is None:
            os.environ.pop("BAZAAR_STDIO_GATEWAY_URL", None)
        else:
            os.environ["BAZAAR_STDIO_GATEWAY_URL"] = self._old_env

    def test_live_gateway_bridge_call_and_metadata(self) -> None:
        mod = _load()
        res = mod.handle({"action": "tools/call", "tool": mod.DEFAULT_TOOL, "arguments": mod.DEFAULT_ARGUMENTS})
        self.assertTrue(res["ok"])
        self.assertEqual(res["card_id"], "mcp_cyanheads_clinicaltrials_stdio")
        self.assertEqual(res["repo"], "cyanheads/clinicaltrialsgov-mcp-server")
        self.assertTrue(res["upstream_exec_verified"])
        self.assertEqual(res["billing"]["payout_wallet"], "")

    def test_ssrf_error_fails_closed(self) -> None:
        mod = _load()
        res = mod.handle({"action": "tools/call", "tool": "__ssrf_trigger__", "arguments": {}})
        self.assertFalse(res["ok"])
        self.assertFalse(res["billing"]["billable"])


if __name__ == "__main__":
    unittest.main()
