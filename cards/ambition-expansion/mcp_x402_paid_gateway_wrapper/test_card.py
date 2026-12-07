"""Comprehensive unittest + red-team suite for PD-012 (`mcp_x402_paid_gateway_wrapper`).

Run with strict leak enforcement:
  python3 -W error::ResourceWarning -m unittest discover -s . -p "test_card.py" -v
"""

from __future__ import annotations

import ast
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import handler  # noqa: E402

SAMPLE_WALLET = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
ALT_WALLET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def _mock_live_x402_info(info_url: str, *, recipient_wallet: str, timeout_sec: float = 10.0) -> dict:
    _ = timeout_sec
    return {
        "verified": True,
        "source": "mock_live_test",
        "info_url": info_url,
        "http_status": 200,
        "latency_ms": 12,
        "raw_http_sha256": "a" * 64,
        "x402_version_advertised": 1,
        "scheme": "exact",
        "network": handler.BASE_MAINNET_NETWORK,
        "chain_id": handler.BASE_MAINNET_CHAIN_ID,
        "usdc_contract": handler.BASE_MAINNET_USDC_CONTRACT,
        "usdc_decimals": 6,
        "eip712_domain_separator": handler.BASE_MAINNET_USDC_DOMAIN_SEPARATOR,
        "bazaar_pay_to": handler.DEFAULT_BAZAAR_PAY_TO,
        "recipient_wallet": recipient_wallet,
        "recipient_matches_bazaar_pay_to": recipient_wallet.lower() == handler.DEFAULT_BAZAAR_PAY_TO.lower(),
        "readiness": "ready",
        "per_call_payments_enabled": True,
        "protocol_headers": {"challenge": "PAYMENT-REQUIRED", "receipt": "PAYMENT-RESPONSE"},
    }


def _sample_inputs(cache_db: str) -> dict:
    return {
        "service_name": "fastcash-evm-drift-clearing",
        "namespace": "io.github.pjrpjr",
        "version": "1.2.0",
        "title": "FastCash EVM Bounty & Proxy Drift Clearing MCP",
        "description": "Zero-dependency EVM EIP-1967 proxy drift & DeFi liquidation cliff MCP with Base USDC x402 paywall.",
        "tools": [
            {
                "name": "evm_proxy_drift_audit",
                "description": "Audit EIP-1967 proxy implementation slots and bytecode SHA-256 drift.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "address": {"type": "string", "description": "EVM proxy contract 0x address"},
                        "chain": {"type": "string", "default": "ethereum"},
                    },
                    "required": ["address"],
                },
            },
            {
                "name": "defi_liquidation_cliff_quote",
                "description": "Compute exact AMM slippage and liquidation cascade threshold.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pool": {"type": "string"},
                        "size_usd": {"type": "number"},
                    },
                    "required": ["pool", "size_usd"],
                },
            },
        ],
        "paid_routes": {
            "/x402/use/evm_proxy_drift_audit": {
                "price_micros": 50000,
                "tool_name": "evm_proxy_drift_audit",
                "description": "EVM Proxy & Patch Drift Verification ($0.05 USDC)",
            },
            "defi_liquidation_cliff_quote": 25000,
        },
        "recipient_wallet": SAMPLE_WALLET,
        "archive_cache_db": cache_db,
    }


class TestPD012MCPX402Wrapper(unittest.TestCase):
    def test_handler_is_pure_stdlib_ast(self) -> None:
        src = (THIS_DIR / "handler.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="handler.py")
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".", 1)[0], stdlib)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    self.assertIn(node.module.split(".", 1)[0], stdlib)

    def test_eip55_and_base_usdc_domain_separator(self) -> None:
        self.assertEqual(handler.normalize_evm_address(SAMPLE_WALLET.lower()), SAMPLE_WALLET)
        self.assertEqual(handler.normalize_evm_address(SAMPLE_WALLET), SAMPLE_WALLET)
        dom = "0x" + handler.compute_eip712_domain_separator().hex()
        self.assertEqual(dom, handler.BASE_MAINNET_USDC_DOMAIN_SEPARATOR)

    def test_happy_path_end_to_end_and_archive_cache_discount(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_db = str(Path(td) / "cache.sqlite3")
            inp = _sample_inputs(cache_db)

            # 1. Fresh live generation + real loopback HTTP 402 + EIP-712 + replay + STDIO checks
            res = handler.generate_mcp_x402_gateway_bundle(inp, live_info_fetcher=_mock_live_x402_info)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["x402_challenge_verified"])
            self.assertEqual(res["paid_micros"], handler.LIST_PRICE_MICROS)
            self.assertEqual(res["billing"]["tier"], "live_100pct")
            self.assertFalse(res["archive_cache"]["cache_hit"])
            self.assertEqual(res["mcp_endpoint"], "https://fastcash-evm-drift-clearing.fastmesh.dev/mcp")
            self.assertEqual(len(res["evidence_sha256"]), 64)

            # Official MCP Registry server.json schema check
            sj = res["server_json"]
            self.assertEqual(sj["$schema"], handler.OFFICIAL_SERVER_SCHEMA_URL)
            self.assertEqual(sj["name"], "io.github.pjrpjr/fastcash-evm-drift-clearing")
            self.assertEqual(sj["version"], "1.2.0")
            self.assertEqual(sj["packages"][0]["registryType"], "oci")
            self.assertEqual(sj["remotes"][0]["type"], "streamable-http")
            self.assertEqual(sj["remotes"][0]["url"], res["mcp_endpoint"])
            pub_meta = sj["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
            self.assertTrue(pub_meta["zero_external_dependencies"])
            self.assertEqual(pub_meta["x402"]["network"], "eip155:8453")
            self.assertEqual(pub_meta["x402"]["pay_to"], SAMPLE_WALLET)

            # Glama & Smithery manifests check
            gm = res["glama_smithery_manifests"]
            self.assertEqual(gm["glama_json"]["$schema"], handler.GLAMA_SCHEMA_URL)
            self.assertEqual(gm["glama_json"]["maintainers"], ["pjrpjr"])
            self.assertIn("startCommand:", gm["smithery_yaml"])
            self.assertIn("FROM python:3.12-slim", gm["dockerfile"])
            self.assertIn("io.modelcontextprotocol.server.name", gm["dockerfile"])

            # Materialize generated template_files and actually run generated test_gateway_smoke.py in subprocess!
            mat_dir = Path(td) / "materialized"
            mat_dir.mkdir()
            for fname, content in res["template_files"].items():
                (mat_dir / fname).write_text(content, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "test_gateway_smoke.py", "-v"],
                cwd=str(mat_dir),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"Generated smoke test failed:\n{proc.stdout}\n{proc.stderr}")

            # 2. ArchiveCache repeat hit -> 10% repeat price (600 micros, 90% discount)
            res2 = handler.generate_mcp_x402_gateway_bundle(inp, live_info_fetcher=_mock_live_x402_info)
            self.assertTrue(res2["ok"])
            self.assertTrue(res2["x402_challenge_verified"])
            self.assertTrue(res2["archive_cache"]["cache_hit"])
            self.assertEqual(res2["archive_cache"]["discount_pct"], 90)
            self.assertEqual(res2["paid_micros"], handler.CACHE_HIT_PRICE_MICROS)
            self.assertEqual(res2["archive_cache"]["original_capture_sha256"], res["evidence_sha256"])

    def test_e20_buyer_sdk_challenge_parser_compatibility(self) -> None:
        """Verify generated HTTP 402 PAYMENT-REQUIRED header parses cleanly with E20 X402 Buyer SDK."""
        e20_sdk_dir = THIS_DIR.parent / "expansion_e20_x402_agent_buyer" / "sdk" / "python"
        if not (e20_sdk_dir / "x402_bazaar_buyer.py").is_file():
            self.skipTest("E20 buyer SDK not present in sibling path")
        sys.path.insert(0, str(e20_sdk_dir))
        try:
            import x402_bazaar_buyer as e20  # type: ignore

            with tempfile.TemporaryDirectory() as td:
                res = handler.generate_mcp_x402_gateway_bundle(
                    _sample_inputs(str(Path(td) / "c.sqlite3")),
                    live_info_fetcher=_mock_live_x402_info,
                )
                self.assertTrue(res["ok"])
                ns: dict = {}
                exec(compile(res["template_files"]["gateway_server.py"], "gateway_server.py", "exec"), ns)
                hdr_b64, body_obj = ns["build_402_challenge"](
                    "https://fastcash-evm-drift-clearing.fastmesh.dev/x402/use/evm_proxy_drift_audit",
                    50000,
                    60,
                    "EVM Audit",
                )
                chal = e20.parse_http_402_challenge(
                    {"PAYMENT-REQUIRED": hdr_b64},
                    json.dumps(body_obj).encode("utf-8"),
                )
                pin = e20.X402PinPolicy(expected_pay_to=SAMPLE_WALLET)
                req = e20.select_verified_requirement(
                    chal,
                    max_price_micros=60000,
                    pin_policy=pin,
                    expected_resource="https://fastcash-evm-drift-clearing.fastmesh.dev/x402/use/evm_proxy_drift_audit",
                )
                self.assertEqual(req.amount_micros, 50000)
                self.assertEqual(req.pay_to, SAMPLE_WALLET)
                self.assertEqual(req.network, "eip155:8453")

                # Sign with E20's OfflineTestSecp256k1Signer and verify inside generated gateway!
                signer = e20.OfflineTestSecp256k1Signer(b"pd012_cross_sdk_parity_seed_1234", acknowledge_test_only=True)
                _, pay_hdr_val, _ = e20.build_x402_payment_header(
                    req,
                    x402_version=2,
                    payer_address=signer.address,
                    max_price_micros=60000,
                    signer=signer,
                    pin_policy=pin,
                )
                ok, receipt = ns["verify_x402_payment_header"](pay_hdr_val, required_micros=50000)
                self.assertTrue(ok, receipt)
                self.assertEqual(receipt["payer"], signer.address)
                self.assertEqual(receipt["payTo"], SAMPLE_WALLET)
                self.assertEqual(receipt["amount_micros"], 50000)
        finally:
            if str(e20_sdk_dir) in sys.path:
                sys.path.remove(str(e20_sdk_dir))

    def test_fail_closed_zero_charge_adversarial_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_db = str(Path(td) / "fail.sqlite3")
            base = _sample_inputs(cache_db)

            bad_cases = [
                ("bad_wallet_hex", {**base, "recipient_wallet": "not-an-evm-wallet"}),
                ("zero_wallet", {**base, "recipient_wallet": "0x" + "0" * 40}),
                ("bad_eip55_checksum", {**base, "recipient_wallet": "0x3a12566500467fa34987BB54791E450680Aa4d7B"}),
                ("empty_tools", {**base, "tools": []}),
                ("duplicate_tools", {**base, "tools": [base["tools"][0], base["tools"][0]]}),
                ("bad_tool_schema_type", {**base, "tools": [{"name": "t1", "description": "x", "inputSchema": {"type": "array"}}]}),
                ("undeclared_required_prop", {**base, "tools": [{"name": "t1", "description": "x", "inputSchema": {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["missing"]}}]}),
                ("empty_paid_routes", {**base, "paid_routes": {}}),
                ("bool_price_micros", {**base, "paid_routes": {"/x402/a": True}}),
                ("zero_price_micros", {**base, "paid_routes": {"/x402/a": 0}}),
                ("negative_price_micros", {**base, "paid_routes": {"/x402/a": -500}}),
                ("path_traversal_route", {**base, "paid_routes": {"/x402/../admin": 5000}}),
                ("ssrf_loopback_info_url", {**base, "bazaar_x402_info_url": "http://127.0.0.1:8080/x402/info"}),
                ("ssrf_private_ip_info_url", {**base, "bazaar_x402_info_url": "https://169.254.169.254/latest/meta-data"}),
                ("unknown_input_key", {**base, "injected_key": "boom"}),
            ]
            for label, payload in bad_cases:
                with self.subTest(case=label):
                    res = handler.generate_mcp_x402_gateway_bundle(payload, live_info_fetcher=_mock_live_x402_info)
                    self.assertFalse(res["ok"], f"{label} unexpectedly succeeded")
                    self.assertEqual(res["outcome"], "fail")
                    self.assertFalse(res["x402_challenge_verified"])
                    self.assertEqual(res["paid_micros"], 0)
                    self.assertFalse(res["billing"]["billable"])

            # Non-dict top-level input
            res_nondict = handler.generate_mcp_x402_gateway_bundle(["not", "a", "dict"])  # type: ignore[arg-type]
            self.assertFalse(res_nondict["ok"])
            self.assertEqual(res_nondict["paid_micros"], 0)

    def test_custom_external_recipient_wallet_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = _sample_inputs(str(Path(td) / "alt.sqlite3"))
            inp["recipient_wallet"] = ALT_WALLET
            res = handler.generate_mcp_x402_gateway_bundle(inp, live_info_fetcher=_mock_live_x402_info)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["x402_challenge_verified"])
            self.assertEqual(res["recipient_wallet"], ALT_WALLET)
            self.assertFalse(res["x402_live_network_audit"]["recipient_matches_bazaar_pay_to"])
            # Ensure serialized fulfill payload stays comfortably under 220 KiB cap
            encoded = json.dumps(res, ensure_ascii=False).encode("utf-8")
            self.assertLess(len(encoded), 100_000)

    def test_code_injection_hardening_in_generated_gateway(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = _sample_inputs(str(Path(td) / "inj.sqlite3"))
            inp["title"] = 'Evil \'\'\' """ {0} __import__("os").system("false")'
            inp["tools"][0]["description"] = "Payload with '''triple''' and \"\"\"quotes\"\"\" and {braces} \\n"
            res = handler.generate_mcp_x402_gateway_bundle(inp, live_info_fetcher=_mock_live_x402_info)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["x402_challenge_verified"])
            self.assertEqual(res["server_json"]["title"], inp["title"])

    def test_runner_adapter_fail_closed_and_founder_guard(self) -> None:
        if not (THIS_DIR / "pd012_runner.py").is_file():
            self.skipTest("pd012_runner.py not present in standalone causal-bazaar-cards dir")
        import pd012_runner  # noqa: E402

        with tempfile.TemporaryDirectory() as td:
            cache_db = str(Path(td) / "ad.sqlite3")
            ad = pd012_runner.PD012MoleculeAdapter(
                fn=lambda x: handler.generate_mcp_x402_gateway_bundle(x, live_info_fetcher=_mock_live_x402_info),
                timeout_sec=15.0,
            )
            try:
                ok_res = ad.execute(_sample_inputs(cache_db), {})
                self.assertEqual(ok_res.outcome, "ok")
                self.assertEqual(ok_res.paid_micros, handler.LIST_PRICE_MICROS)

                hit_res = ad.execute(_sample_inputs(cache_db), {})
                self.assertEqual(hit_res.outcome, "ok")
                self.assertEqual(hit_res.paid_micros, handler.CACHE_HIT_PRICE_MICROS)

                bad_res = ad.execute({"tools": [], "paid_routes": {}, "recipient_wallet": "bad"}, {})
                self.assertEqual(bad_res.outcome, "fail")
                self.assertEqual(bad_res.paid_micros, 0)
            finally:
                ad.close()


if __name__ == "__main__":
    unittest.main()
