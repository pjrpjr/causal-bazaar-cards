"""Isolated unit & adversarial Red-Team test suite for PD-004 LLM Latency & Rate-Limit Probe Quark."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from typing import Any, Dict

CARD_DIR = Path(__file__).resolve().parent
if str(CARD_DIR) not in sys.path:
    sys.path.insert(0, str(CARD_DIR))

import handler  # noqa: E402


def _make_stub_probe(
    *,
    statuses: Dict[str, int] | None = None,
    ttfb_map: Dict[str, float] | None = None,
    rl_remaining_map: Dict[str, Any] | None = None,
    waf_providers: set[str] | None = None,
    fail_providers: set[str] | None = None,
):
    statuses = statuses or {}
    ttfb_map = ttfb_map or {
        "openrouter": 78.2,
        "openai": 145.0,
        "anthropic": 94.5,
        "groq": 132.1,
        "together": 158.3,
        "deepseek": 320.4,
        "fireworks": 55.9,
        "google_ai": 68.4,
    }
    rl_remaining_map = rl_remaining_map or {}
    waf_providers = waf_providers or set()
    fail_providers = fail_providers or set()

    def _stub(provider: str, spec: Dict[str, Any], timeout_sec: float, api_key: str, stream_ttft: bool) -> Dict[str, Any]:
        _ = (timeout_sec, api_key, stream_ttft)
        if provider in fail_providers:
            return {
                "provider": provider,
                "endpoint": spec["endpoint"],
                "ip_address": None,
                "http_status": 0,
                "dns_ms": 0.0,
                "tcp_ms": 0.0,
                "tls_ms": 0.0,
                "tls_version": None,
                "tls_cipher": None,
                "ttfb_ms": 0.0,
                "first_body_byte_ms": None,
                "ttft_ms": None,
                "ttft_mode": "unavailable",
                "total_ms": 100.0,
                "rate_limit_remaining": None,
                "rate_limit_headers": {},
                "retry_after": None,
                "cf_ray": None,
                "origin_server_timing_ms": None,
                "rate_limited": False,
                "waf_blocked": False,
                "healthy": False,
                "health_reason": "timeout_or_network_error",
                "error": "TimeoutError: timed out",
            }
        default_st = 200 if provider == "openrouter" else (403 if provider == "google_ai" else 401)
        st = statuses.get(provider, default_st)
        ttfb = ttfb_map.get(provider, 100.0)
        waf = provider in waf_providers
        rl_rem = rl_remaining_map.get(provider)
        healthy = (not waf) and (st != 429) and (st < 500)
        rl_hdrs: Dict[str, str] = {"cf-ray": f"abc123-{provider.upper()}"}
        if rl_rem is not None:
            rl_hdrs["x-ratelimit-remaining-requests"] = str(rl_rem)
        if st == 429:
            rl_hdrs["retry-after"] = "12"
        out: Dict[str, Any] = {
            "provider": provider,
            "endpoint": spec["endpoint"],
            "ip_address": "104.18.3.115",
            "http_status": st,
            "dns_ms": 18.4,
            "tcp_ms": 12.1,
            "tls_ms": 19.7,
            "tls_version": "TLSv1.3",
            "tls_cipher": "TLS_AES_256_GCM_SHA384",
            "ttfb_ms": ttfb,
            "first_body_byte_ms": ttfb,
            "ttft_ms": ttfb if healthy else None,
            "ttft_mode": "first_body_byte_estimate" if healthy else "unavailable",
            "total_ms": round(ttfb + 50.2, 2),
            "rate_limit_remaining": rl_rem,
            "rate_limit_headers": rl_hdrs,
            "retry_after": "12" if st == 429 else None,
            "cf_ray": rl_hdrs["cf-ray"],
            "origin_server_timing_ms": 5.0 if provider == "anthropic" else None,
            "rate_limited": st == 429 or rl_rem == 0,
            "waf_blocked": waf,
            "healthy": healthy,
            "health_reason": "rate_limited_429" if st == 429 else ("waf_challenge_blocked" if waf else "ok"),
        }
        if provider == "openrouter":
            catalog = [
                {"id": "openai/gpt-4o-mini", "context_length": 128000, "pricing": {"prompt": "0.00000015", "completion": "0.0000006"}},
                {"id": "deepseek/deepseek-chat", "context_length": 64000, "pricing": {"prompt": "0.00000027", "completion": "0.0000011"}},
            ]
            out["openrouter_models_count"] = len(catalog)
            out["_openrouter_catalog"] = catalog
        return out

    return _stub


class TestPD004LLMProbeQuark(unittest.TestCase):
    def test_all_eight_providers_and_p50_p95(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(),
            }
            res = handler.handle({}, ctx)
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["probes"]), 8)
            self.assertEqual(res["healthy_count"], 8)
            self.assertEqual(res["unhealthy_count"], 0)
            self.assertEqual(res["fastest_healthy_provider"], "fireworks")
            self.assertFalse(res["cache_hit"])
            self.assertEqual(res["archive_cache_discount_pct"], 0)
            self.assertEqual(res["paid_micros"], 5000)
            self.assertEqual(len(res["evidence_sha256"]), 64)
            self.assertIsNotNone(res["latency_summary"]["ttfb_ms_p50"])
            self.assertIsNotNone(res["latency_summary"]["ttfb_ms_p95"])
            for p in res["probes"]:
                self.assertNotIn("_openrouter_catalog", p)

    def test_subset_models_and_429_rate_limit_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(
                    statuses={"openai": 429},
                    rl_remaining_map={"openai": 0, "anthropic": 99},
                ),
            }
            res = handler.handle(
                {
                    "providers": ["openrouter", "openai", "anthropic"],
                    "models": ["gpt-4o-mini", "deepseek/deepseek-chat", "missing/nonexistent"],
                },
                ctx,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["probes"]), 3)
            self.assertEqual(res["healthy_count"], 2)
            self.assertEqual(res["unhealthy_count"], 1)
            self.assertEqual(res["rate_limited_providers"], ["openai"])
            self.assertEqual(res["fastest_healthy_provider"], "openrouter")
            by_prov = {p["provider"]: p for p in res["probes"]}
            self.assertFalse(by_prov["openai"]["healthy"])
            self.assertIsNone(by_prov["openai"]["ttft_ms"])
            self.assertEqual(by_prov["anthropic"]["rate_limit_remaining"], 99)
            self.assertEqual(len(res["model_checks"]), 3)
            self.assertTrue(res["model_checks"][0]["available_on_openrouter"])
            self.assertEqual(res["model_checks"][0]["matched_openrouter_id"], "openai/gpt-4o-mini")
            self.assertFalse(res["model_checks"][2]["available_on_openrouter"])

    def test_archive_cache_10pct_and_force_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            calls = {"n": 0}
            base_stub = _make_stub_probe()

            def _counting_stub(provider: str, spec: Dict[str, Any], timeout_sec: float, api_key: str, stream_ttft: bool) -> Dict[str, Any]:
                calls["n"] += 1
                return base_stub(provider, spec, timeout_sec, api_key, stream_ttft)

            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _counting_stub,
            }
            r1 = handler.handle({"providers": ["groq", "deepseek"]}, ctx)
            self.assertTrue(r1["ok"])
            self.assertFalse(r1["cache_hit"])
            self.assertEqual(r1["paid_micros"], 5000)
            self.assertEqual(calls["n"], 2)

            # Reordered provider list hits canonical ArchiveCache key at 10% ($0.0005 = 500 micros)
            r2 = handler.handle({"providers": ["deepseek", "groq"]}, ctx)
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["cache_hit"])
            self.assertEqual(r2["archive_cache_discount_pct"], 90)
            self.assertEqual(r2["paid_micros"], 500)
            self.assertEqual(r2["evidence_sha256"], r1["evidence_sha256"])
            self.assertEqual([p["provider"] for p in r2["probes"]], ["deepseek", "groq"])
            self.assertEqual(calls["n"], 2)

            # force_fresh bypasses reading cache and bills 100% live probe
            r3 = handler.handle({"providers": ["groq", "deepseek"], "force_fresh": True}, ctx)
            self.assertTrue(r3["ok"])
            self.assertFalse(r3["cache_hit"])
            self.assertEqual(r3["paid_micros"], 5000)
            self.assertEqual(calls["n"], 4)

    def test_fail_closed_zero_charge_on_invalid_ssrf_and_all_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(),
            }
            for bad_input in (
                {"providers": ["http://169.254.169.254/latest/meta-data"]},
                {"providers": ["openai", "unknown_evil_llm"]},
                {"providers": []},
                {"url": "http://127.0.0.1:8080"},
                {"timeout_sec": -1},
                {"models": [123]},
            ):
                r = handler.handle(bad_input, ctx)
                self.assertFalse(r["ok"])
                self.assertEqual(r["outcome"], "fail")
                self.assertEqual(r["paid_micros"], 0)

            # Total upstream failure must also fail closed at $0 and not populate cache
            ctx_fail = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(fail_providers={"groq", "deepseek"}),
            }
            r_all_fail = handler.handle({"providers": ["groq", "deepseek"]}, ctx_fail)
            self.assertFalse(r_all_fail["ok"])
            self.assertEqual(r_all_fail["error"], "ALL_PROVIDERS_UNHEALTHY")
            self.assertEqual(r_all_fail["paid_micros"], 0)

            # DNS private-IP SSRF guard inside real validator
            with self.assertRaises(ValueError):
                handler._validate_public_ips(
                    "openrouter.ai",
                    443,
                    dns_resolver=lambda h, p: [(2, 1, 6, "", ("127.0.0.1", 443))],
                )

    def test_include_tsa_composes_multi_tsa_and_fails_closed_if_tsa_broken(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            seen_digests = []

            def _ok_tsa(digest_hex: str, include_b64: bool, timeout: float) -> Dict[str, Any]:
                seen_digests.append(digest_hex)
                return {
                    "ok": True,
                    "tsa_provider": "digicert.com",
                    "pki_status": "granted",
                    "gen_time_utc": "2026-12-08T01:00:00Z",
                    "serial_number_hex": "0a1b2c",
                    "digest_verified": True,
                    "cms_signature_verified": True,
                    "tsr_sha256": "a" * 64,
                    "tsr_base64": "MII=" if include_b64 else "",
                }

            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(),
                "_tsa_invoker_fn": _ok_tsa,
            }
            res = handler.handle({"providers": ["openrouter", "anthropic"], "include_tsa": True}, ctx)
            self.assertTrue(res["ok"])
            self.assertEqual(res["used_cards"], ["multi_tsa_rfc3161_failover_molecule"])
            self.assertEqual(res["rfc3161_tsr"]["tsa_provider"], "digicert.com")
            self.assertEqual(seen_digests, [res["evidence_sha256"]])

            # TSA failure with include_tsa=True fails closed at $0
            ctx_bad_tsa = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(),
                "_tsa_invoker_fn": lambda d, b, t: {"ok": False, "error": "ALL_TSAS_DOWN"},
            }
            res_bad = handler.handle({"providers": ["openrouter"], "include_tsa": True, "force_fresh": True}, ctx_bad_tsa)
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["error"], "RFC3161_TSA_FAILED")
            self.assertEqual(res_bad["paid_micros"], 0)

    def test_header_extraction_and_waf_rejection(self) -> None:
        telem = handler._extract_headers_telemetry(
            {
                "X-RateLimit-Remaining-Requests": "42",
                "Anthropic-RateLimit-Tokens-Remaining": "9000",
                "CF-Ray": "99999-ORD",
                "Server-Timing": "x-originResponse;dur=12.4",
                "Retry-After": "3",
            }
        )
        self.assertEqual(telem["rate_limit_remaining"], 42)
        self.assertEqual(telem["cf_ray"], "99999-ORD")
        self.assertEqual(telem["origin_server_timing_ms"], 12.4)
        self.assertEqual(telem["retry_after"], "3")

        with tempfile.TemporaryDirectory() as td:
            ctx = {
                "cache_db_path": str(Path(td) / "cache.sqlite3"),
                "_probe_transport_fn": _make_stub_probe(waf_providers={"together"}),
            }
            res = handler.handle({"providers": ["together", "fireworks"]}, ctx)
            self.assertTrue(res["ok"])
            by_prov = {p["provider"]: p for p in res["probes"]}
            self.assertFalse(by_prov["together"]["healthy"])
            self.assertTrue(by_prov["together"]["waf_blocked"])
            self.assertEqual(res["fastest_healthy_provider"], "fireworks")


if __name__ == "__main__":
    unittest.main(verbosity=2)
