#!/usr/bin/env python3
"""Causal Hand: Prepaid Compile-Out & Arbitrage Clearing Planner (pure Python 3.12 stdlib)."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

# Published public API per-1M token list prices (USD) -> crushed arbitrage route COGS multiplier.
_PUBLIC_MODEL_CATALOG: dict[str, dict[str, Fraction]] = {
    "gpt-4o": {
        "retail_in_per_1m": Fraction("2.50"),
        "retail_out_per_1m": Fraction("10.00"),
        "arb_cogs_in_per_1m": Fraction("0.14"),
        "arb_cogs_out_per_1m": Fraction("0.28"),
    },
    "claude-sonnet-4-5": {
        "retail_in_per_1m": Fraction("3.00"),
        "retail_out_per_1m": Fraction("15.00"),
        "arb_cogs_in_per_1m": Fraction("0.27"),
        "arb_cogs_out_per_1m": Fraction("1.10"),
    },
    "deepseek-chat": {
        "retail_in_per_1m": Fraction("0.27"),
        "retail_out_per_1m": Fraction("1.10"),
        "arb_cogs_in_per_1m": Fraction("0.07"),
        "arb_cogs_out_per_1m": Fraction("0.28"),
    },
    "gemini-2.5-flash": {
        "retail_in_per_1m": Fraction("0.30"),
        "retail_out_per_1m": Fraction("2.50"),
        "arb_cogs_in_per_1m": Fraction("0.05"),
        "arb_cogs_out_per_1m": Fraction("0.20"),
    },
}

_CREEM_PACK_TIERS_USD = [9, 19, 49, 79, 199, 249]


def _ssrf_check_optional_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, "scheme_must_be_http_or_https"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return False, "internal_host_blocked"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "non_public_ip_blocked"
    except ValueError:
        pass
    return True, "ok"


def _synthesize_dfa_extractor(spec: str) -> tuple[list[str], str]:
    lower = spec.lower()
    patterns: list[tuple[str, str]] = []
    if "email" in lower:
        patterns.append(("email", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"))
    if "usd" in lower or "price" in lower or "amount" in lower or "invoice" in lower:
        patterns.append(("amount_usd", r"\$?\s*([0-9]+(?:\.[0-9]{1,2})?)"))
    if "order" in lower or "id" in lower or "ticket" in lower or "sku" in lower:
        patterns.append(("record_id", r"\b(?:ORD|INV|TKT|SKU|ID)[-_]?([A-Za-z0-9-]{3,32})\b"))
    if "url" in lower or "domain" in lower:
        patterns.append(("url", r"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s]*)?"))
    if not patterns:
        patterns.append(("classification", r"^(?P<label>[a-zA-Z0-9_-]{2,32})"))

    lines = [
        "import re",
        "",
        "RULES = {",
    ]
    for k, pat in patterns:
        lines.append(f"    {k!r}: re.compile({pat!r}),")
    lines.extend(
        [
            "}",
            "",
            "def dfa_compile_out_extract(text: str) -> dict[str, str | None]:",
            "    out = {}",
            "    for key, rx in RULES.items():",
            "        m = rx.search(text)",
            "        out[key] = (m.group(1) if m.lastindex else m.group(0)) if m else None",
            "    return out",
        ]
    )
    return [k for k, _ in patterns], "\n".join(lines)


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    del ctx
    if not isinstance(inputs, dict):
        return {"ok": False, "error": "inputs_must_be_dict"}

    mode = str(inputs.get("mode") or "compile_out_dfa").strip().lower()
    if mode not in ("compile_out_dfa", "arbitrage_route", "blackbox_pack_quote"):
        return {"ok": False, "error": f"unsupported_mode:{mode}"}

    hook_url = inputs.get("target_webhook_url") or inputs.get("callback_url")
    if hook_url is not None:
        ok_u, err_u = _ssrf_check_optional_url(str(hook_url))
        if not ok_u:
            return {"ok": False, "error": f"ssrf_blocked:{err_u}"}

    spec = str(inputs.get("prompt_or_spec") or "").strip()
    if not spec:
        return {"ok": False, "error": "non_empty_prompt_or_spec_required"}

    model = str(inputs.get("upstream_model") or "").strip().lower()
    if model in _PUBLIC_MODEL_CATALOG:
        rates = _PUBLIC_MODEL_CATALOG[model]
    elif inputs.get("upstream_input_usd_per_1m") is not None and inputs.get("upstream_output_usd_per_1m") is not None:
        try:
            r_in = Fraction(str(inputs["upstream_input_usd_per_1m"]))
            r_out = Fraction(str(inputs["upstream_output_usd_per_1m"]))
        except Exception:
            return {"ok": False, "error": "invalid_custom_model_rates"}
        if r_in <= 0 or r_out <= 0:
            return {"ok": False, "error": "custom_model_rates_must_be_positive"}
        rates = {
            "retail_in_per_1m": r_in,
            "retail_out_per_1m": r_out,
            "arb_cogs_in_per_1m": r_in * Fraction(1, 10),
            "arb_cogs_out_per_1m": r_out * Fraction(1, 10),
        }
    else:
        return {"ok": False, "error": f"unsupported_upstream_model:{model}"}

    try:
        calls = int(inputs.get("monthly_calls", 0))
        in_tok = int(inputs.get("avg_input_tokens", 0))
        out_tok = int(inputs.get("avg_output_tokens", 0))
        cache_ratio = Fraction(str(inputs.get("cache_hit_ratio", "0.70")))
    except Exception:
        return {"ok": False, "error": "numeric_traffic_fields_invalid"}

    if calls <= 0 or in_tok <= 0 or out_tok <= 0:
        return {"ok": False, "error": "calls_and_token_counts_must_be_positive"}
    if cache_ratio < 0 or cache_ratio > 1:
        return {"ok": False, "error": "cache_hit_ratio_must_be_between_0_and_1"}

    total_in_m = Fraction(calls * in_tok, 1_000_000)
    total_out_m = Fraction(calls * out_tok, 1_000_000)

    retail_usd = (total_in_m * rates["retail_in_per_1m"]) + (total_out_m * rates["retail_out_per_1m"])
    track_a_price = retail_usd * Fraction(1, 2)  # Explicit 50% SLA savings guarantee
    uncached_ratio = Fraction(1, 1) - cache_ratio
    track_a_cogs = ((total_in_m * rates["arb_cogs_in_per_1m"]) + (total_out_m * rates["arb_cogs_out_per_1m"])) * uncached_ratio
    track_a_margin_pct = ((track_a_price - track_a_cogs) / track_a_price) * 100 if track_a_price > 0 else Fraction(0, 1)

    # Track B: deterministic DFA compile-out pays 1-time teacher compile only (~100 calls) -> >=95% margin on fixed pack
    recommended_pack = next((t for t in _CREEM_PACK_TIERS_USD if Fraction(t, 1) >= track_a_price * Fraction(1, 4)), _CREEM_PACK_TIERS_USD[-1])
    dfa_compile_once_cogs = Fraction(100 * (in_tok + out_tok), 1_000_000) * rates["arb_cogs_out_per_1m"]
    pack_frac = Fraction(recommended_pack, 1)
    track_b_margin_pct = ((pack_frac - min(pack_frac, dfa_compile_once_cogs)) / pack_frac) * 100

    fields, dfa_code = _synthesize_dfa_extractor(spec)
    digest_payload = {
        "mode": mode,
        "upstream_model": model,
        "monthly_calls": calls,
        "retail_usd": f"{float(retail_usd):.4f}",
        "track_a_price": f"{float(track_a_price):.4f}",
        "recommended_creem_pack_usd": recommended_pack,
        "dfa_fields": fields,
    }
    clearing_sha = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "mode": mode,
        "upstream_model": model,
        "prompt_sha256": hashlib.sha256(spec.encode("utf-8")).hexdigest(),
        "customer_retail_monthly_usd": f"{float(retail_usd):.2f}",
        "track_a_50pct_price_usd": f"{float(track_a_price):.2f}",
        "track_a_crushed_cogs_usd": f"{float(track_a_cogs):.2f}",
        "track_a_gross_margin_pct": round(float(track_a_margin_pct), 2),
        "recommended_creem_pack_usd": recommended_pack,
        "track_b_pack_margin_pct": round(float(track_b_margin_pct), 2),
        "dfa_fields": fields,
        "dfa_extractor_code": dfa_code,
        "clearing_digest_sha256": clearing_sha,
    }
