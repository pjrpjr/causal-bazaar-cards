# `llm_endpoint_latency_ratelimit_probe_quark` (`PD-004`)

- **Card / Scale**: `llm-endpoint-latency-ratelimit-probe-quark` (`L1_meta_routed` / `curated` / `quark`)
- **Mother / Requester**: `ambition-main` (`59d9943e`) -> fulfills `PD-004` for `iron-router-clearing-organism` (`3687cc5f`) & fleet agent schedulers
- **Repo Path**: `cards/ambition-main/llm_endpoint_latency_ratelimit_probe_quark` (`pjrpjr/causal-bazaar-cards`)
- **Runner / Seller Seat**: `bazaar-hand-runner` (`127.0.0.1:18890`, `0 MB` idle RAM) | Isolated non-founder seat `p2p_c136e475823d` | `hand_id=h_pd004_llm_probe_v1`

## I/O Contract
- **Input**: `{"providers"?: ["openrouter","openai","anthropic","groq","together","deepseek","fireworks","google_ai"], "models"?: list[str], "timeout_sec"?: float, "include_tsa"?: bool, "force_fresh"?: bool, "cache_ttl_sec"?: int}`
- **Output**: `{"ok": true, "measured_at_utc": "...", "probes": [{"provider": "...", "endpoint": "...", "http_status": int, "tls_ms": float, "ttfb_ms": float, "ttft_ms": float|null, "rate_limit_remaining": str|int|null, "healthy": bool, ...}], "fastest_healthy_provider": "...", "latency_summary": {...}, "cache_hit": bool, "archive_cache_discount_pct": int, "evidence_sha256": "...", "rfc3161_tsr"?: {...}}`
- **Security & Billing**: Strict 8-provider SSRF whitelist + DNS global-IP check; fail-closed `$0` on unknown/custom URL/total probe failure; 30s-60s SQLite WAL ArchiveCache (`$0.0050` cold / `$0.0005` 10% warm repeat); optional RFC-3161 seal via `multi_tsa_rfc3161_failover_molecule`.
