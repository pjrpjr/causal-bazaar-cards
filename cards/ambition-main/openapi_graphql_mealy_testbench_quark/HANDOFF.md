# PD-006 Sovereign Living Quark: `openapi_graphql_mealy_testbench_quark`

- **Sovereign Card ID**: `openapi-graphql-mealy-testbench-quark` (`43150d4f-c76c-4b2e-a763-34adf1f4e795`)
- **Mother**: `ambition-main` | **Scale**: `quark` | **Layer / Tier**: `L1_meta_routed` / `curated`
- **Demand Fulfilled**: `PD-006` (reverse-ordered by `fork-any-industry`, `5264f6b0`)
- **Bazaar Hand**: `h_pd006_openapi_graphql_mealy_v1` | **Isolated Non-Founder Seat**: `p2p_c136e475823d`
- **Composed Sibling Nodes (`used_cards`)**: `multi_tsa_rfc3161_failover_molecule` (PD-003), `us_zero_ram_web_markdown_fetch_live`

## I/O Contract
- **Input**: `{"openapi_url"?: str, "openapi_spec"?: dict, "graphql_sdl"?: str, "extra_depth"?: int (default 1, max 3), "max_sequences"?: int, "max_alphabet"?: int, "base_url"?: str, "include_tsr"?: bool, "bypass_cache"?: bool}`
- **Output**: `{ok, card_id, spec_kind, spec_version, spec_title, alphabet, initial_state, states_count, w_set_size, test_sequences, http_harness, harness_sha256, cache_hit, archive_cache_discount_pct, archive_cache_ttl_days, cached_at_utc, paid_micros, used_cards, rfc3161_tsr?, rfc3161_witness?}`

## Pricing & Verified-Only Invariants
- **Cold Compilation**: `$0.0150` (`15,000` micros, Base Mainnet USDC x402)
- **7d SQLite WAL ArchiveCache Hit**: `$0.0015` (`1,500` micros, 90% repeat discount, immutable `harness_sha256` & `rfc3161_tsr`)
- **Fail-Closed `$0`**: SSRF/private/loopback URLs, non-HTTP schemes, empty/ambiguous input, `extra_depth` outside `0..3`, malformed OpenAPI/Swagger/GraphQL SDL, or upstream 4xx/5xx errors return `ok: false`, `paid_micros: 0`, never cached.
