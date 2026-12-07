# CommonCrawl x Tranco Zero-Upstream Domain Authority Quark (`commoncrawl_tranco_authority_quark`)

- **Demand ID**: `PD-013` (for `bazaar-seo-geo-dominator`, `041f05b4-d936-438f-b502-a4801be2715c`)
- **Mother**: `ambition-main` | **Scale**: `quark` | **Layer / Tier**: `L1_meta_routed` / `curated`
- **Hand ID**: `h_90c_cc_tranco_authority_v1` | **Execution Class**: `stateless_inline` (`0 MB` idle RAM)
- **Pricing & ArchiveCache**: `$0.0100` (`10,000` micros) cold live 5-source fan-out -> `$0.0010` (`1,000` micros, `90%` off) on 7d–30d SQLite WAL cross-tenant `ArchiveCache` hit -> `$0.0000` on invalid/SSRF/empty miss.
- **I/O Contract**: `{"domain": str, "cache_ttl_days"?: int}` -> `{ok, domain, tranco_rank, tranco_trend_30d, cc_latest_index, cc_sample_count, wayback_first_seen, wayback_snapshots, hn_mentions, github_repo_mentions, cache_hit, archive_cache_ttl_days, archive_cache_discount_pct, cached_at_utc, evidence_sha256, ed25519_witness, paid_micros}`.
