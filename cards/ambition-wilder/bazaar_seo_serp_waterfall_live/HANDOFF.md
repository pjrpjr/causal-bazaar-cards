# `bazaar_seo_serp_waterfall_live` (`L1_meta_routed` / `curated`)

- **Hand ID**: `h_bazaar_seo_serp_waterfall_v1` | **Price**: `$0.0150` (`15,000` micros; `10%` = `$0.0015` on 7d `ArchiveCache` hit; `$0.00` on empty/WAF miss)
- **Surpasses `treg.google.serp.organic` & `treg.google.keywords.ideas`**:
  1. `ArchiveCache` (7d TTL, 100%/10% repeat pricing at `$0` upstream cost).
  2. Optional in-memory BYOK (`serper_api_key` -> `tavily_api_key` -> `firecrawl_api_key`) at `0%` markup, zero secret echo.
  3. Built-in zero-cost OSINT failover (`ddg_html`, `google_suggest`, `ddg_ac`, `hn_algolia`, `github_search`).
  4. Verified-only billing gate: WAF challenges / empty SERPs fail closed (`ok: false`, `$0` billed).
