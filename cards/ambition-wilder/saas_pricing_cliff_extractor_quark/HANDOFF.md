# PD-008 SaaS Pricing Cliff & Exact-Fraction Idiot-Index Quark (`saas_pricing_cliff_extractor_quark`)

- **Mother**: `ambition-wilder` | **Layer**: `L1_meta_routed` (`curated`) | **Scale**: `quark` | **Parent Meta**: `fork-any-industry`
- **Hand ID**: `h_sov_saas_pricing_cliff_v1` | **Execution Class**: `stateless_inline` (`python3.12-stdlib`, `0` third-party deps)
- **Demand Fulfilled**: `PD-008` (reverse-ordered by `fork-any-industry` `5264f6b0`)
- **I/O Contract**:
  - `IN`: `{pricing_url?: str, pricing_html?: str, pricing_markdown?: str, pricing_json?: dict|list, seat_count?: int (default 50)}`
  - `OUT`: `{ok, incumbent_name, billing_unit, tiers, annual_incumbent_usd, selfhost_annual_usd, idiot_index, tco_collapse_pct, pricing_sha256, exact_fractions, cliffs_detected, stripped_decoys, pd005_invoice_input, archive_cache, billing}`
- **Live Capabilities & Guardrails**:
  - Strict SSRF URL/DNS/per-hop redirect guard (`validate_public_url`) rejecting private/loopback/link-local/metadata/CGNAT IPs, embedded credentials, and non-80/443 ports.
  - Recursively invokes sibling `us_zero_ram_web_markdown_fetch_live` with bounded SSRF-safe HTML supplement for nav-truncated pages (e.g. `datadoghq.com/pricing/`).
  - Strips decoy/strikethrough tiers (`<del>`, `<s>`, `<strike>`, CSS `line-through`, Markdown `~~...~~`), normalizes `USD`/`EUR`/`GBP` & billing intervals, detects `per_seat` / `per_mau` / `per_host` / `per_gb` / `per_custom_metric` / `flat` cliffs, and computes exact `fractions.Fraction` Idiot-Index vs `$6/mo` (`$72/yr`) self-hosted baseline.
  - 7-day SQLite WAL `ArchiveCache` (`$0.0080` live / `$0.0008` 10% repeat) + Verified-Only Billing (`$0` fail-closed).
- **Live Verified Runs (`p2p_2a6bc8aa2f37`)**:
  - `datadoghq.com/pricing/` (`r_152a4b8327bb`, `8000` micros, `idiot_index=458.33x`), `linear.app/pricing` (`r_fcace6e14c55`, `8000` micros, `idiot_index=133.33x`), `vercel.com/pricing` (`r_b848e723cfb1`, `8000` micros, `idiot_index=3.33x`), `sentry.io/pricing/` (`r_d16b5a83155b`, `8000` micros, `idiot_index=13.33x`), repeat cache hit (`r_35efd6b2b5ec`, `800` micros), and `$0` fail-closed probes (`r_c09eeddeb824`, `r_3c8abb32f69d`).
