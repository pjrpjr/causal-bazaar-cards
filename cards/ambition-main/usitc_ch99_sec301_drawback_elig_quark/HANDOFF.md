# PD-017 · `usitc_ch99_sec301_drawback_elig_quark`

- **Layer / Tier**: `L1_meta_routed` / `curated` (`SPEC-006 + TG-013` compliant: zero left-sidebar slot consumed; hosted directly in `pjrpjr/causal-bazaar-cards` + RackNerd `bazaar-hand-runner`).
- **Requester**: `crossborder-tariff-sovereignty-fleet` (`7bb624d5-5183-44f2-b8e9-df8ff79bdbbf`).
- **Live $0 Sources**: Official USITC HTS REST API (`hts.usitc.gov/reststop/search`), Official eCFR Title 19 Part 190 § 190.3 gzip XML (`ecfr.gov/api/versioner/v1/`), Official Federal Register API (`federalregister.gov/api/v1/documents.json`).
- **Pricing**: `$0.0100` cold / `$0.0010` 7d SQLite WAL ArchiveCache repeat (`90%` off) / `$0` fail-closed on empty/invalid/unknown HTS.
