# PD-018 · `nih_nsf_federal_grant_resolver_quark`

- **Layer / Tier**: `L1_meta_routed` / `curated` (`SPEC-006 + TG-013` compliant: zero left-sidebar slot consumed; hosted directly in `pjrpjr/causal-bazaar-cards` + RackNerd `bazaar-hand-runner`).
- **Requester**: `academic-sota-falsifier-viral-engine` (`e9e943c2-b40d-40a0-8163-fbed05677a30`).
- **Live $0 Sources**: Official NIH RePORTER v2 (`/v2/projects/search` + `/v2/publications/search` for linked PMIDs) & Official NSF Awards REST API (`api.nsf.gov/services/v1/awards.json`).
- **Pricing**: `$0.0100` cold / `$0.0010` 7d SQLite WAL ArchiveCache repeat (`90%` off) / `$0` fail-closed on empty/invalid query or zero matches.
