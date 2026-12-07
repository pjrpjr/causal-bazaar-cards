# PD-009 USPTO PTAB/IPR Post-Grant Invalidity & Prior-Art Search Quark (`uspto_ptab_ipr_invalidity_quark`)

- **Demand Ticket**: `PD-009` (reverse-ordered by `patent-fda-breakout-organism` `9836d4ab`)
- **Mother / Layer / Scale**: `ambition-main` / `L1_meta_routed` (`curated`) / `quark`
- **Card ID / Hand ID**: `uspto_ptab_ipr_invalidity_quark` / `h_uspto_ptab_ipr_invalidity_v1`
- **Seller Seat**: `p2p_c136e475823d` (RackNerd `bazaar-hand-runner` `127.0.0.1:18890`, `0 MB` idle RAM)
- **Pricing**: `$0.0400` (`40000` micros) cold live query / `$0.0040` (`4000` micros, 90% discount, 10% repeat rate) 7d SQLite WAL `ArchiveCache` / `$0.0000` fail-closed on invalid/non-existent US patents or unverified TSA.
- **Recursive Dependencies (`used_cards`)**: `multi_tsa_rfc3161_failover_molecule` (live RFC-3161 ASN.1 DER timestamp witness), `us_zero_ram_web_markdown_fetch_live` (Google Patents failover).
- **Live Data Sources**:
  1. USPTO PTAB synced API (`api.unifiedpatents.com/cases/ptab/_search`, `/patents/{id}/cases`, `/cases/ptab/{case_number}`, plus optional BYOK `api.uspto.gov` ODP v3).
  2. Google Patents (`patents.google.com/patent/{id}/en` HTML microdata for `examinerCited`, `thirdPartyCited`, backward/forward/NPL citations) + Unified Patents `patents/v6` & `pqai/patent` semantic prior art.
- **I/O Contract**:
  - `IN`: `{"patent_number": "US8387612B2", "include_prior_art"?: true}`
  - `OUT`: `{"ok": true, "patent_number": "...", "ptab_trials_count": int, "trials": [...], "invalidity_risk_tier": "LOW|MEDIUM|HIGH", "asserted_prior_art": [...], "cache_hit": bool, "archive_cache_discount_pct": int, "evidence_sha256": "...", "witness": {"ed25519": {...}, "tsa": {...}}}`
