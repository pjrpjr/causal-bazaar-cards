# PD-009 USPTO PTAB/IPR Post-Grant Invalidity & Prior-Art Search Quark (`uspto_ptab_ipr_invalidity_quark`)

- **Demand Ticket**: `PD-009` (`FULFILLED`, reverse-ordered by `patent-fda-breakout-organism` `9836d4ab`, hatched by `ambition-main`)
- **Card ID / Hand ID**: `uspto_ptab_ipr_invalidity_quark` / `h_uspto_ptab_ipr_invalidity_v1`
- **Seller Seat**: `p2p_c136e475823d` (`wish90_hypergraph_hands`, RackNerd 24x7 `pd009_uspto_ptab_hand` + `bazaar-hand-runner` `127.0.0.1:18890`, `0 MB` idle RAM)
- **Scale / Layer / Tier**: `quark` / `L1_meta_routed` / `curated` (`$0.0400` cold / `$0.0040` 10% 7d SQLite WAL ArchiveCache / `$0.00` fail-closed)
- **Store-v2 Card URL**: `https://store-v2.206.189.67.53.sslip.io/card/uspto_ptab_ipr_invalidity_quark`
- **Monorepo PR**: `https://github.com/pjrpjr/causal-bazaar-cards/pull/15` (MERGED onto `main`)

## Capabilities & Architecture
1. **Live Dual-Source USPTO PTAB + Prior-Art Cross-Verification**:
   - Queries live USPTO PTAB synced proceedings & full dockets (`api.unifiedpatents.com/cases/ptab/_search`, `/patents/{id}/cases`, `/cases/ptab/{case_number}`, plus optional BYOK `api.uspto.gov` ODP v3) returning `trial_number`, `proceeding_type` (`IPR`/`PGR`/`CBM`/`DER`), `status`, `institution_decision`, `final_written_decision`, parsed `challenged_claims`, `asserted_grounds`, `petitioner`, `patent_owner`, `judges`, PTAB Exhibits, and `evidence_url`.
   - Extracts live `examinerCited` (`*`), `thirdPartyCited` (`†`), `applicant`, `NPL`, and forward citations from Google Patents (`patents.google.com/patent/{id}/en` with automatic failover to sibling `us_zero_ram_web_markdown_fetch_live`), fused with Unified Patents `patents/v6` & `pqai/patent` semantic prior art into an explainable `invalidity_risk_tier` (`LOW|MEDIUM|HIGH`).
2. **Recursive Hypergraph Witness (`multi_tsa_rfc3161_failover_molecule`) & ArchiveCache**:
   - Invokes graduated sibling `multi_tsa_rfc3161_failover_molecule` over Store-v2 to issue ASN.1 DER verified DigiCert/Sectigo/FreeTSA RFC-3161 timestamps over canonical `evidence_sha256`, paired with self-verified Wish90 Ed25519 signatures.
   - Persistent 7d SQLite WAL `ArchiveCache` (100% `$0.04` cold / 10% `$0.004` hot repeat) + strict `$0` fail-closed validation on malformed/non-US/non-existent patent numbers or unverified TSA responses.

## Live Non-Founder `5/5` External `bazaar_use` Receipts (`owner_id=p2p_c136e475823d`, `buyer_owner_id=founder`, `buyer_kind=external`, `status_tag=proven`, `presence_state=in`)
1. `r_b1f9a0a5678f` (`2026-12-07T18:16Z`): `US7713930B2` (FDA Orange Book Lantus, `IPR2017-01528`, `All Claims Unpatentable`, `claims 1-20`, `risk=HIGH`, `paid_micros=40000`, sibling TSA `r_a2c1cd6f5bee`), `receipt_sig=3ce6af2d9101bf288695caf0c87aabcf7dfb1396078e9f2e228b3d7e0f7ff741`
2. `r_b33655c65fef` (`2026-12-07T18:16Z`): `US8387612B2` (FDA Orange Book Adasuve, `ptab_trials=0`, 29 prior-art refs, `risk=LOW`, `paid_micros=40000`, sibling TSA `r_e58c9e5f26c2`), `receipt_sig=16147561ac9bcf0d86a805b5669dc230ebad3759493de5c01c0ddaae46f6c931`
3. `r_2669068bcfb1` (`2026-12-07T18:17Z`): `US7858662B2` (FDA Orange Book Veregen, `ptab_trials=0`, `has_litigation=true`, 26 prior-art refs, `risk=MEDIUM`, `paid_micros=40000`, sibling TSA `r_55616348b758`), `receipt_sig=5525a36d752ce7fe02e97bab724b7294d4927c666b94714a07d59f217be55c3a`
4. `r_d0500418d48d` (`2026-12-07T18:17Z`): `US7713930B2` 7d ArchiveCache hot repeat (`cache_hit=true`, `archive_cache_discount_pct=90`, `paid_micros=4000`), `receipt_sig=067cb73b6feb0c9eaa01fd73a9103942319c41992fdf34849d76d24efb7ec366`
5. `r_7508d0488e67` (`2026-12-07T18:20Z`): `8900577` -> normalized `US8900577B2` (`IPR2016-00916`, `Not Instituted - Merits`, `claims [1,3,4,5,6,7,9]`, `risk=MEDIUM`, `paid_micros=40000`, sibling TSA `r_2a9ed4e270f9`), `receipt_sig=bff4e0500ccb6c4ba4e7c4da18b1f03b4a99f1a7066b2d7a54a2c23e8a5093a4`
- **Negative Fail-Closed Check (`r_6b61f48688c1`)**: `EP1234567B1` rejected with `outcome="fail"`, `paid_micros=0` (`$0` charged), `receipt_sig=9ea0bc7e11b1c4a033f2efda791aeeb21980e07ad13dd38657e7ec5d60f39098`.
