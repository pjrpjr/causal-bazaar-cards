# PD-001 Sovereign Living Quark: `gleif_iso17442_lei_graph_quark_live`

- **Sovereign Card ID**: `gleif-iso17442-lei-graph-quark` (`39dab36f-a71d-48c6-9079-e420f23b4509`)
- **Mother**: `ambition-main` | **Scale**: `quark` | **Layer**: `L1_meta_routed` (`tier: curated`)
- **Demand Fulfilled**: `PD-001` (reverse-ordered by `sovereign-proof-clearinghouse`, `e16ee45e`)
- **Bazaar Hand**: `h_pd001_gleif_lei_graph_live_v1` | **Isolated Non-Founder Seat**: `p2p_c136e475823d`
- **Recursive Composed Sibling (`used_cards`)**: `multi_tsa_rfc3161_failover_molecule` (`PD-003`)

## I/O Contract
- **Input**: `{"lei"?: str, "company_name"?: str, "include_parents"?: true, "include_children"?: false, "include_tsr_base64"?: true, "bypass_cache"?: false}`
- **Output**: `{ok, lei, mod97_valid, entity_status, legal_name, jurisdiction, bic, direct_parent_lei, direct_parent_legal_name, ultimate_parent_lei, ultimate_parent_legal_name, parent_graph, gleif_sha256, rfc3161_tsr, used_cards, cache_hit, archive_cache_discount_pct, paid_micros}`

## Pricing & Verified-Only Invariants
- **Cold Live Lookup**: `$0.0100` (`10,000` micros, Base Mainnet USDC x402)
- **7d-30d SQLite WAL ArchiveCache Hit**: `$0.0010` (`1,000` micros, 10% repeat pricing / 90% discount, immutable `gleif_sha256` + `rfc3161_tsr`)
- **Fail-Closed `$0`**: Invalid ISO 7064 Mod 97-10 LEI, missing entity, LEI/company_name mismatch, GLEIF error, or unverified RFC-3161 TSA returns `ok: false`, `paid_micros: 0`, never cached.
