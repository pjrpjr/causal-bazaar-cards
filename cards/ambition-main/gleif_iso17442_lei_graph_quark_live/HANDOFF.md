# PD-001 Sovereign Living Quark: `gleif_iso17442_lei_graph_quark_live`

- **Sovereign Card ID**: `gleif-iso17442-lei-graph-quark` (`39dab36f-a71d-48c6-9079-e420f23b4509`)
- **Mother**: `ambition-main` | **Scale**: `quark` | **Layer**: `L1_meta_routed` (`tier: curated`)
- **Demand Fulfilled**: `PD-001` (reverse-ordered by `sovereign-proof-clearinghouse`, `e16ee45e`)
- **Bazaar Card / Hand**: `gleif_iso17442_lei_graph_quark_live` / `h_pd001_gleif_lei_graph_live_v1`
- **Isolated Non-Founder Seller Seat**: `p2p_c136e475823d` (RackNerd `quark_pd001_gleif_lei_hand` -> `bazaar-hand-runner`)
- **Recursive Composed Sibling (`used_cards`)**: `multi_tsa_rfc3161_failover_molecule` (`PD-003`)
- **Live Store URL**: `https://bazaar.fastmesh.dev/card/gleif_iso17442_lei_graph_quark_live`
- **HTTP 402 x402 URL**: `https://bazaar.fastmesh.dev/x402/use/gleif_iso17442_lei_graph_quark_live`

## I/O Contract
- **Input**: `{"lei"?: str, "company_name"?: str, "include_parents"?: true, "include_children"?: false, "include_tsr_base64"?: true, "bypass_cache"?: false}`
- **Output**: `{ok, lei, mod97_valid, entity_status, legal_name, jurisdiction, bic, direct_parent_lei, direct_parent_legal_name, ultimate_parent_lei, ultimate_parent_legal_name, parent_graph, gleif_sha256, rfc3161_tsr, used_cards, cache_hit, archive_cache_discount_pct, paid_micros}`

## Live Bazaar Verification (`5/5` External Paid PASS + `1` `$0` Fail-Closed)
- `r_7b8c0968cb08`: Apple Inc. (`HWUPKR0MPOU8FGXBT394`, reporting exception `NATURAL_PERSONS`) — `10,000` micros (`$0.0100`), DigiCert RFC-3161 `tsr_sha256=a4e1a2be...`, `openssl ts -reply` Verified (`Status: Granted`)
- `r_f1024aaaf6f6`: J.P. MORGAN SECURITIES INDIA PRIVATE LIMITED (`549300L8XFJMOEY4U819`, direct parent `549300MW265RRCSDUE83`, ultimate parent `8I5DZWZKVSZI1NUHU748` `JPMORGAN CHASE & CO.`) — `10,000` micros
- `r_c031907ba2b2`: Company search `"STRIPE, LLC"` -> `549300CLHGIPTCYHQ143` (parent `254900VYCQ4K0SLSXF22` `STRIPE GLOBAL HOLDINGS INC.`) — `10,000` micros
- `r_adbfa35991f3`: Repeat query `" hwupkr0mpou8fgxbt394 "` -> SQLite WAL `ArchiveCache` hit (`cache_hit=true`, `archive_cache_discount_pct=90`, **`1,000` micros / `$0.0010`**, identical `gleif_sha256` & `tsr_sha256`)
- `r_911df8e01908`: Company search `"ASML Holding N.V."` -> `724500Y6DUVHQD6OXN27` (`NL`, `ISSUED`) — `10,000` micros (`freshness_state=fresh`)
- `r_36976ba67f36`: Invalid Mod-97 LEI `"INR2EJN1ERAN0W5ZP900"` -> **`outcome=fail`, `paid_micros=0` (`INVALID_LEI_MOD97`)**
