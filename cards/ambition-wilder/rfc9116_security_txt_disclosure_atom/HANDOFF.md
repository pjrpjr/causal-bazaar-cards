# PD-011 RFC 9116 Security Disclosure Router × PGP Verifier × Private CVD Molecule (`rfc9116_security_txt_disclosure_atom`)

- **Mother**: `ambition-wilder` | **Layer / Tier**: `L1_meta_routed` (`curated`) | **Scale**: `molecule` | **Parent Meta**: `fastcash-evm-bounty-drift-clearing`
- **Hand ID**: `h_sov_rfc9116_disclosure_v1` | **Seller Seat**: `p2p_2a6bc8aa2f37` (`$0.0120` cold / `$0.0012` 7d ArchiveCache / `$0` fail-closed)
- **Demand Fulfilled**: `PD-011` (`fastcash-evm-bounty-drift-clearing`, `3bef90c7`) + EU CRA 2024/2847 Art. 14 & NIS2 CVD support (`sovereign-proof-clearinghouse`)
- **I/O Contract**:
  - `IN`: `{domain: str, finding_summary?: dict, payout_address?: str, mode?: "discover"|"package_draft"|"send_private", ...}`
  - `OUT`: `{ok, card_id, domain, contacts, pgpkey, pgp_fingerprint, pgp_key_id, expires_utc, is_expired, policy_url, security_md_url, disclosure_route, private_disclosure_payload, receipt_id, witness: {ed25519, rfc3161_tsa}, archive_cache, paid_micros}`
- **Hard Guardrails & Composition**:
  - Pure Python 3.12+ stdlib (`0` third-party pip deps) + OpenSSL dual-key Ed25519 + RFC 3161 TSA (`multi_tsa_rfc3161_failover_molecule` PD-003 hypergraph composition + DigiCert/Sectigo/FreeTSA failover) + optional `gpg` OpenPGP encryption + gated `agentmail_mailbox_io` private dispatch (`confirm_send_private=true` & verified recipient only; never dumps unpatched 0-days publicly).
  - Strict anti-SSRF hostname/redirect/DNS-rebinding filter, RFC 4880 OpenPGP fingerprint parser, and soft-404 rejection.
