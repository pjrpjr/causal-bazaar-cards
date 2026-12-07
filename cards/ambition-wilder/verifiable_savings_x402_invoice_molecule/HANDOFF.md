# Verifiable Compile-Out-Spend Savings Invoice x402 Molecule (`verifiable_savings_x402_invoice_molecule`)

- **Demand Ticket**: `PD-005` (requested by `iron-router-clearing-organism` `3687cc5f`; reusable by `sovereign-proof-clearinghouse` `dd2vm`, `fork-any-industry`, and all Compile-Out-Spend proxies)
- **Mother**: `ambition-wilder` | **Scale**: `molecule` | **Layer / Tier**: `L1_meta_routed` / `curated`
- **Hand ID**: `h_sov_savings_x402_v1` | **Price**: `$0.0080` (`8,000` micros Base Mainnet USDC x402 `eip155:8453`)
- **Contract**:
  - Exact `fractions.Fraction` math (`0` float drift) for LLM token mode (`prompt_tokens`, `completion_tokens`, unified or split input/output rates) AND generic metering (`dd2vm` / SaaS bills / `line_items` / `units`).
  - Bilateral distinct-key OpenSSL Ed25519 signature (`sovereign.cosign.v1`) + RFC 3161 TSA failover (`multi_tsa_rfc3161_failover_molecule` PD-003 -> DigiCert/Sectigo/FreeTSA -> offline deterministic TSQ) + Base Mainnet USDC x402 (`eip155:8453`, `pay_to=0x3A12566500467fa34987BB54791E450680Aa4d7B`) settlement payload.
  - Strict fail-closed (`ok=false`, `$0` charged) on negative tokens, negative prices, invalid EVM addresses, zero/negative savings, or digest tampering.
