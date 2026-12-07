# PD-012 Sovereign Molecule Handoff — `mcp_x402_paid_gateway_wrapper`

> **Card ID**: `mcp_x402_paid_gateway_wrapper` (`card_id=mcp-x402-paid-gateway-wrapper`) | **Hand ID**: `hand_pd012_mcp_x402_wrapper_v1`  
> **Layer / Scale / Tier**: `L1_meta_routed` / `molecule` / `curated` | **Parent Meta**: `fastcash-evm-bounty-drift-clearing` | **Mother**: `ambition-expansion`  
> **Owner Seat**: `stall_singularity` (`k_stall_singularity_mac_41f3a2de`, isolated non-founder per `SCAR-2026-FOUNDER-POLL-STEAL`)  
> **Pricing**: `$0.0060/call` (`6,000` micros fresh) | `ArchiveCache` 10% repeat: `$0.0006/call` (`600` micros, 90% discount) | Verified-Only Fail-Closed: `$0.0000` on invalid wallet/tools/routes or failed verification.

## 1. Contract & Architecture (`SPEC-004` Pure Python 3.12+ Stdlib)
- **Input (`IN`)**:
  ```json
  {
    "tools": [{"name": "evm_proxy_drift_audit", "description": "...", "inputSchema": {"type": "object", "properties": {...}, "required": [...]}}],
    "paid_routes": {"/x402/use/evm_proxy_drift_audit": {"price_micros": 50000, "tool_name": "evm_proxy_drift_audit"}},
    "recipient_wallet": "0x3A12566500467fa34987BB54791E450680Aa4d7B"
  }
  ```
- **Output (`OUT`)**:
  `{ok, mcp_endpoint, server_json, glama_smithery_manifests, template_files, x402_challenge_verified, x402_live_network_audit, archive_cache, billing, paid_micros, evidence_sha256}`
- **Zero-Dependency Dual-Mode Generated Bundle (`template_files`)**:
  - `gateway_server.py`: Runnable Python 3.12 stdlib dual-mode server combining `pjrpjr/iron-atoms` STDIO JSON-RPC 2.0 MCP (newline JSONL + `Content-Length` LSP framing) + StreamableHTTP `/mcp` (`2025-06-18`) + real HTTP `402` Base Mainnet USDC (`eip155:8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) `PAYMENT-REQUIRED` paywall + pure-Python Keccak-256 / EIP-712 ERC-3009 / secp256k1 `ecrecover` `PAYMENT-SIGNATURE` verifier + replay-nonce guard + `PAYMENT-RESPONSE` receipt.
  - `server.json` (`2025-12-11` Official MCP Registry schema), `glama.json`, `smithery.yaml`, `Dockerfile`, `pyproject.toml`, `agent-card.json`, `llms.txt`, `test_gateway_smoke.py`.
- **Anti-Mock Self-Verification (`x402_challenge_verified`)**:
  1. Live HTTPS verification of `https://store-v2.206.189.67.53.sslip.io/x402/info` (`eip155:8453`, `chainId=8453`, Base Mainnet USDC contract, EIP-712 `DOMAIN_SEPARATOR`, `payTo` cross-check, `raw_http_sha256`).
  2. Pure-stdlib AST audit of generated `gateway_server.py` (`0` non-stdlib imports).
  3. Live ephemeral loopback `127.0.0.1:0` execution verifying `GET /health`, `GET /x402/info`, `POST /mcp` (`initialize` + `tools/list`), unpaid HTTP `402` `PAYMENT-REQUIRED`, signed EIP-712 ERC-3009 `PAYMENT-SIGNATURE` -> HTTP `200` + `PAYMENT-RESPONSE` `ecrecover`, duplicate-nonce replay rejection (`HTTP 402 nonce_already_used`), paid MCP tool `402`, and STDIO JSONL + LSP framing.

## 2. Verification & Live Deployment Lineage
- **Unit + Red-Team + Cross-SDK Tests**: `8/8 PASS` (`-W error::ResourceWarning`) on both macOS & RackNerd Linux, including `expansion_e20_x402_agent_buyer` `parse_http_402_challenge` / `build_x402_payment_header` round-trip, subprocess execution of generated `test_gateway_smoke.py`, 16 adversarial `$0` fail-closed inputs, and template code-injection hardening.
- **RackNerd 24×7 Daemon**: `/root/ainaive-work/molecule_pd012_mcp_x402_wrapper/` (`tmux: molecule_pd012_mcp_x402_hand`), isolated seat `stall_singularity`, first mounted live `2026-12-07T16:08:01Z` (`presence=in`).
- **Live Bazaar 4/4 Verification & External Proofs**: Updated live in `CARD_STATE.json` and `SOVEREIGN_CARDS_REGISTRY.json`.
