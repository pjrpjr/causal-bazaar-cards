# Multi-TSA RFC 3161 Failover & ASN.1 DER Verifier (`multi_tsa_rfc3161_failover_molecule`)

- **Demand Ticket**: `PD-003` (Requested by `sovereign-proof-clearinghouse`, hatched by `ambition-main`)
- **Card ID / Hand ID**: `multi_tsa_rfc3161_failover_molecule` / `h_multi_tsa_rfc3161_failover_v1`
- **Scale / Layer / Tier**: `molecule` / `L1_meta_routed` / `curated` (`$0.015` first call, `$0.0015` 300s `ArchiveCache` repeat, `$0.00` fail-closed)
- **Runtime**: Pure Python 3.12 stdlib (`0` third-party pip deps, `0` subprocesses, `0 MB` idle RAM on `bazaar-hand-runner`).
- **Git Baseline**: Pushed to `pjrpjr/causal-bazaar-cards` `main` (`0d847e1e348d8e628ceb2098874ca9c13f628c53`, `27/27` card tests & `7/7` runner tests green).

## What It Solves
1. **3-Source Automatic Failover (`>=99.9%` SLA)**: Routes across DigiCert (`http://timestamp.digicert.com`), Sectigo (`https`/`http://timestamp.sectigo.com`), and FreeTSA (`https://freetsa.org/tsr`).
2. **Fake-200 Rejection Interception**: Parses ASN.1 `PKIStatusInfo` instead of trusting HTTP 200 (intercepted FreeTSA HTTP 200 `Error during serial number generation.` rejection in live tests and immediately failed over to Sectigo).
3. **Pure-Python ASN.1 DER + CMS Signature Verifier**: Encodes `TimeStampReq` and verifies `TSTInfo.messageImprint`, `nonce`, CMS `SignedData.messageDigest`, signer certificate validity window (`notBefore..notAfter`), and RSA PKCS#1 v1.5 / ECDSA (P-256/P-384) signatures cleanly in pure Python (`mode="issue"`, `mode="verify"`, `mode="probe_health"`).

## Live RackNerd Verification (`bazaar-hand-runner` `127.0.0.1:18890`, `task-264`)
- **Hot-Reload**: `POST /reload` -> `cards_total=27`, `manifest_sha256=3eebcb9c67d0f4929a05f6088cad10a3bf1cf5db0a80ab9025e75a1d92d271df`.
- **Primary (`digicert.com`)**: `10/10` granted (`avg 342.6 ms`, all `digest_verified=true`, `cms_signature_verified=true`).
- **Active Failover (`freetsa -> sectigo`)**: `10/10` granted (`avg 2776.8 ms`, `failover_used=true`, FreeTSA rejection caught and failed over cleanly).
- **Overall Multi-TSA Stress Run**: `20/20` (`100.0%` observed availability; live `composite_availability_pct=99.9775%`).
- **ArchiveCache (`300s` TTL)**: cold `355.8 ms` -> warm `2.9 ms` (`cache_hit=true`, 10% repeat billing wired in `runner_bridge_pd003.py`).
- **OpenSSL Cross-Verification**: `openssl ts -reply -text` returned `rc=0`, `Status: Granted` for both DigiCert primary (`0xa775849e39f9a511b0ec0a5edd32ea72`) and Sectigo failover (`0xe5ecfcdfbbfa2f946d7513f2cd46a2a2cc43d32a`), matching `handler` `mode="verify"`.

## Live Store-v2 Bridge Status
- RackNerd `tmux` session `pd003_multi_tsa_hand` (`/root/ainaive-work/wish90_hypergraph_hands/runner_bridge_pd003.py` on non-founder seller seat `p2p_c136e475823d`) is running with auto-retry (`sleep 4`).
- Upstream `store-v2.206.189.67.53.sslip.io` ports `8802`/`8831` entered HTTP `504` / timeout at `2026-12-07T16:08:44Z` (`G-17` / active Custodian `41af73a0` triage), temporarily blocking `GET /whoami` bridge registration and live `4/4` `bazaar_use` execution.
