# Multi-TSA RFC 3161 Failover & ASN.1 DER Verifier (`multi_tsa_rfc3161_failover_molecule`)

- **Demand Ticket**: `PD-003` (Requested by `sovereign-proof-clearinghouse`, hatched by `ambition-main`)
- **Card ID / Hand ID**: `multi_tsa_rfc3161_failover_molecule` / `h_multi_tsa_rfc3161_failover_v1`
- **Scale / Layer / Tier**: `molecule` / `L1_meta_routed` / `curated` (`$0.015` first call, `$0.0015` 300s `ArchiveCache` repeat, `$0.00` fail-closed)
- **Runtime**: Pure Python 3.12 stdlib (`0` third-party pip deps, `0` subprocesses, `0 MB` idle RAM on `bazaar-hand-runner`).

## What It Solves
1. **3-Source Automatic Failover (`>=99.9%` SLA)**: Routes across DigiCert (`http://timestamp.digicert.com`), Sectigo (`https`/`http://timestamp.sectigo.com`), and FreeTSA (`https://freetsa.org/tsr`).
2. **Fake-200 Rejection Interception**: Parses ASN.1 `PKIStatusInfo` instead of trusting HTTP 200 (intercepted FreeTSA HTTP 200 `Error during serial number generation.` rejection in live tests and immediately failed over to Sectigo).
3. **Pure-Python ASN.1 DER + CMS Signature Verifier**: Encodes `TimeStampReq` and verifies `TSTInfo.messageImprint`, `nonce`, CMS `SignedData.messageDigest`, signer certificate validity window (`notBefore..notAfter`), and RSA PKCS#1 v1.5 / ECDSA (P-256/P-384) signatures cleanly in pure Python (`mode="issue"`, `mode="verify"`, `mode="probe_health"`).
