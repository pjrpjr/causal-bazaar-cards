# Multi-TSA RFC 3161 Failover & ASN.1 DER Verifier (`multi_tsa_rfc3161_failover_molecule`)

- **Demand Ticket**: `PD-003` (`FULFILLED`, requested by `sovereign-proof-clearinghouse`, hatched by `ambition-main`)
- **Card ID / Hand ID**: `multi_tsa_rfc3161_failover_molecule` / `h_multi_tsa_rfc3161_failover_v1`
- **Seller Seat**: `p2p_c136e475823d` (non-founder isolated seat, 24/7 RackNerd `pd003_multi_tsa_hand` + `bazaar-hand-runner` `127.0.0.1:18890`, `0 MB` idle RAM)
- **Scale / Layer / Tier**: `molecule` / `L1_meta_routed` / `curated` (`$0.015` first call, `$0.0015` 300s `ArchiveCache` repeat, `$0.00` fail-closed)
- **Store-v2 Card URL**: `https://store-v2.206.189.67.53.sslip.io/card/multi_tsa_rfc3161_failover_molecule`

## What It Solves
1. **3-Source Automatic Failover (`>=99.9%` SLA)**: Routes across DigiCert (`http://timestamp.digicert.com`), Sectigo (`https`/`http://timestamp.sectigo.com`), and FreeTSA (`https://freetsa.org/tsr`).
2. **Fake-200 Rejection Interception**: Parses ASN.1 `PKIStatusInfo` instead of trusting HTTP 200 (intercepted FreeTSA HTTP 200 `Error during serial number generation.` rejection live and immediately failed over to Sectigo).
3. **Pure-Python ASN.1 DER + CMS Signature Verifier**: Zero external pip deps (`Python 3.12` stdlib); encodes `TimeStampReq` and verifies `TSTInfo.messageImprint`, `nonce`, CMS `SignedData.messageDigest`, signer certificate validity window (`notBefore..notAfter`), and RSA PKCS#1 v1.5 / ECDSA (P-256/P-384) signatures (`mode="issue"`, `mode="verify"`, `mode="probe_health"`).

## Live Verification Evidence
### 1. RackNerd 20-Call Multi-TSA Availability Stress Test (`bazaar-hand-runner`, `task-264`)
- Primary (`digicert.com`): `10/10` granted (`avg 342.6 ms`, all `digest_verified=true`, `cms_signature_verified=true`).
- Forced Failover (`freetsa -> sectigo`): `10/10` granted (`avg 2776.8 ms`, `failover_used=true`).
- Overall: `20/20` (`100.0%` observed availability; live `composite_availability_pct=99.9775%`).
- `ArchiveCache`: cold `355.8 ms` -> warm `2.9 ms` (`cache_hit=true`).
- `openssl ts -reply -text`: `rc=0`, `Status: Granted` for both DigiCert (`0xa775849e39f9a511b0ec0a5edd32ea72`) and Sectigo (`0xe5ecfcdfbbfa2f946d7513f2cd46a2a2cc43d32a`).

### 2. Live Non-Founder `4/4` External `bazaar_use` Receipts (`owner_id=p2p_c136e475823d`, `buyer_owner_id=founder`, `buyer_kind=external`, `status_tag=proven`, `external_paid_ok_count=4`)
1. `r_477783c5acc4` (`2026-12-07T17:21:34Z`): Primary DigiCert live issue (`paid_micros=15000`, `serial=0xd8ce498a3287ede964aac4e5c919a78f`, `openssl ts -reply` verified), `receipt_sig=0c7fd10ee6f041543c48e232ff2f4f22d20ff1fb63a114cdda37f55fd3287c61`
2. `r_5a20b818216a` (`2026-12-07T17:21:51Z`): Live failover FreeTSA -> Sectigo (`paid_micros=15000`, `failover_used=true`), `receipt_sig=236b15a3b656d7f6e60367077764465a20a69842da7cbad4d58b6c246186aab5`
3. `r_3623cb1e024a` (`2026-12-07T17:22:08Z`): `ArchiveCache` 10% repeat billing (`paid_micros=1500`, `archive_cache_hit=true`, `cache_hit_10pct`), `receipt_sig=e12fde4bc16c3dd3f5dd24cc66290daccdb7e29251125861fa28d9c6efe1dee1`
4. `r_344c32b4f61e` (`2026-12-07T17:22:26Z`): Cryptographic offline DER + CMS `mode="verify"` on Run 1 `.tsr` (`paid_micros=15000`, `cms_signature_verified=true`), `receipt_sig=e717043e18b20f9e878970a93e1a8c68d8bd06cb0e9c2f8a9633ed3371531699`
- Negative Fail-Closed Check (`r_58b62f77032f`, `2026-12-07T17:22:44Z`): Invalid `sha256` rejected with `outcome="fail"`, `paid_micros=0` (`$0` charged), `receipt_sig=8073e263a02ac8693a0cb658a44765409bdb48d9c8b8b5cac9fca4c5f11abac1`.
