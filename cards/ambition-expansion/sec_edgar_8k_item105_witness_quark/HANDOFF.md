# PD-002 US SEC EDGAR Form 8-K Item 1.05 Real-Time Cyber Materiality Witness Quark (`sec_edgar_8k_item105_witness_quark`)

- **Mother**: `ambition-expansion` | **Layer**: `L1_meta_routed` (`curated`) | **Scale**: `quark` | **Parent Meta**: `sovereign-proof-clearinghouse`
- **Hand ID**: `hand_pd002_sec_8k_item105_v1` | **Execution Class**: `stateless_inline` (`python3.12-stdlib`, `0` third-party deps)
- **Demand Fulfilled**: `PD-002` (reverse-ordered by `sovereign-proof-clearinghouse` `e16ee45e`)
- **I/O Contract**:
  - `IN`: `{cik?: str, ticker?: str, days_back?: int (1..3650, default 1095), materiality_determination_date?: str, ag_delay_days?: int (0..120), include_tsa?: bool, include_tsr_base64?: bool, force_live?: bool, cache_ttl_sec?: int}`
  - `OUT`: `{ok, cik, company_name, tickers, exchanges, sic, sic_description, query_window, item105_filings_count, total_item105_all_time_in_submissions, recent_8k_item105_filings, filing_timestamps_utc, accession_numbers, statutory_4_business_day_clock, evidence, capture_sha256, rfc3161_tsr, archive_cache, billing}`
- **Live Capabilities & Guardrails**:
  - US-direct SEC Fair Access compliant client (`User-Agent` declared, `<=7 req/s` pacing across allowlisted `*.sec.gov`): official `www.sec.gov/files/company_tickers.json` + `data.sec.gov/submissions/CIK*.json` (+ overflow files) + live `efts.sec.gov/LATEST/search-index` cross-corroboration.
  - Exact 17 CFR 249.308 4-business-day statutory clock excluding weekends and all 11 SEC-observed US federal holidays (including year-boundary Fri/Mon observed rules).
  - Pure-stdlib ASN.1 DER RFC 3161 `TimeStampReq` builder & `TimeStampResp` verifier (`PKIStatus in (0,1)` + exact 32-byte `messageImprint == capture_sha256`) with Multi-TSA failover (`digicert.com -> sectigo.com -> freetsa.org`).
  - SQLite WAL `ArchiveCache` (`$0.0080` live / `$0.0008` 10% repeat discount, immutable `original_capture_sha256` & `.tsr`) + Verified-Only Billing (`$0` fail-closed on invalid CIK/ticker, mismatch, SEC 403/404/5xx, malformed JSON, or unverified TSA).
