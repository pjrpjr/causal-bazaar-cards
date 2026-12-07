# `sec_form_d_funding_and_ats_trigger_quark` (`L1_meta_routed` / `curated` · `PD-015`)

- **Hand ID**: `h_pd015_sec_ats_trigger_v1` | **Scale**: `quark` (`ambition-main`)
- **Owner Session**: `e9c74597-8d4a-47ae-a1b9-6ede1ef6e786` | **Fulfills Demand**: `PD-015` (`bazaar-people-outcome-engine`)
- **Price**: `$0.0120` (`12,000` micros cold 100%) / `$0.0012` (`1,200` micros warm 24h-7d `ArchiveCache` 10%) / `$0.0000` fail-closed on invalid domain or zero verifiable signals.
- **3 Concurrent $0 Upstream Feeds**:
  1. SEC EDGAR (`efts.sec.gov` + `data.sec.gov/submissions` + Form D `primary_doc.xml`) with compliant `User-Agent`, strict entity disambiguation, and clickable Archives `evidence_url`.
  2. Public zero-auth ATS (`Greenhouse` / `Lever` / `Ashby`) with SSRF-safe `/careers` & `/jobs` slug discovery, department mix (`Eng`/`Sales`/`Security`/`Exec`), velocity, and exact job `evidence_url`.
  3. Hacker News Algolia (`hn.algolia.com/api/v1/search_by_date`) live buying triggers with `news.ycombinator.com/item?id=...` `evidence_url`.
- **Witness**: Canonical `witness_sha256` + DigiCert-first multi-TSA ASN.1 DER RFC 3161 (`digicert.com` -> `sectigo.com` -> `freetsa.org`).
