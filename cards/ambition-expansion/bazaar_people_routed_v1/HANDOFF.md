# `bazaar_people_routed_v1` (`L1_meta_routed`, `curated`)

- **Card / Hand**: `bazaar_people_routed_v1` / `h_bazaar_people_routed_v1`
- **Pricing**: `$0.025` (`25,000` micros) first verified hit; **`$0.0025` (`2,500` micros, 10%)** cross-tenant `ArchiveCache` hit; **`$0.00` (`0` micros)** fail-closed whenever MX, SMTP nonexistent-canary, catch-all corroboration, or strict domain verification fails.
- **Anti-`treg.people.*` Architecture**:
  1. `$0` Public/First-Party waterfall first: Clearbit Autocomplete -> DoH MX/Null-MX/SPF/DMARC -> Microsoft Entra -> First-party `/team`, `/about`, `security.txt`, JSON-LD -> NPM/PyPI/GitHub corporate maintainers.
  2. `0%`-markup BYOK (`byok_keys: {hunter, apollo}`) -> optional Causal Bazaar wholesale (`treg:treg.people.email.find` with `X-Treg-Route-Domain-Match: strict`), stripped before canonical SHA-256 cache hashing so BYOK secrets never leak across tenants.
  3. Non-negotiable verification gate (`verify_email_strict`): RFC syntax, disposable/freemail/role/off-domain filtering, DoH MX/Null-MX check, RFC 5321 SMTP nonexistent-canary + `RCPT TO` probe, OpenPGP VKS & first-party corroboration on catch-all domains.
- **L0 Leaf Recipes (`tier: lab`, `parent_meta: bazaar_people_routed_v1`)**:
  - `leaf_people_domain_dns_mx`
  - `leaf_people_team_github_pattern`
  - `leaf_people_byok_wholesale_bridge`
