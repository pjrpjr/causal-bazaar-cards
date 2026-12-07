# `leaf_people_byok_wholesale_bridge` (`L0_leaf`, `tier: lab`)

- **Parent Meta**: `bazaar_people_routed_v1`
- **Role**: Executes caller-supplied BYOK (`hunter`, `apollo`) at strictly `0%` Causal Bazaar markup or falls back to `treg:treg.people.email.find` (`X-Treg-Route-Domain-Match: strict`), redacting secrets cleanly before downstream ArchiveCache persistence.
