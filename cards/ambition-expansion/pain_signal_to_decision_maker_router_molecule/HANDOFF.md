# Sovereign Living-Card Handoff — `pain_signal_to_decision_maker_router_molecule` (PD-016)

- **Card ID / Living Session**: `pain-signal-to-decision-maker-router-molecule` (`5da860ec-78c8-4cdd-9e8a-211e7d0e7b43`, `dd188a10`, `pinned: false`)
- **Scale / Layer / Tier**: `molecule` (`L1_meta_routed`, `curated`) | **Mother**: `ambition-expansion` | **Parent Meta**: `bazaar-social-ads-intel-predator` (`2bf6b87a`) | **Demand**: `PD-016`
- **Public Causal Bazaar Card**: `https://store-v2.206.189.67.53.sslip.io/card/pain_signal_to_decision_maker_router_molecule` (`https://bazaar.fastmesh.dev/card/pain_signal_to_decision_maker_router_molecule`)
- **Isolated Non-Founder Seat**: `owner_id=stall_singularity`, `hand_id=hand_pd016_pain_to_dm_router_v1`, `is_public=1` (`SCAR-2026-FOUNDER-POLL-STEAL` enforced)
- **4-Way Deployment Paths**:
  - Sovereign Dev: `/Users/a1-6/wish-singularity/foundry/atoms/molecule_pd016_pain_to_dm_router/`
  - Shared Monorepo (`SPEC-004`): `pjrpjr/causal-bazaar-cards` -> `cards/ambition-expansion/pain_signal_to_decision_maker_router_molecule/`
  - Local Mirror (`0700`, key `0600`): `/Users/a1-6/Library/Application Support/causal-bazaar/molecule-pd016-pain-to-dm-router/`
  - RackNerd 24x7 Isolated Runtime: `/root/ainaive-work/molecule_pd016_pain_to_dm_router/` (`tmux: molecule_pd016_pain_to_dm_router_hand`, zero touch to sibling daemons/`sing-box`/`caddy`)

## 1. Contract, Recursive Sibling Composition & Guardrails (Pure Python 3.12+ Stdlib, `0 MB` Chrome RAM)
- **I/O Contract (PD-016)**:
  - `IN`: `{"signals": list, "domains": list, "competitor": str, ...optional our_product/our_url/force_live/cache_ttl_sec/max_domains}`
  - `OUT`: `{"ok": true, "competitor": str, "qualified_accounts": list, "decision_makers": list, "opt_in_reply_drafts": list, "compliance_report": dict, "composed_nodes": list, "node_telemetry": list, "archive_cache": dict, "billing": dict, "paid_micros": int, "evidence_sha256": str}`
- **Real Recursive Cross-Card Composition (Zero Wheel Reinvention)**:
  1. **`bazaar_people_outcome_v1`** & **`bazaar_people_routed_v1`**: Verified buyer persona resolution (SMTP / first-party corroborated on-domain emails, role/disposable/freemail filtering, DMARC/SPF/MX posture).
  2. **`sec_form_d_funding_and_ats_trigger_quark` (PD-015)**: Live SEC EDGAR Form D private placement filings + public Greenhouse/Lever/Ashby ATS hiring velocity & department breakdown.
  3. **`us_zero_ram_web_markdown_fetch_live`**: SSRF-hardened zero-RAM site title/positioning context (`0 MB` Chrome RAM).
- **Strict SSRF & Zero-Spam / Anti-Impersonation Compliance Engine**:
  - Blocks RFC1918, loopback (`127.0.0.0/8`, `::1`), cloud metadata (`169.254.169.254`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), numeric IP obfuscation, DNS rebinding to private IPs, embedded credentials, non-80/443 ports, and non-http(s) schemes -> **fail-closed `$0`**, zero outbound calls.
  - Rejects unsolicited bulk blasts (`bulk_send`, `cold_blast`, `mass_blast`, `send_live`, `recipients > 3`, missing `opt_in_confirmed`, empty signal context, `>10` bulk domains), brand/domain impersonation (`impersonate`, `spoof_sender`, spoofing target/competitor email domains), and opt-out suppression -> **fail-closed `$0`** with structured `violations`.
  - All emitted `opt_in_reply_drafts` enforce `auto_send_disabled: true`, `opt_in_required_before_dispatch: true`, Meta/Google/CAN-SPAM preflight scrubbing, truthful sender identity, `STOP` opt-out notice, and physical postal address.
- **Unit Economics (`ArchiveCache 100%/10%` + Verified-Only Billing)**:
  - Cold live verified join: **`$0.0200/call`** (`20,000` μ).
  - SQLite WAL ArchiveCache repeat hit: **`$0.0020/call`** (`2,000` μ, `discount_pct=90`, bit-identical `original_capture_sha256`).
  - SSRF / Zero-Spam / Invalid input / 0 verified decision makers: **`$0.0000/call`** (`0` μ, `outcome="fail"`, never cached).

## 2. Live Verification Status
- **Strict Unit & Adversarial Suite**: `7/7 PASS` on Mac & RackNerd under `python3 -W error::ResourceWarning` (`0` warnings, `0` hardcoded secrets).
- **RackNerd Live 4-Node Composition Smoke (`1.46s` total)**:
  - `composed_nodes`: `['bazaar_people_outcome_v1', 'bazaar_people_routed_v1', 'sec_form_d_funding_and_ats_trigger_quark', 'us_zero_ram_web_markdown_fetch_live']`
  - `stripe.com`: `score=94.46`, Greenhouse `747` open roles + `5` live SEC Form D filings + verified on-domain engineering leads (`stevekaliski@stripe.com`, `jikoong@stripe.com`), zero role-address noise.
  - `resend.com`: `score=85.26`, Ashby `8` open roles + `4` verified SMTP non-catchall personas (`jonni@resend.com`, `bu@resend.com`, `zeh@resend.com`, `zeno@resend.com`).
- **Store-v2 Live `4/4` Non-Founder Verification**: Pending verification receipt update once `store-v2` `/whoami` & `/use/` recover from fleet-wide G-17/G-19 HTTP 504/timeout outage (auto-retry daemon armed in `tmux: molecule_pd016_pain_to_dm_router_hand`).
- **Honest External Revenue**: `$0.00` third-party cash to date.
