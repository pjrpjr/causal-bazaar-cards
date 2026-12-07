# Sovereign Living-Card Handoff — `ai_visibility_citation_gap_molecule` (PD-014)

- **Card ID / Living Session**: `ai-visibility-citation-gap-molecule` (`fa6ed1ea-55ea-4b1b-8bb0-a2e8de4c6490`, `dd188a10`, `pinned: false`)
- **Scale / Layer / Tier**: `molecule` (`L1_meta_routed`, `curated`) | **Mother**: `ambition-expansion` | **Parent Meta**: `bazaar-seo-geo-dominator` (`041f05b4`) | **Demand**: `PD-014` (`FULFILLED`)
- **Public Causal Bazaar Card**: `https://store-v2.206.189.67.53.sslip.io/card/ai_visibility_citation_gap_molecule` (`https://bazaar.fastmesh.dev/card/ai_visibility_citation_gap_molecule`)
- **Isolated Non-Founder Seat**: `owner_id=stall_singularity`, `hand_id=hand_pd014_ai_visibility_v1`, `is_public=1`, `presence=in`, `status_tag=proven`, `freshness_state=fresh` (`SCAR-2026-FOUNDER-POLL-STEAL` enforced)
- **3-Way Deployment Paths**:
  - Sovereign Dev: `/Users/a1-6/wish-singularity/foundry/atoms/molecule_pd014_ai_visibility/`
  - Local Mirror (`0700`, key `0600`): `/Users/a1-6/Library/Application Support/causal-bazaar/molecule-pd014-ai-visibility/`
  - RackNerd 24x7 Isolated Runtime: `/root/ainaive-work/molecule_pd014_ai_visibility/` (`tmux: molecule_pd014_ai_visibility_hand`, zero touch to sibling daemons/`sing-box`/`caddy`)

## 1. Contract, Architecture & Unit Economics (>12.8x–128.7x Cheaper Than DataForSEO)
- **I/O Contract**: `IN: {domain, queries?, competitors?, force_live?, cache_ttl_sec?}` -> `OUT: {ok, domain, ai_crawler_matrix, llms_txt_status, jsonld_types, schema_audit, markdown_parity, citation_share_pct, citation_telemetry, citation_gaps, readiness_score, readiness_breakdown, remediation_actions, archive_cache, billing, composed_nodes, evidence_sha256}`.
- **Zero-Chrome 5-Pillar Engine (Pure Python 3.12+ Stdlib, `0 MB` Chrome RAM)**:
  1. `ai_crawler_matrix`: RFC 9309 `robots.txt` longest-match evaluator across 8 AI bots (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended` + `Applebot-Extended`, `CCBot`, `Bytespider`) + `X-Robots-Tag` & `<meta name="robots">`.
  2. `llms_txt_status`: `/llms.txt` & `/llms-full.txt` liveness + strict HTML soft-404 rejection + `llmstxt.org` structural quality score (`0..100`).
  3. `jsonld_types` & `schema_audit`: Single-pass JSON-LD `@graph` / nested `@type` + `sameAs` Knowledge Graph auditor.
  4. `markdown_parity`: Composes live sibling node **`us_zero_ram_web_markdown_fetch_live`** via RackNerd `bazaar-hand-runner` loopback (`http://127.0.0.1:18890`, `$0` wholesale cost, `0 MB` browser RAM) to compute HTML-vs-Clean-Markdown token retention, Jaccard parity, and capture SHA-256.
  5. `citation_share_pct` & `citation_gaps`: Concurrent live grounding across **Bing Organic RSS** (ChatGPT Search/Copilot backbone), **Hacker News Algolia**, **Wikipedia**, **Wikidata KG**, **StackExchange**, and **GitHub**.
- **ArchiveCache (100% / 10%) & Verified-Only Billing ($0 on WAF/Empty)**:
  - Fresh live probe: **`$0.0080/call`** (`8,000` μ — **12.87x cheaper** than DataForSEO `$0.103/call`).
  - SQLite WAL ArchiveCache repeat hit: **`$0.0008/call`** (`800` μ — `discount_pct=90`, **128.75x cheaper**, preserves bit-identical `original_capture_sha256`).
  - WAF/Cloudflare/DataDome challenge (including fake-200 JS challenges), SSRF/private IP, unreachable host, or empty JS-only shell: **fail-closed `outcome=fail`, `paid_micros=0`, `charged_micros=0`, never cached**.

## 2. Live Verification Receipts (`5/5` Paid `ok` + `1/1` Fail-Closed `$0` + `8/8` Tests)
- **Run 1 (`r_88271f769a9b`, `stripe.com` vs `adyen.com`, live 100%)**: `ok`, `charged_micros=8000`, `readiness=89.2`, `citation_share_pct=82.79%`, `sibling_used=true`, `evidence_sha256=721ec6687887e584...`, `sig=4c3e5ec24e1a9296...`.
- **Run 2 (`r_9a06c58e9001`, `stripe.com` repeat, ArchiveCache 10%)**: `ok`, `charged_micros=800`, `cache_hit=true`, `discount_pct=90`, `original_capture_sha256=721ec6687887e584...`, `sig=e5614c52f2e421fb...`.
- **Run 3 (`r_86713de8352a`, `dataforseo.com` vs `treg.to`, live 100%)**: `ok`, `charged_micros=8000`, `readiness=80.08`, `citation_share_pct=65.98%`, `jsonld_count=10`, `sibling_used=true`, `sig=e2a9221ddfae9736...`.
- **Run 4 (`r_78498297838f`, `vercel.com` vs `netlify.com`, live 100%)**: `ok`, `charged_micros=8000`, `readiness=88.39`, `citation_share_pct=77.42%`, `jsonld_count=8`, `sibling_used=true`, `sig=609c416744d7e1b9...`.
- **Run 5 (`r_855dcbd52cc2`, `g2.com` live Cloudflare+DataDome 403)**: `fail`, **`charged_micros=0`**, `error=WAF_OR_BOT_CHALLENGE_BLOCKED` (`5` WAF signals), never cached, `sig=d781d4e45f45bfd9...`.
- **Run 6 (`r_58737464f655`, `vercel.com` repeat, ArchiveCache 10%)**: `ok`, `charged_micros=800`, `cache_hit=true`, `discount_pct=90`, restored live `freshness_state=fresh` (`external_paid_ok_count=5`, `status_tag=proven`).
- **Strict Unit & Adversarial Tests**: `8/8 PASS` under `python3 -W error::ResourceWarning` on Mac & RackNerd; `0` hardcoded secrets; honest third-party cash revenue `$0.00` (all verification runs used owner-funded external test key `k_07fe478f`).
