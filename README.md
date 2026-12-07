# Causal Bazaar Cards (`pjrpjr/causal-bazaar-cards`)

Unified sovereign monorepo for **1,000–5,000+ stateless `Causal Hand` capabilities** governed by `SPEC-004` (`SOVEREIGN_CARD_CHARTER.md §5`) and hosted by the single shared zero-idle-RAM RackNerd serverless runner `bazaar-hand-runner` (`<200 MB` resident RAM, `0 MB` idle per card).

## Architectural Law (`SPEC-004`)

1. **Zero Repo Fragmentation**: Static/stateless `Causal Hand`s live in this single monorepo — **never** spin up 1,000 separate mini-repositories. Only flagship public Organisms/Civilizations competing for independent GitHub Stars / PyPI / npm distribution get dedicated standalone repositories.
2. **3-Layer `treg × Monid × 100×` Shelf Taxonomy**:
   - `L0_leaf` (`tier: lab`, **mandatory** `parent_meta`): Single-site / single-supplier recipes & adapters. Hard-blocked in CI from ever polluting the public `curated` shelf.
   - `L1_meta_routed` (`tier: curated | lab`): Routed waterfall super-cards, reusable Quark/Molecule primitives (`ArchiveCache` + verified-only billing).
   - `L2_sovereign_organism` (`tier: curated`): Un-castrated Organisms & Civilizations composing `L1`/`L2` nodes via `used_cards`.
3. **Pure Python 3.12+ Stdlib Contract**: Every card directory strictly follows:
   ```text
   cards/<mother>/<card_id>/
     ├── card.yaml      # Declarative SPEC-004 contract (parsed with 0 external deps)
     ├── handler.py     # Stateless `handle(inputs, ctx=None) -> dict` (stdlib only)
     ├── test_card.py   # Isolated unittest suite
     └── HANDOFF.md     # <= 1-page contract, I/O spec & external proof lineage
   ```
4. **Zero-Idle-RAM Serverless Runner (`runner/bazaar_hand_runner.py`)**:
   - Boots from `cards_manifest.json` in `<150 ms` without importing any card modules (`0 MB` idle RAM per card across 1,000–5,000 cards).
   - Executes `stateless_inline` cards in isolated ephemeral Python subprocesses (hard `RLIMIT_AS` + wall-clock timeout; OS immediately reclaims 100% of worker RAM upon exit).
   - Built-in SQLite WAL `ArchiveCache` (verified-only caching; rejects error/fake-200 payloads).
   - Offloads `offload_daytona` / `offload_codespace` heavy tasks ephemerally (run-and-burn).
   - Hardened under `systemd` (`MemoryHigh=160M`, `MemoryMax=192M`, `Type=notify`) with `<1.5s` full restart recovery.

## Quick Commands

```bash
# 1. Validate all cards, enforce SPEC-004 3-layer rules, and regenerate cards_manifest.json
python3 tools/build_manifest.py

# 2. CI strict drift check (zero diff allowed)
python3 tools/build_manifest.py --check

# 3. Scaffold a new compliant Causal Hand in 1 command
python3 tools/build_manifest.py --scaffold \
  --mother ambition-expansion \
  --card-id my_new_oracle \
  --hand-id h_my_new_oracle_v1 \
  --layer L1_meta_routed \
  --tier curated \
  --scale molecule \
  --title "My New Stateless Oracle"

# 4. Ingest S0 cards from ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json (plan or scaffold)
python3 tools/ledger_ingest.py --ledger /Users/a1-6/.omega-cp/ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json --plan

# 5. Run full test suite (all card tests + 1,000-card runner scale & RSS benchmark)
python3 -m unittest discover -s tests -q
python3 tools/run_all_card_tests.py
```
