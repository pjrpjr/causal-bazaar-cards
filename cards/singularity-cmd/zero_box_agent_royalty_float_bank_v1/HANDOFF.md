# `zero_box_agent_royalty_float_bank_v1`

- **Mother / Layer / Tier**: `singularity-cmd` / `L1_meta_routed` / `curated` (`$0.15` = `150000` micros, ArchiveCache 10% repeat)
- **Lineage**: Packaged byproduct from Zero-Box Sovereign Apex (`unconstrained-100m-daily-sovereign`, Engine 1 & Engine 4)
- **Function**: Live Base Mainnet Aave V3 Pool (`0xA238Dd80C259a72e81d7e4664a9801593F98d1c5`) `getReserveData(USDC)` APY decoder + exact-`Fraction` `10,000-bps` advance repayment & 30%/50% royalty waterfall + deterministic factoring buyout calculator.
- **Safety / Billing**: SSRF-shielded fixed Base RPC endpoints; strict `$0` fail-closed on non-positive amounts, out-of-range discounts/bps, arbitrary RPC overrides, or RPC failures.
