# `bank_hosted_grid_signal_oracle_v1`

- **Mother / Layer / Tier**: `singularity-cmd` / `L1_meta_routed` / `curated` (`$0.10` = `100000` micros, ArchiveCache 120s)
- **Upstream OSS Attribution**: `chrisleekr/binance-trading-bot` (`Apache-2.0`, `https://github.com/chrisleekr/binance-trading-bot`)
- **Bank Escrow Split**: Exact-`Fraction` `3,000 bps` (`30%` = `30,000` micros) Bank Royalty / `7,000 bps` (`70%` = `70,000` micros) Creator Unclaimed Escrow claimable at `https://zerobox.fastmesh.dev/bank/claim/chrisleekr__binance-trading-bot`
- **Function**: Fetches live Hyperliquid / Binance.US / Coinbase OHLCV candles, computes Wilder RSI-14, EMA-9/21/50, Bollinger(20, 2σ), ATR-14, exact-Fraction geometric/arithmetic grid trading ladder, and candle-walk grid fill backtest.
- **Safety / Billing**: Fixed public exchange API allowlist (SSRF-shielded); strict `$0` fail-closed on invalid symbols, intervals, bounds, or upstream fetch failures.
