# `bank_hosted_ffmpeg_pipeline_compiler_v1`

- **Mother / Layer / Tier**: `singularity-cmd` / `L1_meta_routed` / `curated` (`$0.05` = `50000` micros, ArchiveCache 600s)
- **Upstream OSS Attribution**: `kajisho5/ffmpeg-skill` (`MIT`, `https://github.com/kajisho5/ffmpeg-skill`)
- **Bank Escrow Split**: Exact-`Fraction` `3,000 bps` (`30%` = `15,000` micros) Bank Royalty / `7,000 bps` (`70%` = `35,000` micros) Creator Unclaimed Escrow claimable at `https://zerobox.fastmesh.dev/bank/claim/kajisho5__ffmpeg-skill`
- **Function**: Deterministic FFmpeg filtergraph, exact-Fraction aspect-ratio reframe (`16:9` -> `9:16` / `4:5` / `1:1` / `16:9` with `crop_center` or `pad_blur`), EBU R128 loudness normalization, burn-in subtitles, 3-rung adaptive HLS ABR ladder, and `ffprobe` recipe compiler.
- **Safety / Billing**: Strict regex path validation rejecting shell metacharacters, command substitution, flag injection, and `..` traversal; `$0` fail-closed on any invalid input.
