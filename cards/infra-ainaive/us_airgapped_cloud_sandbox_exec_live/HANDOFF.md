# US Air-Gapped Ephemeral Cloud Sandbox (`us_airgapped_cloud_sandbox_exec_live`)

- **Mother**: `infra-ainaive` | **Layer**: `L1_meta_routed` (`curated`) | **Scale**: `molecule`
- **Hand ID**: `h_us_airgap_sandbox_live_v1` | **Execution Class**: `offload_daytona`
- **Contract**: Spawns a disposable Daytona US sandbox with `networkBlockAll: true`, passes code via stdin base64 (never argv), captures bounded stdout/stderr + SHA-256 receipt, and unconditionally destroys the sandbox in `finally`.
- **Lineage**: Graduated `proven`/`fresh` (`4/4` non-founder Base x402 `$0.05` runs, `1,781.5 ms` median spawn+exec+destroy).
