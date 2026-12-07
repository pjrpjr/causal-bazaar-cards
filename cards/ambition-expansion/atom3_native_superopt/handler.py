"""Stateless Causal Hand: Atom-3 Air-Gapped Daytona C/Rust Native Superoptimizer (`offload_daytona`).

Never compiles untrusted native C/Rust code on RackNerd or local Mac. Every compilation
and differential benchmark executes inside a fresh air-gapped Daytona US container
(`networkBlockAll: true`, `autoStopInterval: 5`) and unconditionally destroys the container
in `finally`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request

ATOM_ID = "atom3_native_superopt"
MAX_SOURCE_BYTES = 24_576
MAX_STDOUT_CHARS = 16_000
MAX_STDERR_CHARS = 4_000
SNAPSHOT_C = "daytona-small"
SNAPSHOT_RUST = "omega-foundry-fullstack-v2"

_SECRET_RE = re.compile(
    r"(sk2_[A-Za-z0-9_\-]{8,}|gh[pou]_[A-Za-z0-9_]{12,}|dtn_[A-Za-z0-9_\-]{12,}|e2b_[A-Za-z0-9_\-]{12,})"
)


def redact_secrets(text: str, extra: tuple[str, ...] = ()) -> str:
    out = _SECRET_RE.sub("[REDACTED]", str(text or ""))
    for tok in extra:
        if tok and len(tok) >= 8:
            out = out.replace(tok, "[REDACTED]")
    return out


def build_superopt_script(
    *,
    lang: str,
    source_code: str,
    baseline_py: str = "",
    timeout_sec: int = 25,
) -> str:
    src_b64 = base64.b64encode(source_code.encode("utf-8")).decode("ascii")
    base_b64 = base64.b64encode(baseline_py.encode("utf-8")).decode("ascii") if baseline_py else ""
    t = max(2, min(int(timeout_sec), 35))
    pre = (
        'export PATH="/root/.cargo/bin:/root/.elan/bin:/opt/omega_venv/bin:$PATH"\n'
        'WORK=$(mktemp -d /tmp/atom3_so.XXXXXX)\n'
        'trap "rm -rf \\"$WORK\\"" EXIT\n'
        'cd "$WORK"\n'
    )
    if lang == "c":
        compile_cmd = (
            f'echo "{src_b64}" | base64 -d > kernel.c\n'
            f'timeout {t} gcc -O3 -Wall kernel.c -o kernel_bin -lm\n'
            'T0=$(python3 -c "import time; print(time.perf_counter())")\n'
            f'timeout {t} ./kernel_bin > native.out\n'
            'T1=$(python3 -c "import time; print(time.perf_counter())")\n'
        )
    elif lang == "rust":
        compile_cmd = (
            f'echo "{src_b64}" | base64 -d > kernel.rs\n'
            f'timeout {t} rustc -C opt-level=3 kernel.rs -o kernel_bin\n'
            'T0=$(python3 -c "import time; print(time.perf_counter())")\n'
            f'timeout {t} ./kernel_bin > native.out\n'
            'T1=$(python3 -c "import time; print(time.perf_counter())")\n'
        )
    else:
        raise ValueError(f"Unsupported native lang: {lang!r} (expected 'c' or 'rust')")

    bench_tail = (
        'python3 - "$T0" "$T1" <<\'PY\'\n'
        'import json, sys\n'
        'native_ms = round((float(sys.argv[2]) - float(sys.argv[1])) * 1000.0, 3)\n'
        'native_out = open("native.out", "r", encoding="utf-8", errors="replace").read()\n'
        'print(json.dumps({"native_ms": native_ms, "native_stdout": native_out[:8000]}))\n'
        'PY\n'
    )
    if base_b64:
        bench_tail = (
            f'echo "{base_b64}" | base64 -d > baseline.py\n'
            'B0=$(python3 -c "import time; print(time.perf_counter())")\n'
            f'timeout {t} python3 -I baseline.py > base.out\n'
            'B1=$(python3 -c "import time; print(time.perf_counter())")\n'
            'python3 - "$T0" "$T1" "$B0" "$B1" <<\'PY\'\n'
            'import json, sys\n'
            'native_ms = max(0.001, (float(sys.argv[2]) - float(sys.argv[1])) * 1000.0)\n'
            'base_ms = max(0.001, (float(sys.argv[4]) - float(sys.argv[3])) * 1000.0)\n'
            'n_out = open("native.out", "r", encoding="utf-8", errors="replace").read().strip()\n'
            'b_out = open("base.out", "r", encoding="utf-8", errors="replace").read().strip()\n'
            'print(json.dumps({"native_ms": round(native_ms, 3), "baseline_ms": round(base_ms, 3), '
            '"speedup_ratio": round(base_ms / native_ms, 3), "outputs_equivalent": n_out == b_out, '
            '"native_stdout": n_out[:4000], "baseline_stdout": b_out[:4000]}))\n'
            'PY\n'
        )
    return pre + compile_cmd + bench_tail


def _load_daytona_key(key_file: str | None = None) -> str:
    env_k = str(os.environ.get("DAYTONA_API_KEY") or "").strip()
    if env_k:
        return env_k
    for cand in (
        key_file,
        "/root/ainaive-work/bazaar-hand-runner/state/.daytona_api_key",
        "/root/ainaive-work/l4_forensic_hands/.daytona_api_key",
        str(Path.home() / ".causal-store-v2" / ".daytona_api_key"),
    ):
        if cand and os.path.isfile(cand):
            val = Path(cand).read_text(encoding="utf-8").strip()
            if val:
                return val
    raise RuntimeError("Daytona API key not configured on host")


def _daytona_http(api_key: str, method: str, path: str, payload: Mapping[str, Any] | None = None, timeout: int = 30) -> dict[str, Any]:
    data = json.dumps(dict(payload)).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        "https://app.daytona.io" + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "User-Agent": "CausalBazaar-Atom3Superopt/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262_144).decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "data": json.loads(raw) if raw.strip() else {}}
    except urllib.error.HTTPError as exc:
        raw = exc.read(65_536).decode("utf-8", errors="replace")
        return {"ok": False, "status": exc.code, "error": redact_secrets(raw[:600], (api_key,))}


def _default_spawn(api_key: str, snapshot: str) -> dict[str, Any]:
    t0 = time.monotonic()
    res = _daytona_http(
        api_key,
        "POST",
        "/api/sandbox",
        payload={
            "name": f"atom3-so-{int(time.time() * 1000) % 10_000_000}",
            "snapshot": snapshot,
            "target": "us",
            "autoStopInterval": 5,
            "networkBlockAll": True,
        },
        timeout=35,
    )
    if not res.get("ok"):
        raise RuntimeError(f"Daytona spawn failed ({res.get('status')}): {res.get('error')}")
    d = res.get("data") if isinstance(res.get("data"), dict) else {}
    sid = str(d.get("id") or "")
    if not sid:
        raise RuntimeError("Daytona spawn returned no sandbox id")
    if d.get("networkBlockAll") is not True:
        _default_delete(api_key, sid)
        raise RuntimeError("Air-gap invariant violated: networkBlockAll != True")
    return {"id": sid, "networkBlockAll": True, "spawn_ms": int((time.monotonic() - t0) * 1000)}


def _default_exec(api_key: str, sandbox_id: str, script: str, timeout_sec: int) -> dict[str, Any]:
    t0 = time.monotonic()
    for _ in range(10):
        st_r = _daytona_http(api_key, "GET", f"/api/sandbox/{sandbox_id}", timeout=15)
        if str((st_r.get("data") or {}).get("state") or "").lower() == "started":
            break
        time.sleep(1.0)
    ssh_r = _daytona_http(api_key, "POST", f"/api/sandbox/{sandbox_id}/ssh-access?expiresInMinutes=5", payload={}, timeout=20)
    if not ssh_r.get("ok"):
        raise RuntimeError(f"Daytona ssh-access failed: {ssh_r.get('error')}")
    info = ssh_r.get("data") if isinstance(ssh_r.get("data"), dict) else {}
    tok = str(info.get("token") or "").strip()
    ssh_cmd = str(info.get("sshCommand") or "").strip()
    args = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR",
    ]
    if ssh_cmd:
        parts = shlex.split(ssh_cmd)
        args.extend(parts[1:] if parts and parts[0] == "ssh" else parts)
    elif tok:
        args.append(f"{tok}@ssh.app.daytona.io")
    else:
        raise RuntimeError("Daytona ssh-access returned no token")
    args.append("bash -s")
    proc = subprocess.run(args, input=script, capture_output=True, text=True, timeout=timeout_sec + 20)
    return {
        "exit_code": int(proc.returncode),
        "stdout": redact_secrets((proc.stdout or "")[:MAX_STDOUT_CHARS], (api_key, tok)),
        "stderr": redact_secrets((proc.stderr or "")[:MAX_STDERR_CHARS], (api_key, tok)),
        "exec_ms": int((time.monotonic() - t0) * 1000),
    }


def _default_delete(api_key: str, sandbox_id: str) -> dict[str, Any]:
    t0 = time.monotonic()
    for _ in range(2):
        res = _daytona_http(api_key, "DELETE", f"/api/sandbox/{sandbox_id}", timeout=20)
        if res.get("ok") or res.get("status") == 404:
            return {"destroyed": True, "destroy_ms": int((time.monotonic() - t0) * 1000)}
        time.sleep(0.5)
    return {"destroyed": False, "destroy_ms": int((time.monotonic() - t0) * 1000)}


def run_native_superopt(
    *,
    lang: str,
    source_code: str,
    baseline_py: str = "",
    timeout_sec: int = 25,
    key_file: str | None = None,
    spawn_fn: Callable[[str], dict[str, Any]] | None = None,
    exec_fn: Callable[[str, str, int], dict[str, Any]] | None = None,
    delete_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    clean_lang = str(lang or "").strip().lower()
    if clean_lang not in ("c", "rust"):
        raise ValueError("lang must be 'c' or 'rust'")
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be non-empty")
    if len(source_code.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"source_code exceeds {MAX_SOURCE_BYTES} bytes")
    if baseline_py and len(baseline_py.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"baseline_py exceeds {MAX_SOURCE_BYTES} bytes")

    snapshot = SNAPSHOT_C if clean_lang == "c" else SNAPSHOT_RUST
    script = build_superopt_script(lang=clean_lang, source_code=source_code, baseline_py=baseline_py, timeout_sec=timeout_sec)
    api_key = "" if (spawn_fn and exec_fn and delete_fn) else _load_daytona_key(key_file)
    do_spawn = spawn_fn or (lambda s: _default_spawn(api_key, s))
    do_exec = exec_fn or (lambda sid, sc, t: _default_exec(api_key, sid, sc, t))
    do_delete = delete_fn or (lambda sid: _default_delete(api_key, sid))

    spawned = do_spawn(snapshot)
    sid = str(spawned["id"])
    if spawned.get("networkBlockAll") is not True:
        do_delete(sid)
        raise RuntimeError("Air-gap invariant failed: networkBlockAll != True")

    destroy_info = {"destroyed": False, "destroy_ms": 0}
    try:
        ex = do_exec(sid, script, int(timeout_sec))
    finally:
        destroy_info = do_delete(sid)

    bench: dict[str, Any] = {}
    for line in reversed((ex.get("stdout") or "").splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                bench = json.loads(line)
                break
            except Exception:
                pass

    out: dict[str, Any] = {
        "ok": int(ex.get("exit_code", -1)) == 0,
        "atom_id": ATOM_ID,
        "action": f"compile_and_bench_{clean_lang}",
        "lang": clean_lang,
        "snapshot": snapshot,
        "airgapped_network_blocked": True,
        "ephemeral_destroyed": bool(destroy_info.get("destroyed", False)),
        "exit_code": int(ex.get("exit_code", -1)),
        "bench": bench,
        "speedup_ratio": bench.get("speedup_ratio"),
        "outputs_equivalent": bench.get("outputs_equivalent"),
        "stdout": ex.get("stdout", ""),
        "stderr": ex.get("stderr", ""),
        "timings_ms": {
            "spawn_ms": int(spawned.get("spawn_ms") or 0),
            "exec_ms": int(ex.get("exec_ms") or 0),
            "destroy_ms": int(destroy_info.get("destroy_ms") or 0),
        },
    }
    canon = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    out["result_sha256"] = hashlib.sha256(canon).hexdigest()
    return out


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    action = str(req.get("action") or req.get("op") or "capabilities").strip().lower()
    if action in ("capabilities", "info"):
        body: dict[str, Any] = {
            "ok": True,
            "atom_id": ATOM_ID,
            "action": "capabilities",
            "execution_class": "offload_daytona",
            "supported_actions": ["capabilities", "compile_and_bench_c", "compile_and_bench_rust"],
            "snapshots": {"c": SNAPSHOT_C, "rust": SNAPSHOT_RUST},
            "airgapped_network_blocked": True,
            "daytona_key_present": bool((ctx or {}).get("daytona_key_file") or os.environ.get("DAYTONA_API_KEY")),
        }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        body["result_sha256"] = hashlib.sha256(canon).hexdigest()
        return body

    lang = "c" if action == "compile_and_bench_c" else ("rust" if action == "compile_and_bench_rust" else str(req.get("lang") or ""))
    source = str(req.get("source_code") or req.get("c_source") or req.get("rust_source") or "")
    baseline = str(req.get("baseline_py") or "")
    try:
        return run_native_superopt(
            lang=lang,
            source_code=source,
            baseline_py=baseline,
            timeout_sec=int(req.get("timeout_sec", 25)),
            key_file=str((ctx or {}).get("daytona_key_file") or "") or None,
        )
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "VALIDATION_ERROR", "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "SUPEROPT_OFFLOAD_FAILED", "detail": redact_secrets(str(exc)[:300])}
