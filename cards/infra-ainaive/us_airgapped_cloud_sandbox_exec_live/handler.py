"""Stateless Causal Hand: Air-Gapped Ephemeral Daytona US Sandbox Executor (Run-and-Burn)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping

MAX_CODE_BYTES = 16_384
MAX_STDOUT_CHARS = 16_000
MAX_STDERR_CHARS = 4_000
MIN_TIMEOUT_SEC = 1
MAX_TIMEOUT_SEC = 25

ALLOWED_RUNTIMES = frozenset({"python3", "bash", "c", "rust", "z3", "lean4"})
ALLOWED_PROFILES = {
    "lite": {"snapshot": "daytona-small", "vcpu": 1, "ram_gb": 1},
    "foundry": {"snapshot": "omega-foundry-fullstack-v2", "vcpu": 4, "ram_gb": 8},
}
FOUNDRY_ONLY_RUNTIMES = frozenset({"rust", "z3", "lean4"})
_ALLOWED_KEYS = frozenset(
    {
        "runtime",
        "code",
        "profile",
        "timeout_sec",
        "_max_price_micros",
        "_run_id",
        "_trace_id",
        "_idem_key",
        "_card_id",
        "_hand_id",
        "_buyer_id",
        "_caller_id",
    }
)
_SECRET_RE = re.compile(
    r"(sk2_[A-Za-z0-9_\-]{8,}|gh[pou]_[A-Za-z0-9_]{12,}|dtn_[A-Za-z0-9_\-]{12,}|"
    r"e2b_[A-Za-z0-9_\-]{12,}|jina_[A-Za-z0-9_\-]{12,}|fc-[A-Za-z0-9_\-]{12,})"
)


def redact_secrets(text: str, extra_tokens: tuple[str, ...] = ()) -> str:
    out = _SECRET_RE.sub("[REDACTED]", str(text or ""))
    for tok in extra_tokens:
        if tok and len(tok) >= 8:
            out = out.replace(tok, "[REDACTED]")
    return out


def validate_exec_request(*, runtime: str, code: str, profile: str = "auto", timeout_sec: int = 15) -> dict[str, Any]:
    rt = str(runtime or "python3").strip().lower()
    if rt not in ALLOWED_RUNTIMES:
        raise ValueError(f"Unsupported runtime {rt!r}; allowed: {sorted(ALLOWED_RUNTIMES)}")
    if not isinstance(code, str) or not code.strip():
        raise ValueError("code must be a non-empty UTF-8 string")
    raw_bytes = code.encode("utf-8")
    if len(raw_bytes) > MAX_CODE_BYTES:
        raise ValueError(f"code exceeds {MAX_CODE_BYTES} byte limit")

    prof = str(profile or "auto").strip().lower()
    if prof == "auto":
        prof = "foundry" if rt in FOUNDRY_ONLY_RUNTIMES else "lite"
    if prof not in ALLOWED_PROFILES:
        raise ValueError(f"Unsupported profile {prof!r}")
    if rt in FOUNDRY_ONLY_RUNTIMES and prof != "foundry":
        raise ValueError(f"Runtime {rt!r} requires profile='foundry'")
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or not (MIN_TIMEOUT_SEC <= timeout_sec <= MAX_TIMEOUT_SEC):
        raise ValueError(f"timeout_sec must be integer {MIN_TIMEOUT_SEC}..{MAX_TIMEOUT_SEC}")

    return {
        "runtime": rt,
        "code": code,
        "code_bytes": len(raw_bytes),
        "code_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "profile": prof,
        "snapshot": ALLOWED_PROFILES[prof]["snapshot"],
        "vcpu": ALLOWED_PROFILES[prof]["vcpu"],
        "ram_gb": ALLOWED_PROFILES[prof]["ram_gb"],
        "timeout_sec": timeout_sec,
    }


def build_sandbox_runner_script(runtime: str, code: str, timeout_sec: int) -> str:
    code_b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
    t = int(timeout_sec)
    preamble = (
        'export PATH="/root/.elan/bin:/root/.cargo/bin:/root/.wasmtime/bin:/opt/omega_venv/bin:$PATH"\n'
        'WORK=$(mktemp -d /tmp/ainaive_sb.XXXXXX)\n'
        'trap "rm -rf \\"$WORK\\"" EXIT\n'
        'cd "$WORK"\n'
    )
    if runtime == "python3":
        return preamble + f'echo "{code_b64}" | base64 -d > main.py\ntimeout {t} python3 -I main.py\n'
    if runtime == "bash":
        return preamble + f'echo "{code_b64}" | base64 -d > main.sh\ntimeout {t} bash main.sh\n'
    if runtime == "z3":
        return preamble + f'echo "{code_b64}" | base64 -d > main.py\nPY=$([ -x /opt/omega_venv/bin/python ] && echo /opt/omega_venv/bin/python || echo python3)\ntimeout {t} "$PY" main.py\n'
    if runtime == "c":
        return preamble + f'echo "{code_b64}" | base64 -d > main.c\ntimeout {t} gcc -O2 -Wall main.c -o main_bin -lm && timeout {t} ./main_bin\n'
    if runtime == "rust":
        return preamble + f'echo "{code_b64}" | base64 -d > main.rs\ntimeout {t} rustc -O main.rs -o main_bin && timeout {t} ./main_bin\n'
    if runtime == "lean4":
        return preamble + f'echo "{code_b64}" | base64 -d > Main.lean\ntimeout {t} lean Main.lean\n'
    raise ValueError(f"Unsupported runtime: {runtime}")


def _load_daytona_key(key_file: str | None = None) -> str:
    env_k = str(os.environ.get("DAYTONA_API_KEY") or "").strip()
    if env_k:
        return env_k
    for cand in (
        key_file,
        "/root/ainaive-work/bazaar-hand-runner/.daytona_api_key",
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
            "User-Agent": "CausalBazaar-AirgapSandbox/1.1",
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
            "name": f"cb-airgap-{int(time.time() * 1000) % 10_000_000}",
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
    ssh_info = ssh_r.get("data") if isinstance(ssh_r.get("data"), dict) else {}
    tok = str(ssh_info.get("token") or "").strip()
    ssh_cmd = str(ssh_info.get("sshCommand") or "").strip()
    ssh_args = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "LogLevel=ERROR",
    ]
    if ssh_cmd:
        parts = shlex.split(ssh_cmd)
        ssh_args.extend(parts[1:] if parts and parts[0] == "ssh" else parts)
    elif tok:
        ssh_args.append(f"{tok}@ssh.app.daytona.io")
    else:
        raise RuntimeError("Daytona ssh-access returned no token")
    ssh_args.append("bash -s")
    proc = subprocess.run(ssh_args, input=script, capture_output=True, text=True, timeout=timeout_sec + 15)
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


def execute_airgapped_sandbox(
    *,
    runtime: str = "python3",
    code: str = "",
    profile: str = "auto",
    timeout_sec: int = 15,
    key_file: str | None = None,
    spawn_fn: Callable[[str], dict[str, Any]] | None = None,
    exec_fn: Callable[[str, str, int], dict[str, Any]] | None = None,
    delete_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    req = validate_exec_request(runtime=runtime, code=code, profile=profile, timeout_sec=timeout_sec)
    script = build_sandbox_runner_script(req["runtime"], req["code"], req["timeout_sec"])
    api_key = "" if (spawn_fn and exec_fn and delete_fn) else _load_daytona_key(key_file)
    do_spawn = spawn_fn or (lambda snap: _default_spawn(api_key, snap))
    do_exec = exec_fn or (lambda sid, sc, t: _default_exec(api_key, sid, sc, t))
    do_delete = delete_fn or (lambda sid: _default_delete(api_key, sid))

    t_total = time.monotonic()
    spawned = do_spawn(req["snapshot"])
    sid = str(spawned["id"])
    if spawned.get("networkBlockAll") is not True:
        do_delete(sid)
        raise RuntimeError("Air-gap invariant failed: networkBlockAll != True")

    destroy_info: dict[str, Any] = {"destroyed": False, "destroy_ms": 0}
    try:
        exec_res = do_exec(sid, script, req["timeout_sec"])
    finally:
        destroy_info = do_delete(sid)

    stdout = redact_secrets(str(exec_res.get("stdout") or "")[:MAX_STDOUT_CHARS])
    stderr = redact_secrets(str(exec_res.get("stderr") or "")[:MAX_STDERR_CHARS])
    exit_code = int(exec_res.get("exit_code", -1))
    receipt: dict[str, Any] = {
        "schema_version": "us_airgapped_sandbox_exec.v1",
        "ok": exit_code == 0,
        "runtime": req["runtime"],
        "profile": req["profile"],
        "snapshot": req["snapshot"],
        "resources": {"vcpu": req["vcpu"], "ram_gb": req["ram_gb"], "region": "us"},
        "airgapped_network_blocked": True,
        "ephemeral_destroyed": bool(destroy_info.get("destroyed", False)),
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "code_bytes": req["code_bytes"],
        "code_sha256": req["code_sha256"],
        "output_sha256": hashlib.sha256((stdout + "\n---\n" + stderr).encode("utf-8")).hexdigest(),
        "timings_ms": {
            "spawn_ms": int(spawned.get("spawn_ms") or 0),
            "exec_ms": int(exec_res.get("exec_ms") or 0),
            "destroy_ms": int(destroy_info.get("destroy_ms") or 0),
            "total_ms": int((time.monotonic() - t_total) * 1000),
        },
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return receipt


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {})
    unknown = [k for k in req.keys() if k not in _ALLOWED_KEYS]
    if unknown:
        return {"ok": False, "outcome": "fail", "error": "UNKNOWN_INPUT_KEYS", "detail": f"Unsupported keys: {unknown}"}
    key_file = (ctx or {}).get("daytona_key_file")
    try:
        out = execute_airgapped_sandbox(
            runtime=str(req.get("runtime") or "python3"),
            code=str(req.get("code") or ""),
            profile=str(req.get("profile") or "auto"),
            timeout_sec=int(req.get("timeout_sec", 15)),
            key_file=str(key_file) if key_file else None,
        )
        out["transport"] = "bazaar_hand_runner_to_daytona_us_airgap"
        return out
    except ValueError as exc:
        return {"ok": False, "outcome": "fail", "error": "VALIDATION_REJECTED", "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "SANDBOX_EXEC_FAILED", "detail": redact_secrets(str(exc)[:300])}
