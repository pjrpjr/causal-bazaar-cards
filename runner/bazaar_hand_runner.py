#!/usr/bin/env python3
"""Zero-Idle-RAM Serverless Multi-Card Runner (`bazaar-hand-runner`).

SPEC-004 Production Infrastructure:
  - Hosts 1,000-5,000+ stateless `Causal Hand` capabilities in a single <200 MB systemd service.
  - Boots directly from `cards_manifest.json` in <150 ms WITHOUT importing any card modules
    (`0.0 MB` idle RAM per card).
  - Executes `stateless_inline` cards via isolated ephemeral Python subprocesses (`worker_shim.py`)
    with hard wall-clock timeouts & Linux `RLIMIT_AS` (OS reclaims 100% of worker RAM upon exit).
  - Routes `offload_daytona` / `offload_codespace` cards with host key context for run-and-burn offload.
  - Provides SQLite WAL `ArchiveCache` (verified-only caching, anti-fake-200 required-key enforcement).
  - Supports pure-stdlib `systemd` `READY=1` (`NOTIFY_SOCKET`) for race-free `<1.5s` restart recovery
    and zero-downtime `POST /reload` hot-swaps.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import resource
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

SERVICE_NAME = "bazaar-hand-runner"
SERVICE_VERSION = "1.0.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18890
DEFAULT_MAX_CONCURRENCY = 8
MAX_REQUEST_BYTES = 512 * 1024
MAX_WORKER_STDOUT_BYTES = 2 * 1024 * 1024
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

RUNNER_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = RUNNER_DIR.parent
WORKER_SHIM_PATH = RUNNER_DIR / "worker_shim.py"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sd_notify(state: str) -> bool:
    """Pure-stdlib systemd sd_notify over Unix datagram NOTIFY_SOCKET."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(addr)
            sock.sendall(state.encode("utf-8"))
        return True
    except Exception:
        return False


def read_process_rss_mb() -> float:
    """Return current resident set size (MiB) using Linux /proc/self/status or getrusage."""
    proc_status = Path("/proc/self/status")
    if proc_status.is_file():
        try:
            for line in proc_status.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(int(parts[1]) / 1024.0, 2)
        except Exception:
            pass
    usage = resource.getrusage(resource.RUSAGE_SELF)
    if sys.platform == "darwin":
        return round(usage.ru_maxrss / (1024.0 * 1024.0), 2)
    return round(usage.ru_maxrss / 1024.0, 2)


def read_cgroup_memory_mb() -> float | None:
    """Return Linux cgroup v2 memory.current in MiB if running under systemd."""
    try:
        cg_text = Path("/proc/self/cgroup").read_text(encoding="utf-8")
        for line in cg_text.splitlines():
            if line.startswith("0::"):
                rel = line.split("::", 1)[1].lstrip("/")
                mem_file = Path("/sys/fs/cgroup") / rel / "memory.current"
                if mem_file.is_file():
                    return round(int(mem_file.read_text(encoding="utf-8").strip()) / (1024.0 * 1024.0), 2)
    except Exception:
        pass
    return None


def ensure_auth_token(token_path: Path) -> str:
    token_path.parent.mkdir(parents=True, exist_ok=True)
    if token_path.is_file():
        mode = token_path.stat().st_mode & 0o777
        if mode & 0o077:
            os.chmod(token_path, 0o600)
        tok = token_path.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = "bhr_" + secrets.token_hex(24)
    fd = os.open(str(token_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (tok + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return tok


class CardRecord:
    """Compact __slots__ metadata entry (~600 bytes/card -> <3 MB for 5,000 cards)."""

    __slots__ = (
        "card_id",
        "mother",
        "hand_id",
        "title",
        "version",
        "layer",
        "tier",
        "parent_meta",
        "scale",
        "path",
        "entrypoint",
        "execution_class",
        "timeout_sec",
        "max_memory_mb",
        "price_micros",
        "archive_cache_ttl_sec",
        "external_egress",
        "used_cards",
        "owner_session_id",
        "required_output_keys",
        "outputs_spec",
        "handler_sha256",
    )

    def __init__(self, raw: dict[str, Any]) -> None:
        self.card_id = str(raw["card_id"])
        self.mother = str(raw.get("mother") or "")
        self.hand_id = str(raw.get("hand_id") or "")
        self.title = str(raw.get("title") or "")
        self.version = str(raw.get("version") or "1.0.0")
        self.layer = str(raw.get("layer") or "L1_meta_routed")
        self.tier = str(raw.get("tier") or "curated")
        self.parent_meta = str(raw.get("parent_meta") or "")
        self.scale = str(raw.get("scale") or "molecule")
        self.path = str(raw["path"])
        self.entrypoint = str(raw.get("entrypoint") or "handler.py:handle")
        self.execution_class = str(raw.get("execution_class") or "stateless_inline")
        self.timeout_sec = max(1, min(int(raw.get("timeout_sec") or 15), 120))
        self.max_memory_mb = max(16, min(int(raw.get("max_memory_mb") or 64), 192))
        self.price_micros = max(0, int(raw.get("price_micros") or 0))
        self.archive_cache_ttl_sec = max(0, int(raw.get("archive_cache_ttl_sec") or 0))
        self.external_egress = bool(raw.get("external_egress", False))
        self.used_cards = tuple(str(x) for x in (raw.get("used_cards") or []))
        self.owner_session_id = str(raw.get("owner_session_id") or "")
        self.required_output_keys = tuple(str(x) for x in (raw.get("required_output_keys") or []))
        self.outputs_spec = str(raw.get("outputs_spec") or "")
        self.handler_sha256 = str(raw.get("handler_sha256") or "")

    def to_summary(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "mother": self.mother,
            "hand_id": self.hand_id,
            "title": self.title,
            "version": self.version,
            "layer": self.layer,
            "tier": self.tier,
            "parent_meta": self.parent_meta,
            "scale": self.scale,
            "execution_class": self.execution_class,
            "timeout_sec": self.timeout_sec,
            "max_memory_mb": self.max_memory_mb,
            "price_micros": self.price_micros,
            "archive_cache_ttl_sec": self.archive_cache_ttl_sec,
            "used_cards": list(self.used_cards),
            "owner_session_id": self.owner_session_id,
            "required_output_keys": list(self.required_output_keys),
            "outputs_spec": self.outputs_spec,
            "handler_sha256": self.handler_sha256,
        }


class ArchiveCache:
    """Lightweight SQLite WAL verified-output cache (`ArchiveCache` 100%/10% substrate)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_cache (
                cache_key TEXT PRIMARY KEY,
                card_id TEXT NOT NULL,
                handler_sha256 TEXT NOT NULL,
                expires_at REAL NOT NULL,
                payload_json TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    @staticmethod
    def make_key(card_id: str, handler_sha256: str, inputs: dict[str, Any]) -> str:
        clean = {k: v for k, v in inputs.items() if not k.startswith("_")}
        canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(f"{card_id}|{handler_sha256}|{canonical}".encode("utf-8")).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at, payload_json FROM archive_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            expires_at, payload_json = float(row[0]), str(row[1])
            if expires_at < now:
                self._conn.execute("DELETE FROM archive_cache WHERE cache_key = ?", (key,))
                self._conn.commit()
                return None
            self._conn.execute("UPDATE archive_cache SET hits = hits + 1 WHERE cache_key = ?", (key,))
            self._conn.commit()
        return json.loads(payload_json)

    def put(self, key: str, card_id: str, handler_sha256: str, ttl_sec: int, result: dict[str, Any]) -> None:
        if ttl_sec <= 0:
            return
        now = time.time()
        payload = json.dumps(result, ensure_ascii=False)
        if len(payload.encode("utf-8")) > 262_144:
            return
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO archive_cache
                    (cache_key, card_id, handler_sha256, expires_at, payload_json, hits, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (key, card_id, handler_sha256, now + ttl_sec, payload, now),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class HandRunnerEngine:
    """Manages manifest index, zero-idle-RAM isolated invocation, ArchiveCache & offload context."""

    def __init__(
        self,
        *,
        repo_root: Path,
        manifest_path: Path | None = None,
        state_dir: Path | None = None,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        python_bin: str = sys.executable,
    ) -> None:
        self.t_init = time.monotonic()
        self.repo_root = repo_root.expanduser().resolve()
        self.manifest_path = (manifest_path or (self.repo_root / "cards_manifest.json")).expanduser().resolve()
        self.state_dir = (state_dir or (self.repo_root / ".runner_state")).expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.python_bin = python_bin
        self.max_concurrency = max(1, int(max_concurrency))
        self._sem = threading.BoundedSemaphore(self.max_concurrency)
        self._index_lock = threading.RLock()

        self._cards_by_id: dict[str, CardRecord] = {}
        self._cards_by_hand: dict[str, str] = {}
        self._counts_by_layer: dict[str, int] = {}
        self._counts_by_tier: dict[str, int] = {}
        self._counts_by_exec: dict[str, int] = {}
        self._manifest_sha256 = ""
        self._manifest_load_ms = 0.0
        self._loaded_at_utc = ""
        self._reload_count = 0

        self._stats_lock = threading.Lock()
        self._invocations_total = 0
        self._invocations_ok = 0
        self._invocations_failed = 0
        self._cache_hits = 0
        self._active_workers = 0

        self.cache = ArchiveCache(self.state_dir / "archive_cache.sqlite3")
        self.load_manifest()
        self.boot_ms = round((time.monotonic() - self.t_init) * 1000.0, 2)

    def _detect_offload_rails(self) -> dict[str, Any]:
        daytona_candidates = (
            os.environ.get("DAYTONA_API_KEY_FILE"),
            str(self.state_dir / ".daytona_api_key"),
            "/root/ainaive-work/bazaar-hand-runner/.daytona_api_key",
            "/root/ainaive-work/l4_forensic_hands/.daytona_api_key",
        )
        daytona_key_file = next((p for p in daytona_candidates if p and os.path.isfile(p)), "")
        codespace_key = "/root/.ssh/codespaces.auto" if os.path.isfile("/root/.ssh/codespaces.auto") else ""
        return {
            "daytona_armed": bool(daytona_key_file or os.environ.get("DAYTONA_API_KEY")),
            "daytona_key_file": daytona_key_file,
            "codespace_armed": bool(codespace_key),
            "codespace_key_file": codespace_key,
        }

    def load_manifest(self) -> dict[str, Any]:
        t0 = time.monotonic()
        if not self.manifest_path.is_file():
            raise FileNotFoundError(f"Manifest not found: {self.manifest_path}")
        raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        raw_cards = raw.get("cards") if isinstance(raw.get("cards"), list) else []

        new_by_id: dict[str, CardRecord] = {}
        new_by_hand: dict[str, str] = {}
        layer_counts: dict[str, int] = {"L0_leaf": 0, "L1_meta_routed": 0, "L2_sovereign_organism": 0}
        tier_counts: dict[str, int] = {"curated": 0, "lab": 0}
        exec_counts: dict[str, int] = {"stateless_inline": 0, "offload_daytona": 0, "offload_codespace": 0}

        for row in raw_cards:
            if not isinstance(row, dict) or not row.get("card_id"):
                continue
            rec = CardRecord(row)
            new_by_id[rec.card_id] = rec
            if rec.hand_id:
                new_by_hand[rec.hand_id] = rec.card_id
            layer_counts[rec.layer] = layer_counts.get(rec.layer, 0) + 1
            tier_counts[rec.tier] = tier_counts.get(rec.tier, 0) + 1
            exec_counts[rec.execution_class] = exec_counts.get(rec.execution_class, 0) + 1

        load_ms = round((time.monotonic() - t0) * 1000.0, 2)
        with self._index_lock:
            self._cards_by_id = new_by_id
            self._cards_by_hand = new_by_hand
            self._counts_by_layer = layer_counts
            self._counts_by_tier = tier_counts
            self._counts_by_exec = exec_counts
            self._manifest_sha256 = str(raw.get("manifest_sha256") or "")
            self._manifest_load_ms = load_ms
            self._loaded_at_utc = utc_now_iso()
            self._reload_count += 1

        return {
            "ok": True,
            "cards_total": len(new_by_id),
            "manifest_load_ms": load_ms,
            "manifest_sha256": self._manifest_sha256,
            "reload_count": self._reload_count,
        }

    def health(self) -> dict[str, Any]:
        with self._index_lock:
            cards_total = len(self._cards_by_id)
            layers = dict(self._counts_by_layer)
            tiers = dict(self._counts_by_tier)
            execs = dict(self._counts_by_exec)
            msha = self._manifest_sha256
            load_ms = self._manifest_load_ms
            loaded_at = self._loaded_at_utc
            reloads = self._reload_count
        with self._stats_lock:
            stats = {
                "invocations_total": self._invocations_total,
                "invocations_ok": self._invocations_ok,
                "invocations_failed": self._invocations_failed,
                "cache_hits": self._cache_hits,
                "active_workers": self._active_workers,
            }
        rails = self._detect_offload_rails()
        return {
            "ok": True,
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "spec_ref": "SPEC-004",
            "cards_total": cards_total,
            "idle_card_ram_mb": 0.0,
            "loaded_card_modules_in_parent": 0,
            "counts_by_layer": layers,
            "counts_by_tier": tiers,
            "counts_by_execution_class": execs,
            "manifest_sha256": msha,
            "manifest_load_ms": load_ms,
            "boot_ms": self.boot_ms,
            "loaded_at_utc": loaded_at,
            "reload_count": reloads,
            "rss_mb": read_process_rss_mb(),
            "cgroup_memory_mb": read_cgroup_memory_mb(),
            "uptime_sec": round(time.monotonic() - self.t_init, 2),
            "max_concurrency": self.max_concurrency,
            "offload_rails": {
                "daytona_armed": rails["daytona_armed"],
                "codespace_armed": rails["codespace_armed"],
            },
            "stats": stats,
        }

    def list_catalog(
        self,
        *,
        layer: str = "",
        tier: str = "",
        mother: str = "",
        q: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        q_low = q.strip().lower()
        with self._index_lock:
            records = list(self._cards_by_id.values())
        items: list[dict[str, Any]] = []
        for rec in records:
            if layer and rec.layer != layer:
                continue
            if tier and rec.tier != tier:
                continue
            if mother and rec.mother != mother:
                continue
            if q_low and q_low not in rec.card_id.lower() and q_low not in rec.title.lower():
                continue
            items.append(rec.to_summary())
            if len(items) >= max(1, min(limit, 5000)):
                break
        return {"ok": True, "total_matched": len(items), "cards": items}

    def get_card(self, identifier: str) -> CardRecord | None:
        with self._index_lock:
            rec = self._cards_by_id.get(identifier)
            if rec is not None:
                return rec
            cid = self._cards_by_hand.get(identifier)
            return self._cards_by_id.get(cid) if cid else None

    def invoke(
        self,
        identifier: str,
        inputs: dict[str, Any] | None = None,
        *,
        bypass_cache: bool = False,
        run_id: str = "",
    ) -> tuple[int, dict[str, Any]]:
        t0 = time.monotonic()
        rec = self.get_card(identifier)
        if rec is None:
            return 404, {"ok": False, "error": "CARD_NOT_FOUND", "identifier": identifier, "billable": False}

        req_inputs = dict(inputs or {})
        cache_key = ""
        if rec.archive_cache_ttl_sec > 0 and not bypass_cache:
            cache_key = ArchiveCache.make_key(rec.card_id, rec.handler_sha256, req_inputs)
            cached = self.cache.get(cache_key)
            if cached is not None:
                with self._stats_lock:
                    self._invocations_total += 1
                    self._invocations_ok += 1
                    self._cache_hits += 1
                return 200, {
                    "ok": True,
                    "card_id": rec.card_id,
                    "hand_id": rec.hand_id,
                    "layer": rec.layer,
                    "execution_class": rec.execution_class,
                    "cache_hit": True,
                    "billable": True,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "worker_rss_peak_kb": 0,
                    "result": cached,
                }

        card_dir = (self.repo_root / rec.path).resolve()
        if not str(card_dir).startswith(str(self.repo_root)) or not card_dir.is_dir():
            return 500, {"ok": False, "error": "CARD_DIR_INVALID", "card_id": rec.card_id, "billable": False}

        rails = self._detect_offload_rails()
        worker_payload = {
            "card_dir": str(card_dir),
            "entrypoint": rec.entrypoint,
            "inputs": req_inputs,
            "max_memory_mb": rec.max_memory_mb,
            "ctx": {
                "card_id": rec.card_id,
                "hand_id": rec.hand_id,
                "execution_class": rec.execution_class,
                "timeout_sec": rec.timeout_sec,
                "run_id": run_id or f"run_{int(time.time() * 1000)}",
                "daytona_key_file": rails["daytona_key_file"] if rec.execution_class == "offload_daytona" else "",
                "codespace_key_file": rails["codespace_key_file"] if rec.execution_class == "offload_codespace" else "",
            },
        }

        if not self._sem.acquire(timeout=10.0):
            return 503, {"ok": False, "error": "RUNNER_BUSY", "card_id": rec.card_id, "billable": False}

        with self._stats_lock:
            self._invocations_total += 1
            self._active_workers += 1

        try:
            proc = subprocess.Popen(
                [self.python_bin, "-I", str(WORKER_SHIM_PATH)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                env={
                    "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                    "HOME": os.environ.get("HOME", "/tmp"),
                    "NO_PROXY": "localhost,127.0.0.1,::1,.local",
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
            )
            try:
                stdout_b, stderr_b = proc.communicate(
                    input=json.dumps(worker_payload, ensure_ascii=False).encode("utf-8"),
                    timeout=rec.timeout_sec,
                )
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    proc.kill()
                proc.communicate()
                with self._stats_lock:
                    self._invocations_failed += 1
                return 504, {
                    "ok": False,
                    "card_id": rec.card_id,
                    "hand_id": rec.hand_id,
                    "error": "EXECUTION_TIMEOUT",
                    "timeout_sec": rec.timeout_sec,
                    "billable": False,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                }

            if len(stdout_b) > MAX_WORKER_STDOUT_BYTES:
                with self._stats_lock:
                    self._invocations_failed += 1
                return 502, {
                    "ok": False,
                    "card_id": rec.card_id,
                    "error": "WORKER_OUTPUT_TOO_LARGE",
                    "billable": False,
                }

            try:
                worker_env = json.loads(stdout_b.decode("utf-8", errors="replace"))
            except Exception:
                with self._stats_lock:
                    self._invocations_failed += 1
                return 502, {
                    "ok": False,
                    "card_id": rec.card_id,
                    "error": "INVALID_WORKER_JSON",
                    "stderr_tail": stderr_b.decode("utf-8", errors="replace")[-300:],
                    "billable": False,
                }

            if not worker_env.get("ok"):
                with self._stats_lock:
                    self._invocations_failed += 1
                return 500, {
                    "ok": False,
                    "card_id": rec.card_id,
                    "hand_id": rec.hand_id,
                    "error": worker_env.get("error", "WORKER_ERROR"),
                    "detail": worker_env.get("detail", ""),
                    "billable": False,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "worker_rss_peak_kb": int(worker_env.get("worker_rss_peak_kb") or 0),
                }

            result = worker_env.get("result")
            if not isinstance(result, dict):
                with self._stats_lock:
                    self._invocations_failed += 1
                return 502, {"ok": False, "card_id": rec.card_id, "error": "NON_OBJECT_RESULT", "billable": False}

            # Verified-only billing + anti-fake-200 required_output_keys check
            result_ok = bool(result.get("ok", False))
            missing_keys = [k for k in rec.required_output_keys if k not in result]
            verified = result_ok and not missing_keys

            if verified and cache_key and rec.archive_cache_ttl_sec > 0:
                self.cache.put(cache_key, rec.card_id, rec.handler_sha256, rec.archive_cache_ttl_sec, result)

            with self._stats_lock:
                if verified:
                    self._invocations_ok += 1
                else:
                    self._invocations_failed += 1

            return 200, {
                "ok": verified,
                "card_id": rec.card_id,
                "hand_id": rec.hand_id,
                "layer": rec.layer,
                "execution_class": rec.execution_class,
                "cache_hit": False,
                "billable": verified,
                "missing_output_keys": missing_keys,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "worker_rss_peak_kb": int(worker_env.get("worker_rss_peak_kb") or 0),
                "result": result,
            }
        finally:
            with self._stats_lock:
                self._active_workers -= 1
            self._sem.release()

    def close(self) -> None:
        self.cache.close()


class _RunnerHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], engine: HandRunnerEngine, auth_token: str) -> None:
        self.engine = engine
        self.auth_token = auth_token
        super().__init__(server_address, _RunnerRequestHandler)


class _RunnerRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        body: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _is_authorized(self) -> bool:
        expected = self.server.auth_token  # type: ignore[attr-defined]
        hdr = str(self.headers.get("Authorization") or "")
        if not hdr.startswith("Bearer "):
            return False
        got = hdr[7:].strip()
        return hmac.compare_digest(got, expected)

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json(400, {"ok": False, "error": "INVALID_CONTENT_LENGTH"})
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self._send_json(413, {"ok": False, "error": "PAYLOAD_TOO_LARGE"})
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "INVALID_JSON"})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"ok": False, "error": "JSON_OBJECT_REQUIRED"})
            return None
        return data

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query)
        engine: HandRunnerEngine = self.server.engine  # type: ignore[attr-defined]

        if path in ("/health", "/ready"):
            self._send_json(200, engine.health())
            return
        if path == "/catalog":
            self._send_json(
                200,
                engine.list_catalog(
                    layer=(qs.get("layer") or [""])[0],
                    tier=(qs.get("tier") or [""])[0],
                    mother=(qs.get("mother") or [""])[0],
                    q=(qs.get("q") or [""])[0],
                    limit=int((qs.get("limit") or ["200"])[0]),
                ),
            )
            return
        if path.startswith("/cards/"):
            cid = urllib.parse.unquote(path[len("/cards/") :])
            rec = engine.get_card(cid)
            if rec is None:
                self._send_json(404, {"ok": False, "error": "CARD_NOT_FOUND"})
                return
            self._send_json(200, {"ok": True, "card": rec.to_summary()})
            return
        self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    def do_POST(self) -> None:
        if not self._is_authorized():
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/")
        engine: HandRunnerEngine = self.server.engine  # type: ignore[attr-defined]
        body = self._read_json_body()
        if body is None:
            return

        if path == "/reload":
            git_res: dict[str, Any] | None = None
            if bool(body.get("git_pull", False)):
                proc = subprocess.run(
                    ["git", "-C", str(engine.repo_root), "pull", "--ff-only"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                git_res = {"rc": proc.returncode, "stdout": proc.stdout.strip()[:300], "stderr": proc.stderr.strip()[:300]}
                if proc.returncode != 0:
                    self._send_json(500, {"ok": False, "error": "GIT_PULL_FAILED", "git": git_res})
                    return
            try:
                reloaded = engine.load_manifest()
                if git_res is not None:
                    reloaded["git"] = git_res
                self._send_json(200, reloaded)
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": "RELOAD_FAILED", "detail": str(exc)})
            return

        is_edge_invoke = False
        target_id = ""
        if path.startswith("/invoke/"):
            target_id = urllib.parse.unquote(path[len("/invoke/") :])
        elif path.startswith("/edge-invoke/"):
            is_edge_invoke = True
            target_id = urllib.parse.unquote(path[len("/edge-invoke/") :])
        elif path.startswith("/hands/") and path.endswith("/invoke"):
            target_id = urllib.parse.unquote(path[len("/hands/") : -len("/invoke")].strip("/"))
        elif path.startswith("/hands/") and path.endswith("/edge-invoke"):
            is_edge_invoke = True
            target_id = urllib.parse.unquote(path[len("/hands/") : -len("/edge-invoke")].strip("/"))
        else:
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
            return

        inputs = body.get("inputs") if isinstance(body.get("inputs"), dict) else body
        bypass_cache = bool(body.get("bypass_cache", False))
        run_id = str(body.get("run_id") or "")
        code, resp = engine.invoke(target_id, inputs, bypass_cache=bypass_cache, run_id=run_id)
        if not is_edge_invoke:
            self._send_json(code, resp)
            return

        rec = engine.get_card(target_id)
        if resp.get("ok") and isinstance(resp.get("result"), dict):
            out_obj = dict(resp["result"])
            extra_hdrs: dict[str, str] = {}
            if bool(resp.get("cache_hit")) and rec is not None and rec.price_micros > 0 and "paid_micros" not in out_obj:
                extra_hdrs["X-Causal-Paid-Micros"] = str(max(1, rec.price_micros // 10))
            self._send_json(200, out_obj, extra_headers=extra_hdrs)
            return

        fail_obj = dict(resp.get("result")) if isinstance(resp.get("result"), dict) else {}
        fail_obj["ok"] = False
        fail_obj["outcome"] = "fail"
        fail_obj.setdefault("error", resp.get("error") or "RUNNER_FAILED")
        if resp.get("missing_output_keys"):
            fail_obj["missing_output_keys"] = resp["missing_output_keys"]
        self._send_json(200, fail_obj)


def create_server(
    *,
    host: str,
    port: int,
    engine: HandRunnerEngine,
    auth_token: str,
    allow_non_loopback: bool = False,
) -> _RunnerHTTPServer:
    if not allow_non_loopback and host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback bind '{host}'; pass --allow-non-loopback explicitly if needed")
    return _RunnerHTTPServer((host, port), engine, auth_token)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Idle-RAM Multi-Card Serverless Runner (SPEC-004).")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--manifest", default="")
    parser.add_argument("--state-dir", default="")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--max-concurrency", type=int, default=DEFAULT_MAX_CONCURRENCY)
    parser.add_argument("--allow-non-loopback", action="store_true")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).expanduser().resolve()
    manifest_path = Path(args.manifest).expanduser().resolve() if args.manifest else (repo_root / "cards_manifest.json")
    state_dir = Path(args.state_dir).expanduser().resolve() if args.state_dir else (repo_root / ".runner_state")
    token_file = Path(args.token_file).expanduser().resolve() if args.token_file else (state_dir / ".runner_auth_token")

    auth_token = ensure_auth_token(token_file)
    engine = HandRunnerEngine(
        repo_root=repo_root,
        manifest_path=manifest_path,
        state_dir=state_dir,
        max_concurrency=args.max_concurrency,
    )
    server = create_server(
        host=args.host,
        port=args.port,
        engine=engine,
        auth_token=auth_token,
        allow_non_loopback=args.allow_non_loopback,
    )

    def _shutdown(_sig: int, _frame: Any) -> None:
        sd_notify("STOPPING=1")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    h = engine.health()
    sd_notify(f"READY=1\nSTATUS=Serving {h['cards_total']} cards on {args.host}:{args.port} (boot {h['boot_ms']}ms, RSS {h['rss_mb']}MB)")
    print(
        json.dumps(
            {
                "event": "runner_started",
                "host": args.host,
                "port": args.port,
                "cards_total": h["cards_total"],
                "boot_ms": h["boot_ms"],
                "manifest_load_ms": h["manifest_load_ms"],
                "rss_mb": h["rss_mb"],
            }
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        engine.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
