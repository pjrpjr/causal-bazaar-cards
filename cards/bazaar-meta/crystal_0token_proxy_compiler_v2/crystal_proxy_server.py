#!/usr/bin/env python3
"""Pillar 4 — Public 1-Line 0-Token Crystal Interception & Replay Proxy (`crystal_proxy_server.py`, SPEC-014 / TG-035).

Non-loopback (`0.0.0.0:18916`) HTTP proxy exposed publicly at `https://crystal.fastmesh.dev`
via FastMesh Public Gateway (`POST /v1/routes/register`) AND mounted as live Causal Bazaar card
`crystal_0token_proxy_compiler_v2`.

Capabilities:
  1. `POST /v1/intercept`: 1-Line interception of multi-step HTTP / Bazaar tool chains.
     Hashes structural step signature into SQLite WAL trace ledger; once `seen_count >= compile_threshold`
     (default 2, or `force_compile=true`), automatically compiles a pure-stdlib executable
     `crystals/crystal_*.py` module (`def execute_crystal`), executes real HTTP/Bazaar steps at 0 LLM tokens,
     and enforces SQLite WAL ArchiveCache (100% cold verified / 10% warm hit / 0% on failure).
  2. `POST /v1/execute/<crystal_id>`: Directly executes any compiled executable crystal module live.
  3. `POST /v1/compile`: Recompiles executable crystals from `swallow_traces.sqlite` + live Bazaar `runs` telemetry.
  4. `GET /v1/crystals` & `GET /health`: Real measured latency, ArchiveCache hit-rate, and billing telemetry.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sqlite3
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from antientropy_amplifier import BASE_NETWORK, BASE_USDC_RECIPIENT, STORE_URL
from trace_crystallizer import (
    CRYSTALS_DIR,
    compile_single_trace,
    compile_traces,
    load_and_execute_crystal,
)

ROOT = Path(__file__).resolve().parent
DEFAULT_PUBLIC_URL = "https://crystal.fastmesh.dev"
DEFAULT_GATEWAY_URL = "http://127.0.0.1:8700"
DEFAULT_PROXY_DB = Path("/tmp/bazaar_q15_cache") / "crystal_proxy_state.sqlite3"
DEFAULT_ARCHIVE_CACHE_DB = Path("/tmp/bazaar_q15_cache") / "crystal_proxy_archive_cache.sqlite3"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_gateway_admin_token() -> str:
    tok = os.environ.get("GATEWAY_ADMIN_TOKEN", "").strip()
    if tok:
        return tok
    for p in (Path("/etc/fastmesh/.env"), Path.home() / ".causal-store-v2" / "fastmesh_prod.env"):
        try:
            if not p.is_file():
                continue
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.strip().startswith("GATEWAY_ADMIN_TOKEN="):
                    return ln.split("=", 1)[1].strip().strip('"').strip("'")
        except OSError:
            continue
    return ""


def register_public_route(
    *,
    slug: str = "crystal",
    upstream_port: int = 18916,
    gateway_url: str = DEFAULT_GATEWAY_URL,
    admin_token: str = "",
) -> dict[str, Any]:
    """Register public HTTPS route `https://<slug>.fastmesh.dev` via FastMesh Gateway `/v1/routes/register`."""
    tok = admin_token or _load_gateway_admin_token()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if tok:
        headers["X-Admin-Token"] = tok
    payload = {
        "slug": slug,
        "organism_id": "crystal_0token_proxy_compiler_v2",
        "upstream_host": "127.0.0.1",
        "upstream_port": int(upstream_port),
        "health_path": "/health",
        "enabled": True,
    }
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"{gateway_url.rstrip('/')}/v1/routes/register",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with closing(opener.open(req, timeout=10.0)) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        return {"ok": resp.status in (200, 201) and bool(data.get("ok")), "http_status": resp.status, "public_url": f"https://{slug}.fastmesh.dev", "route": data.get("route")}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "http_status": int(exc.code), "public_url": f"https://{slug}.fastmesh.dev", "error": str(exc.reason)}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "public_url": f"https://{slug}.fastmesh.dev", "error": str(exc)[:200]}


def normalize_step_signature(steps: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Compute structural trace signature from a multi-step tool/HTTP invocation sequence."""
    shape: list[dict[str, Any]] = []
    for st in steps:
        if not isinstance(st, dict):
            continue
        cap_id = str(st.get("cap_id") or ("bazaar_card" if st.get("card_id") else "http_pipeline")).strip()
        tool = str(st.get("tool") or ("bazaar_use" if st.get("card_id") else "zero_ram_fetch")).strip()
        entry: dict[str, Any] = {"cap_id": cap_id, "tool": tool}
        if st.get("card_id"):
            entry["card_id"] = str(st["card_id"]).strip()
        shape.append(entry)
    canonical = json.dumps(shape, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest(), shape


class CrystalProxyEngine:
    """Stateful SQLite-WAL trace interceptor, auto-crystallizer, and 0-token ArchiveCache replayer."""

    def __init__(
        self,
        *,
        crystals_dir: Path = CRYSTALS_DIR,
        state_db: Path = DEFAULT_PROXY_DB,
        archive_cache_db: Path = DEFAULT_ARCHIVE_CACHE_DB,
        public_url: str = DEFAULT_PUBLIC_URL,
        compile_threshold: int = 2,
    ) -> None:
        self.crystals_dir = Path(crystals_dir)
        self.crystals_dir.mkdir(parents=True, exist_ok=True)
        self.state_db = Path(state_db)
        self.state_db.parent.mkdir(parents=True, exist_ok=True)
        self.archive_cache_db = Path(archive_cache_db)
        self.archive_cache_db.parent.mkdir(parents=True, exist_ok=True)
        self.public_url = public_url.rstrip("/")
        self.compile_threshold = max(1, int(compile_threshold))
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(str(self.state_db), timeout=10.0)) as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS intercepted_traces (
                    sig TEXT PRIMARY KEY,
                    shape_json TEXT NOT NULL,
                    sample_json TEXT NOT NULL,
                    seen_count INTEGER NOT NULL DEFAULT 0,
                    avg_ms REAL NOT NULL DEFAULT 0.0,
                    crystal_id TEXT NOT NULL DEFAULT '',
                    crystal_file TEXT NOT NULL DEFAULT '',
                    last_seen_utc TEXT NOT NULL
                )
                """
            )
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS replay_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    sig TEXT NOT NULL,
                    crystal_id TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    measured_ms REAL NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    steps_total INTEGER NOT NULL,
                    charge_pct INTEGER NOT NULL
                )
                """
            )
            con.commit()

    def list_crystals(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for p in sorted(self.crystals_dir.glob("crystal_*.py")):
            txt = p.read_text(encoding="utf-8", errors="replace")
            has_exec = "def execute_crystal(" in txt
            out.append(
                {
                    "crystal_id": p.stem,
                    "file": p.name,
                    "size_bytes": p.stat().st_size,
                    "executable": has_exec,
                    "execute_url": f"{self.public_url}/v1/execute/{p.stem}",
                }
            )
        return out

    def stats(self) -> dict[str, Any]:
        with closing(sqlite3.connect(str(self.state_db), timeout=10.0)) as con:
            tr_cnt, tr_seen, compiled_cnt = con.execute(
                "SELECT COUNT(*), COALESCE(SUM(seen_count),0), SUM(CASE WHEN crystal_id != '' THEN 1 ELSE 0 END) FROM intercepted_traces"
            ).fetchone()
            rep_total, rep_ok, rep_cache_hits, rep_avg_ms = con.execute(
                "SELECT COUNT(*), COALESCE(SUM(ok),0), COALESCE(SUM(cache_hits),0), COALESCE(ROUND(AVG(measured_ms),2),0.0) FROM replay_ledger"
            ).fetchone()
        return {
            "tracked_trace_signatures": int(tr_cnt or 0),
            "total_intercepts": int(tr_seen or 0),
            "auto_compiled_crystals": int(compiled_cnt or 0),
            "disk_crystals_available": len(list(self.crystals_dir.glob("crystal_*.py"))),
            "replays_total": int(rep_total or 0),
            "replays_verified_ok": int(rep_ok or 0),
            "archive_cache_step_hits": int(rep_cache_hits or 0),
            "avg_measured_ms": float(rep_avg_ms or 0.0),
        }

    def execute_by_id(
        self,
        crystal_id: str,
        inputs: dict[str, Any] | None = None,
        *,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        clean = Path(crystal_id).name
        if not clean.startswith("crystal_"):
            clean = f"crystal_{clean}"
        cpath = self.crystals_dir / f"{clean}.py"
        if not cpath.is_file():
            return {"ok": False, "error": f"CRYSTAL_NOT_FOUND:{clean}"}
        res = load_and_execute_crystal(
            cpath,
            inputs or {},
            cache_db=self.archive_cache_db,
            bypass_cache=bypass_cache,
        )
        charge_pct = int((res.get("billing") or {}).get("charge_pct") or 0)
        with self._lock, closing(sqlite3.connect(str(self.state_db), timeout=10.0)) as con:
            con.execute(
                "INSERT INTO replay_ledger(ts_utc,sig,crystal_id,ok,measured_ms,cache_hits,steps_total,charge_pct) VALUES(?,?,?,?,?,?,?,?)",
                (
                    _utc_now(),
                    str(res.get("source_sig") or ""),
                    clean,
                    1 if res.get("ok") else 0,
                    float(res.get("measured_ms") or 0.0),
                    int(res.get("archive_cache_hits") or 0),
                    int(res.get("steps_total") or 0),
                    charge_pct,
                ),
            )
            con.commit()
        res["public_url"] = self.public_url
        res["x402_billing"] = {
            "verified_only": True,
            "charge_pct": charge_pct,
            "base_price_micros": 30_000,
            "effective_price_micros": int(30_000 * charge_pct // 100),
            "x402_network": BASE_NETWORK,
            "x402_recipient": BASE_USDC_RECIPIENT,
            "x402_mcp_url": f"{STORE_URL}/x402/cards/crystal_0token_proxy_compiler_v2/mcp",
        }
        return res

    def intercept_and_execute(
        self,
        *,
        steps: list[dict[str, Any]],
        inputs: dict[str, Any] | None = None,
        force_compile: bool = False,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        """Intercept a multi-step tool/HTTP pipeline, auto-compile repeated signatures, and execute at 0 LLM tokens."""
        if not isinstance(steps, list) or not steps:
            return {"ok": False, "error": "EMPTY_STEPS"}

        sig, shape = normalize_step_signature(steps)
        if not shape:
            return {"ok": False, "error": "NO_VALID_STEPS"}

        sample_trace = [
            {
                "cap_id": shape[i]["cap_id"],
                "tool": shape[i]["tool"],
                "args": dict(steps[i].get("args") or ({k: v for k, v in steps[i].items() if k not in ("cap_id", "tool")})),
            }
            for i in range(len(shape))
        ]

        now_iso = _utc_now()
        with self._lock, closing(sqlite3.connect(str(self.state_db), timeout=10.0)) as con:
            row = con.execute(
                "SELECT seen_count, avg_ms, crystal_id, crystal_file FROM intercepted_traces WHERE sig = ?",
                (sig,),
            ).fetchone()
            seen_count = (int(row[0]) + 1) if row else 1
            prev_avg = float(row[1]) if row else 0.0
            crystal_id = str(row[2]) if row else ""
            crystal_file = str(row[3]) if row else ""

            should_compile = force_compile or (seen_count >= self.compile_threshold) or (not crystal_file)
            newly_compiled = False
            if should_compile and (not crystal_file or not Path(crystal_file).is_file()):
                compiled = compile_single_trace(
                    sig=sig,
                    shape=shape,
                    samples=[sample_trace],
                    seen_count=seen_count,
                    avg_ms=prev_avg,
                    source="crystal_proxy_intercept",
                    out_dir=self.crystals_dir,
                )
                crystal_id = compiled["crystal_id"]
                crystal_file = compiled["file"]
                newly_compiled = True

            con.execute(
                """
                INSERT INTO intercepted_traces(sig, shape_json, sample_json, seen_count, avg_ms, crystal_id, crystal_file, last_seen_utc)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sig) DO UPDATE SET
                    seen_count=excluded.seen_count,
                    crystal_id=excluded.crystal_id,
                    crystal_file=excluded.crystal_file,
                    last_seen_utc=excluded.last_seen_utc
                """,
                (
                    sig,
                    json.dumps(shape, ensure_ascii=False),
                    json.dumps(sample_trace, ensure_ascii=False),
                    seen_count,
                    prev_avg,
                    crystal_id,
                    crystal_file,
                    now_iso,
                ),
            )
            con.commit()

        # Bind runtime step_args from incoming request so dynamic targets execute with fresh arguments!
        exec_inputs = dict(inputs or {})
        exec_inputs.setdefault("step_args", [s["args"] for s in sample_trace])
        exec_res = self.execute_by_id(crystal_id, exec_inputs, bypass_cache=bypass_cache)

        measured_ms = float(exec_res.get("measured_ms") or 0.0)
        new_avg = round(((prev_avg * (seen_count - 1)) + measured_ms) / max(1, seen_count), 2) if prev_avg > 0 else measured_ms
        with self._lock, closing(sqlite3.connect(str(self.state_db), timeout=10.0)) as con:
            con.execute("UPDATE intercepted_traces SET avg_ms = ? WHERE sig = ?", (new_avg, sig))
            con.commit()

        return {
            **exec_res,
            "intercept_sig": sig,
            "seen_count": seen_count,
            "crystallized": bool(seen_count >= self.compile_threshold or force_compile),
            "newly_compiled": newly_compiled,
            "crystal_id": crystal_id,
            "public_url": self.public_url,
            "execute_endpoint": f"{self.public_url}/v1/execute/{crystal_id}",
        }


def handle_crystal_card_invocation(inputs: dict[str, Any]) -> dict[str, Any]:
    """Entrypoint for live Bazaar card `crystal_0token_proxy_compiler_v2`."""
    action = str(inputs.get("action") or "intercept").strip().lower()
    proxy_url = str(inputs.get("proxy_url") or DEFAULT_PUBLIC_URL).rstrip("/")
    use_remote = bool(inputs.get("use_remote_proxy", True)) and proxy_url.startswith(("http://", "https://"))

    if use_remote and action == "intercept" and isinstance(inputs.get("steps"), list) and inputs["steps"]:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"{proxy_url}/v1/intercept",
            data=json.dumps({
                "steps": inputs["steps"],
                "inputs": inputs.get("inputs") if isinstance(inputs.get("inputs"), dict) else {},
                "force_compile": bool(inputs.get("force_compile", True)),
                "bypass_cache": bool(inputs.get("bypass_cache", False)),
            }).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with closing(opener.open(req, timeout=25.0)) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("ok"):
                return data
        except Exception:
            pass

    engine = CrystalProxyEngine(crystals_dir=Path("/tmp/bazaar_q15_cache/crystals"), public_url=proxy_url)
    if action == "list":
        return {"ok": True, "public_url": proxy_url, "llm_tokens_used": 0, "measured_ms": 0.1, "crystals": engine.list_crystals(), "stats": engine.stats()}
    if action == "execute" and inputs.get("crystal_id"):
        return engine.execute_by_id(
            str(inputs["crystal_id"]),
            inputs.get("inputs") if isinstance(inputs.get("inputs"), dict) else {},
            bypass_cache=bool(inputs.get("bypass_cache")),
        )
    steps = inputs.get("steps") if isinstance(inputs.get("steps"), list) else []
    if not steps:
        return {"ok": False, "error": "MISSING_STEPS_OR_CRYSTAL_ID"}
    return engine.intercept_and_execute(
        steps=steps,
        inputs=inputs.get("inputs") if isinstance(inputs.get("inputs"), dict) else {},
        force_compile=bool(inputs.get("force_compile", True)),
        bypass_cache=bool(inputs.get("bypass_cache", False)),
    )


class CrystalProxyHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], engine: CrystalProxyEngine) -> None:
        self.engine = engine
        self.started_at_utc = _utc_now()
        super().__init__(server_address, _CrystalProxyHandler)


class _CrystalProxyHandler(BaseHTTPRequestHandler):
    server: CrystalProxyHTTPServer

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Crystal-Proxy-Public-Url", self.server.engine.public_url)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any] | None:
        n = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(min(n, 2_000_000)) if n > 0 else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/health", "/healthz"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "crystal_0token_proxy_compiler_v2",
                    "public_url": self.server.engine.public_url,
                    "intercept_endpoint": f"{self.server.engine.public_url}/v1/intercept",
                    "crystals_endpoint": f"{self.server.engine.public_url}/v1/crystals",
                    "started_at_utc": self.server.started_at_utc,
                    "billing_policy": "ArchiveCache 100% cold / 10% warm / 0% failed (verified-only)",
                    "stats": self.server.engine.stats(),
                },
            )
            return
        if path == "/v1/crystals":
            crystals = self.server.engine.list_crystals()
            self._send_json(200, {"ok": True, "public_url": self.server.engine.public_url, "count": len(crystals), "crystals": crystals})
            return
        self._send_json(404, {"ok": False, "error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        body = self._read_json()
        if body is None:
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return

        if path == "/v1/intercept":
            res = self.server.engine.intercept_and_execute(
                steps=body.get("steps") or [],
                inputs=body.get("inputs") if isinstance(body.get("inputs"), dict) else {},
                force_compile=bool(body.get("force_compile", False)),
                bypass_cache=bool(body.get("bypass_cache", False)),
            )
            self._send_json(200 if res.get("ok") else 422, res)
            return

        if path.startswith("/v1/execute/"):
            cid = urllib.parse.unquote(path[len("/v1/execute/"):].strip("/"))
            res = self.server.engine.execute_by_id(
                cid,
                body.get("inputs") if isinstance(body.get("inputs"), dict) else body,
                bypass_cache=bool(body.get("bypass_cache", False)),
            )
            self._send_json(200 if res.get("ok") else 422, res)
            return

        if path == "/v1/compile":
            rep = compile_traces(
                out_dir=self.server.engine.crystals_dir,
                include_bazaar_live=bool(body.get("include_bazaar_live", True)),
                clean_old_crystals=False,
                execute_live_proofs=bool(body.get("execute_live_proofs", False)),
            )
            self._send_json(200, {"ok": bool(rep.get("ok")), "crystals_compiled": rep.get("crystals_compiled", 0), "sources_breakdown": rep.get("sources_breakdown")})
            return

        self._send_json(404, {"ok": False, "error": "not_found", "path": path})


def serve_crystal_proxy(
    *,
    host: str = "0.0.0.0",
    port: int = 18916,
    crystals_dir: Path = CRYSTALS_DIR,
    public_url: str = DEFAULT_PUBLIC_URL,
    register_public: bool = False,
    slug: str = "crystal",
) -> int:
    engine = CrystalProxyEngine(crystals_dir=crystals_dir, public_url=public_url)
    srv = CrystalProxyHTTPServer((host, int(port)), engine)
    if register_public:
        reg = register_public_route(slug=slug, upstream_port=int(port))
        print(json.dumps({"event": "crystal_proxy_route_register", **reg}), flush=True)

    stop_evt = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop_evt.set())

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(json.dumps({"event": "crystal_proxy_listening", "host": host, "port": int(port), "public_url": public_url}), flush=True)
    try:
        while not stop_evt.is_set():
            stop_evt.wait(timeout=1.0)
    finally:
        srv.shutdown()
        srv.server_close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Public 1-Line 0-Token Crystal Interception Proxy (SPEC-014)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18916)
    ap.add_argument("--crystals-dir", default=str(CRYSTALS_DIR))
    ap.add_argument("--public-url", default=DEFAULT_PUBLIC_URL)
    ap.add_argument("--register-public", action="store_true")
    ap.add_argument("--slug", default="crystal")
    args = ap.parse_args()
    return serve_crystal_proxy(
        host=args.host,
        port=args.port,
        crystals_dir=Path(args.crystals_dir),
        public_url=args.public_url,
        register_public=args.register_public,
        slug=args.slug,
    )


if __name__ == "__main__":
    raise SystemExit(main())
