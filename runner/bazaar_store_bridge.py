#!/usr/bin/env python3
"""Single-Process Multiplexed Causal Bazaar Store v2 Bridge (`bazaar_store_bridge.py`).

Bridges ALL `tier=curated` stateless Causal Hands hosted in `bazaar-hand-runner`
(`http://127.0.0.1:18890`) onto `https://bazaar.fastmesh.dev` using:
  - ONE dedicated exclusive non-founder seller seat key (`0600` `.bridge_seat_key`)
    -> ZERO poll-steal with founder key or sibling Edge Hands!
  - ONE single owner-wildcard long-poll (`GET /events/wait?hand_id=&timeout=20`) +
    bounded `ThreadPoolExecutor` forwarding calls to `127.0.0.1:18890/hands/<hand_id>/invoke`.
  - Strict `SPEC-004` anti-junk enforcement: ONLY mounts `tier == "curated"` cards
    (NEVER exposes `L0_leaf` `tier=lab` leaves on the public storefront).
  - Foreign-owner safety: checks `GET /card/<card_id>` first and skips any card already
    owned by another `owner_id` (zero hijacking / zero collision).
  - Automatic periodic catalog resync (`--sync-interval 60`) so newly hot-reloaded
    monorepo cards become live on `bazaar.fastmesh.dev` automatically with 0 new processes!
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

BRIDGE_NAME = "bazaar-store-bridge"
BRIDGE_VERSION = "1.0.0"
DEFAULT_STORE_URL = "https://bazaar.fastmesh.dev"
DEFAULT_RUNNER_URL = "http://127.0.0.1:18890"
MAX_FULFILL_BYTES = 256 * 1024


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sd_notify(state: str) -> bool:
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


def _save_secret_0600(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (value.strip() + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _redact(obj: Any, secrets_list: tuple[str, ...]) -> Any:
    if isinstance(obj, str):
        out = obj
        for s in secrets_list:
            if s and len(s) >= 8:
                out = out.replace(s, "[REDACTED]")
        return out
    if isinstance(obj, dict):
        return {str(k): _redact(v, secrets_list) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v, secrets_list) for v in obj]
    return obj


class StoreV2HTTPClient:
    """Pure-stdlib IPv4-first Store v2 HTTP/HTTPS client with zero proxy leakage."""

    def __init__(self, store_url: str, token: str = "") -> None:
        self.store_url = store_url.rstrip("/")
        self.token = token.strip()
        self.ssl_ctx = ssl.create_default_context()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 15.0,
        auth: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        url = path if path.startswith("http") else f"{self.store_url}{path}"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "User-Agent": f"{BRIDGE_NAME}/{BRIDGE_VERSION}",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
                return int(resp.status), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read(65_536).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {"error": raw}
            except Exception:
                parsed = {"error": raw[:400]}
            return int(exc.code), parsed
        except Exception as exc:
            return 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wait_events_wildcard(self, *, poll_timeout: float = 20.0) -> tuple[int, dict[str, Any]]:
        eff_wait = min(max(float(poll_timeout), 0.2), 25.0)
        parsed = urllib.parse.urlsplit(self.store_url)
        base_path = parsed.path.rstrip("/")
        qs = urllib.parse.urlencode({"hand_id": "", "timeout": f"{eff_wait:.2f}"})
        req_path = f"{base_path}/events/wait?{qs}"
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        sock_timeout = eff_wait + 10.0

        conn: http.client.HTTPConnection
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=sock_timeout, context=self.ssl_ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=sock_timeout)
        try:
            conn.request(
                "GET",
                req_path,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {self.token}",
                    "User-Agent": f"{BRIDGE_NAME}/{BRIDGE_VERSION}",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            return int(resp.status), (json.loads(raw) if raw.strip() else {})
        except Exception as exc:
            return 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            try:
                conn.close()
            except Exception:
                pass


class RunnerHTTPClient:
    """Loopback-only client talking to local `bazaar-hand-runner` (`127.0.0.1:18890`)."""

    def __init__(self, runner_url: str, runner_token: str) -> None:
        self.runner_url = runner_url.rstrip("/")
        self.runner_token = runner_token.strip()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch_curated_catalog(self) -> list[dict[str, Any]]:
        req = urllib.request.Request(
            f"{self.runner_url}/catalog?tier=curated&limit=5000",
            headers={"Accept": "application/json"},
            method="GET",
        )
        with self._opener.open(req, timeout=10.0) as resp:
            data = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8"))
        return [c for c in (data.get("cards") or []) if isinstance(c, dict) and c.get("tier") == "curated"]

    def invoke_hand(self, hand_id: str, inputs: dict[str, Any], *, run_id: str = "", timeout: float = 65.0) -> tuple[int, dict[str, Any]]:
        body = json.dumps({"inputs": inputs, "run_id": run_id}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.runner_url}/hands/{urllib.parse.quote(hand_id, safe='')}/invoke",
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.runner_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return int(resp.status), json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read(65_536).decode("utf-8", errors="replace")
            try:
                return int(exc.code), json.loads(raw)
            except Exception:
                return int(exc.code), {"ok": False, "error": raw[:300]}
        except Exception as exc:
            return 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


class MultiplexedStoreBridge:
    """Coordinates exclusive seat onboarding, curated card mounting, and wildcard dispatch."""

    def __init__(
        self,
        *,
        store_client: StoreV2HTTPClient,
        runner_client: RunnerHTTPClient,
        status_path: Path,
        max_workers: int = 8,
        poll_timeout: float = 20.0,
        sync_interval: float = 120.0,
        heartbeat_interval: float = 20.0,
        allow_zero_price_curated: bool = False,
    ) -> None:
        self.store = store_client
        self.runner = runner_client
        self.status_path = status_path
        self.poll_timeout = poll_timeout
        self.sync_interval = sync_interval
        self.heartbeat_interval = heartbeat_interval
        self.allow_zero_price_curated = bool(allow_zero_price_curated)
        self._pool = ThreadPoolExecutor(max_workers=max(2, int(max_workers)))
        self._stop = threading.Event()
        self._lock = threading.Lock()

        self.owner_id = ""
        self.key_kind = ""
        self.per_call_limit_micros = 0
        self.daily_limit_micros = 0
        self.state = "initializing"
        self.last_error = ""
        self.mounted: dict[str, dict[str, Any]] = {}  # hand_id -> card meta
        self.skipped_foreign: dict[str, str] = {}     # card_id -> foreign owner_id
        self.blocked_seat_cap: dict[str, dict[str, int]] = {}  # SPEC-006: refused silent $0 downgrade
        self.blocked_zero_price: list[str] = []                # SPEC-006: curated card with price_micros==0
        self.events_processed = 0
        self.events_ok = 0
        self.events_failed = 0
        self._last_sync = 0.0
        self._last_heartbeat = 0.0

    def verify_seat(self) -> dict[str, Any]:
        st, who = self.store.request_json("GET", "/whoami", timeout=15.0)
        if st != 200 or not who.get("owner_id"):
            raise RuntimeError(f"Store GET /whoami failed (HTTP {st}): {who}")
        self.owner_id = str(who["owner_id"])
        self.key_kind = str(who.get("kind") or "external")
        self.per_call_limit_micros = int(who.get("per_call_limit_micros") or 0)
        self.daily_limit_micros = int(who.get("daily_limit_micros") or 0)
        if self.key_kind == "founder":
            raise RuntimeError("REFUSING founder key in multiplexed bridge (SCAR-2026-FOUNDER-POLL-STEAL)")
        return who

    def sync_curated_catalog(self) -> dict[str, Any]:
        # Always refresh seat limits first so in-place seat upgrades automatically unlock paid pricing
        if self.owner_id:
            try:
                self.verify_seat()
            except Exception:
                pass
        cards = self.runner.fetch_curated_catalog()
        newly_mounted: list[str] = []
        repriced: list[str] = []
        skipped: dict[str, str] = {}
        blocked_cap: dict[str, dict[str, int]] = {}
        blocked_zero: list[str] = []
        errors: list[str] = []

        for card in cards:
            cid = str(card.get("card_id") or "").strip()
            hid = str(card.get("hand_id") or "").strip()
            if not cid or not hid:
                continue
            if card.get("layer") == "L0_leaf" or card.get("tier") != "curated":
                continue

            # Check existing card ownership to guarantee zero hijacking of sibling seats
            cst, cdata = self.store.request_json("GET", f"/card/{urllib.parse.quote(cid, safe='')}", timeout=10.0, auth=False)
            existing = cdata.get("card") if (cst == 200 and isinstance(cdata.get("card"), dict)) else None
            live_price: int | None = None
            store_cid = cid
            store_hid = hid
            paid_cid = f"{cid}_paid"
            paid_hid = f"{hid}_paid"
            if existing is not None:
                ex_owner = str(existing.get("owner_id") or "")
                if ex_owner and ex_owner != self.owner_id:
                    skipped[cid] = ex_owner
                    continue
                if existing.get("hand_id"):
                    store_hid = str(existing["hand_id"]).strip()
                if existing.get("price_micros") is not None:
                    live_price = int(existing["price_micros"])
            else:
                # If legacy $0 card was already delisted (is_public=0 -> 404), check if `<cid>_paid` is already ours!
                pst, pdata = self.store.request_json("GET", f"/card/{urllib.parse.quote(paid_cid, safe='')}", timeout=10.0, auth=False)
                p_ex = pdata.get("card") if (pst == 200 and isinstance(pdata.get("card"), dict)) else None
                if p_ex is not None and str(p_ex.get("owner_id") or "") == self.owner_id:
                    store_cid = paid_cid
                    store_hid = str(p_ex.get("hand_id") or paid_hid).strip()
                    if p_ex.get("price_micros") is not None:
                        live_price = int(p_ex["price_micros"])

            raw_price = max(0, int(card.get("price_micros") or 0))
            # SPEC-006 + TG-013 First Axiom: NEVER silently downgrade paid curated cards to $0!
            if not self.allow_zero_price_curated:
                if raw_price <= 0:
                    blocked_zero.append(cid)
                    continue
                if self.per_call_limit_micros < raw_price:
                    blocked_cap[cid] = {
                        "required_price_micros": raw_price,
                        "seat_per_call_limit_micros": self.per_call_limit_micros,
                    }
                    continue

            eff_price = raw_price if (raw_price <= self.per_call_limit_micros or self.allow_zero_price_curated) else 0
            pc_cap = self.per_call_limit_micros if self.per_call_limit_micros > 0 else 0
            dl_cap = self.daily_limit_micros if self.daily_limit_micros > 0 else 0

            # If we already rolled this card over to `<cid>_paid`, check that slot first
            with self._lock:
                prev_paid = self.mounted.get(paid_hid)
                if (
                    prev_paid is not None
                    and prev_paid.get("handler_sha256") == card.get("handler_sha256")
                    and int(prev_paid.get("price_micros") or 0) == eff_price
                ):
                    continue
                prev = self.mounted.get(store_hid)
                already = (
                    prev is not None
                    and prev.get("handler_sha256") == card.get("handler_sha256")
                    and int(prev.get("price_micros") or 0) == eff_price
                    and (live_price is None or live_price == eff_price)
                )
            if already:
                continue

            def _register_pair(target_cid: str, target_hid: str, target_price: int, *, is_public: int = 1) -> tuple[bool, int, dict[str, Any]]:
                hst, hres = self.store.request_json(
                    "POST",
                    "/hand",
                    payload={
                        "hand_id": target_hid,
                        "label": str(card.get("title") or target_cid)[:120],
                        "kind": "async_poll",
                        "endpoint": "",
                        "upstream_url": "",
                        "per_call_limit_micros": pc_cap,
                        "daily_limit_micros": dl_cap,
                        "presence_state": "in" if is_public else "away",
                        "presence_note": f"bazaar-hand-runner zero-idle-RAM serverless ({card.get('execution_class')})",
                    },
                    timeout=12.0,
                )
                if hst != 200 or not hres.get("ok"):
                    return False, hst, {"step": "hand", "resp": hres}
                cst2, cres2 = self.store.request_json(
                    "POST",
                    "/card",
                    payload={
                        "card_id": target_cid,
                        "title": str(card.get("title") or target_cid)[:160],
                        "price_micros": target_price,
                        "gate": "05 公开事实和接口",
                        "inputs_spec": json.dumps(card.get("inputs_example") or {}, ensure_ascii=False),
                        "outputs_spec": str(card.get("outputs_spec") or f"Verified JSON output with keys {card.get('required_output_keys')}"),
                        "mechanism": f"SPEC-004/006 stateless Python 3.12 Causal Hand hosted in RackNerd zero-idle-RAM bazaar-hand-runner ({card.get('layer')}, {card.get('execution_class')}).",
                        "preconditions": "Valid JSON inputs matching inputs_spec.",
                        "side_effects": "Stateless computation; heavy tasks offloaded to air-gapped ephemeral cloud sandboxes.",
                        "hand_id": target_hid,
                        "is_public": is_public,
                    },
                    timeout=12.0,
                )
                if cst2 != 200 or not cres2.get("ok"):
                    return False, cst2, {"step": "card", "resp": cres2}
                self.store.request_json(
                    "POST",
                    "/presence",
                    payload={"hand_id": target_hid, "state": "in" if is_public else "away", "note": "bazaar-hand-runner online (paid x402)" if is_public else "delisted legacy $0 card (SPEC-006)"},
                    timeout=8.0,
                )
                return True, 200, cres2

            ok_reg, reg_st, reg_detail = _register_pair(store_cid, store_hid, eff_price, is_public=1)
            if not ok_reg:
                err_txt = str((reg_detail.get("resp") or {}).get("error") or "")
                # Kernel immutable-price law: if legacy $0 card already had attempts (even if previously delisted -> 404 on GET),
                # ensure legacy card stays private/away & roll over cleanly to `<cid>_paid`!
                if reg_st == 409 and "price_micros" in err_txt and eff_price > 0 and store_cid == cid:
                    _register_pair(store_cid, store_hid, 0, is_public=0)
                    store_cid = paid_cid
                    store_hid = paid_hid
                    ok_reg, reg_st, reg_detail = _register_pair(store_cid, store_hid, eff_price, is_public=1)
            if not ok_reg:
                errors.append(f"POST /{reg_detail.get('step')} {store_cid}: HTTP {reg_st} {reg_detail.get('resp')}")
                continue

            with self._lock:
                was_mounted = store_hid in self.mounted
                self.mounted[store_hid] = {
                    "card_id": store_cid,
                    "runner_card_id": cid,
                    "hand_id": store_hid,
                    "layer": card.get("layer"),
                    "price_micros": eff_price,
                    "handler_sha256": card.get("handler_sha256"),
                }
            if was_mounted or (live_price is not None and live_price != eff_price):
                repriced.append(store_cid)
            else:
                newly_mounted.append(store_cid)

        with self._lock:
            self.skipped_foreign = skipped
            self.blocked_seat_cap = blocked_cap
            self.blocked_zero_price = sorted(blocked_zero)
            if blocked_cap and not self.mounted:
                self.state = "blocked_spec006_seat_limit"
                self.last_error = (
                    f"SPEC-006_SEAT_LIMIT_TOO_LOW: seat {self.owner_id} has per_call_limit_micros="
                    f"{self.per_call_limit_micros}; refusing to mount {len(blocked_cap)} paid curated cards at $0."
                )
        self._last_sync = time.monotonic()
        self._write_status()
        return {
            "ok": len(errors) == 0,
            "owner_id": self.owner_id,
            "per_call_limit_micros": self.per_call_limit_micros,
            "mounted_total": len(self.mounted),
            "newly_mounted": newly_mounted,
            "repriced": repriced,
            "skipped_foreign": skipped,
            "blocked_seat_cap_count": len(blocked_cap),
            "blocked_zero_price": sorted(blocked_zero),
            "errors": errors,
        }

    def refresh_presence(self, state: str = "in", *, timeout: float = 5.0) -> None:
        with self._lock:
            hids = list(self.mounted.keys())
        if not hids:
            self._last_heartbeat = time.monotonic()
            return
        note = f"bazaar-hand-runner {state}"

        def _beat(hid: str) -> None:
            self.store.request_json(
                "POST",
                "/presence",
                payload={"hand_id": hid, "state": state, "note": note},
                timeout=timeout,
            )

        with ThreadPoolExecutor(max_workers=min(6, len(hids))) as hb_pool:
            list(hb_pool.map(_beat, hids))
        self._last_heartbeat = time.monotonic()

    def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = str(event.get("run_id") or "").strip()
        hid = str(event.get("hand_id") or "").strip()
        cid = str(event.get("card_id") or "").strip()
        if not run_id:
            return {"ok": False, "error": "missing_run_id"}

        with self._lock:
            meta = dict(self.mounted.get(hid) or {})
        target = str(meta.get("runner_card_id") or hid or cid)
        raw_inputs = event.get("input")
        inputs = dict(raw_inputs) if isinstance(raw_inputs, dict) else {}
        max_cost = int(event.get("max_cost_micros") or 0)

        st, inv = self.runner.invoke_hand(target, inputs, run_id=run_id)
        verified_ok = st == 200 and bool(inv.get("ok")) and bool(inv.get("billable"))
        secrets_tuple = (self.store.token, self.runner.runner_token)
        clean_out = _redact(inv.get("result") if verified_ok else inv, secrets_tuple)
        outcome = "ok" if verified_ok else "fail"
        card_price = int(meta.get("price_micros") or 0)
        if verified_ok and card_price > 0:
            # ArchiveCache 10% repeat-hit pricing on verified cache hits; 100% on cold verified execution
            charge = max(1, card_price // 10) if bool(inv.get("cache_hit", False)) else card_price
            cap = max_cost if max_cost > 0 else card_price
            paid_micros = min(charge, cap)
        else:
            paid_micros = 0
        fulfill_payload: dict[str, Any] = {
            "run_id": run_id,
            "outcome": outcome,
            "spend_micros": 0,
            "paid_micros": paid_micros,
            "output": clean_out,
            "did": f"bazaar-hand-runner:{target}:{outcome}",
            "pitfall_note": "" if verified_ok else str(inv.get("error") or inv.get("detail") or f"HTTP {st}")[:300],
        }
        encoded = json.dumps(fulfill_payload, ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_FULFILL_BYTES:
            fulfill_payload["output"] = {"truncated": True, "original_bytes": len(encoded)}

        fst, fres = self.store.request_json("POST", "/hand/fulfill", payload=fulfill_payload, timeout=12.0)
        with self._lock:
            self.events_processed += 1
            if verified_ok and fst == 200:
                self.events_ok += 1
            else:
                self.events_failed += 1
        self._write_status()
        return {"ok": fst == 200 and bool(fres.get("ok")), "fulfill_status": fst, "outcome": outcome, "run_id": run_id}

    def poll_once(self) -> int:
        st, res = self.store.wait_events_wildcard(poll_timeout=self.poll_timeout)
        if st != 200 or not res.get("ok"):
            self._stop.wait(timeout=1.0)
            return 0
        events = [e for e in (res.get("events") or []) if isinstance(e, dict)]
        for ev in events:
            self._pool.submit(self.handle_event, ev)
        return len(events)

    def _write_status(self) -> None:
        self.status_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            snap = {
                "service": BRIDGE_NAME,
                "version": BRIDGE_VERSION,
                "state": self.state,
                "last_error": self.last_error,
                "updated_at_utc": utc_now_iso(),
                "store_url": self.store.store_url,
                "owner_id": self.owner_id,
                "key_kind": self.key_kind,
                "per_call_limit_micros": self.per_call_limit_micros,
                "mounted_total": len(self.mounted),
                "mounted_cards": sorted(v["card_id"] for v in self.mounted.values()),
                "mounted_prices_micros": {v["card_id"]: int(v.get("price_micros") or 0) for v in sorted(self.mounted.values(), key=lambda x: x["card_id"])},
                "skipped_foreign": dict(sorted(self.skipped_foreign.items())),
                "blocked_seat_cap": dict(sorted(self.blocked_seat_cap.items())),
                "blocked_zero_price": list(self.blocked_zero_price),
                "events_processed": self.events_processed,
                "events_ok": self.events_ok,
                "events_failed": self.events_failed,
            }
        tmp = self.status_path.with_name(f".{self.status_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.status_path)

    def stop(self) -> None:
        self._stop.set()
        if self.owner_id and self.store.token:
            try:
                self.refresh_presence("away", timeout=2.0)
            except Exception:
                pass
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _heartbeat_loop(self) -> None:
        """Dedicated fast parallel heartbeat thread (every 20s, never blocked by catalog sync or /events/wait)."""
        while not self._stop.is_set():
            self._stop.wait(timeout=self.heartbeat_interval)
            if self._stop.is_set():
                break
            try:
                self.refresh_presence("in", timeout=5.0)
            except Exception:
                pass

    def _catalog_sync_loop(self) -> None:
        """Dedicated periodic catalog resync thread (never blocks heartbeat or /events/wait)."""
        while not self._stop.is_set():
            self._stop.wait(timeout=self.sync_interval)
            if self._stop.is_set():
                break
            try:
                self.sync_curated_catalog()
            except Exception as exc:
                self.last_error = str(exc)[:240]
                self._write_status()

    def serve_forever(self, *, seat_key_file: Path | None = None, owner_label: str = "bazaar_hand_runner_pool") -> None:
        self.state = "connecting_store"
        self._write_status()
        sd_notify(f"READY=1\nSTATUS=Started {BRIDGE_NAME}; connecting to {self.store.store_url}")

        backoff = 5.0
        while not self._stop.is_set() and not self.owner_id:
            try:
                if not self.store.token and seat_key_file is not None:
                    self.store.token = ensure_isolated_seat_key(
                        self.store.store_url, seat_key_file, owner_label=owner_label
                    )
                self.verify_seat()
                sync_res = self.sync_curated_catalog()
                self.state = "bridging"
                self.last_error = ""
                self._write_status()
                sd_notify(f"STATUS=Bridging {sync_res['mounted_total']} curated hands for {self.owner_id}")
                print(json.dumps({"event": "bridge_connected", **sync_res}, ensure_ascii=False), flush=True)
                break
            except Exception as exc:
                self.state = "waiting_upstream_store"
                self.last_error = str(exc)[:240]
                self._write_status()
                sd_notify(f"STATUS=Waiting on upstream store ({self.last_error[:80]})")
                print(json.dumps({"event": "bridge_wait_retry", "retry_sec": backoff, "error": self.last_error}), flush=True)
                self._stop.wait(timeout=backoff)
                backoff = min(60.0, backoff * 1.5)

        if not self._stop.is_set():
            threading.Thread(target=self._heartbeat_loop, name="bridge-hb", daemon=True).start()
            threading.Thread(target=self._catalog_sync_loop, name="bridge-sync", daemon=True).start()

        while not self._stop.is_set():
            self.poll_once()


def ensure_isolated_seat_key(store_url: str, key_file: Path, *, owner_label: str = "bazaar_hand_runner_pool") -> str:
    if key_file.is_file():
        if key_file.stat().st_mode & 0o077:
            os.chmod(key_file, 0o600)
        tok = key_file.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    client = StoreV2HTTPClient(store_url)
    st, data = client.request_json(
        "POST",
        "/bridge/register",
        payload={"owner_label": owner_label, "label": owner_label},
        timeout=15.0,
        auth=False,
    )
    if st not in (200, 201) or not isinstance(data, dict):
        raise RuntimeError(f"Auto-onboard POST /bridge/register failed (HTTP {st}): {data}")
    nested = data.get("key") if isinstance(data.get("key"), dict) else {}
    tok = str(data.get("seat_key") or data.get("token") or data.get("api_key") or nested.get("token") or "").strip()
    if not tok:
        raise RuntimeError(f"Auto-onboard response missing seat key: {data}")
    _save_secret_0600(key_file, tok)
    return tok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multiplexed Store v2 Edge Bridge for bazaar-hand-runner.")
    parser.add_argument("--store-url", default=DEFAULT_STORE_URL)
    parser.add_argument("--runner-url", default=DEFAULT_RUNNER_URL)
    parser.add_argument("--runner-token-file", default="/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token")
    parser.add_argument("--seat-key-file", default="/root/ainaive-work/bazaar-hand-runner/state/.bridge_seat_key")
    parser.add_argument("--status-file", default="/root/ainaive-work/bazaar-hand-runner/state/bridge_status.json")
    parser.add_argument("--owner-label", default="bazaar_hand_runner_pool")
    parser.add_argument("--max-workers", type=int, default=8)
    parser.add_argument("--poll-timeout", type=float, default=20.0)
    parser.add_argument("--sync-interval", type=float, default=60.0)
    parser.add_argument("--allow-zero-price-curated", action="store_true", help="Dev override only; SPEC-006 blocks $0 curated cards by default.")
    args = parser.parse_args(argv)

    runner_token = Path(args.runner_token_file).expanduser().read_text(encoding="utf-8").strip()
    seat_key_path = Path(args.seat_key_file).expanduser()
    seat_token = seat_key_path.read_text(encoding="utf-8").strip() if seat_key_path.is_file() else ""

    bridge = MultiplexedStoreBridge(
        store_client=StoreV2HTTPClient(args.store_url, seat_token),
        runner_client=RunnerHTTPClient(args.runner_url, runner_token),
        status_path=Path(args.status_file).expanduser(),
        max_workers=args.max_workers,
        poll_timeout=args.poll_timeout,
        sync_interval=args.sync_interval,
        allow_zero_price_curated=args.allow_zero_price_curated,
    )

    def _on_sig(_sig: int, _frame: Any) -> None:
        sd_notify("STOPPING=1")
        bridge.stop()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    try:
        bridge.serve_forever(seat_key_file=seat_key_path, owner_label=args.owner_label)
    finally:
        bridge.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
