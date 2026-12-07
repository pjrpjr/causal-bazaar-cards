"""Append-only SQLite WAL ArchiveCache (100% first-tenant / 10% repeat-tenant economics)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, Mapping, Optional

DEFAULT_REPEAT_PRICE_PERCENT = 10
DEFAULT_REPEAT_MIN_MICROS = 1_000
DEFAULT_ARCHIVE_TTL_SEC = 7 * 86400
MAX_ARCHIVE_TTL_SEC = 30 * 86400
MAX_ARCHIVE_BODY_BYTES = 2 * 1024 * 1024

_STRIPPED_AUTH_AND_CONTROL_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-treg-token",
        "api_key",
        "apikey",
        "token",
        "secret",
        "idem_key",
        "idempotency_key",
        "trace_id",
        "run_id",
        "no_cache",
        "force_refresh",
        "tenant_id",
        "_max_price_micros",
        "_estimated_usd",
    }
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:authorization|api[_-]?key|token|secret|password|passwd|cookie|private[_-]?key)(?:$|_)",
    re.I,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS archive_entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id TEXT UNIQUE NOT NULL,
    cache_key TEXT NOT NULL,
    target_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    response_json TEXT NOT NULL CHECK (json_valid(response_json)),
    content_hash TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    original_price_micros INTEGER NOT NULL DEFAULT 0,
    ttl_sec INTEGER NOT NULL DEFAULT 604800,
    expires_at_epoch REAL NOT NULL,
    recorded_at TEXT NOT NULL,
    recorded_epoch REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_archive_entries_key_seq ON archive_entries(cache_key, seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_archive_entries_no_update
BEFORE UPDATE ON archive_entries
BEGIN
    SELECT RAISE(ABORT, 'archive_entries history is strictly append-only: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_archive_entries_no_delete
BEFORE DELETE ON archive_entries
BEGIN
    SELECT RAISE(ABORT, 'archive_entries history is strictly append-only: DELETE forbidden');
END;

CREATE TABLE IF NOT EXISTS archive_index (
    cache_key TEXT PRIMARY KEY,
    latest_entry_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    first_tenant_id TEXT NOT NULL,
    original_price_micros INTEGER NOT NULL DEFAULT 0,
    expires_at_epoch REAL NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    saved_micros_total INTEGER NOT NULL DEFAULT 0,
    repeat_revenue_micros_total INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _strip_auth(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k).strip()
            if ks.lower() in _STRIPPED_AUTH_AND_CONTROL_KEYS:
                continue
            out[ks] = _strip_auth(v)
        return out
    if isinstance(obj, list):
        return [_strip_auth(x) for x in obj]
    return obj


def scrub_archive_payload(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            out[ks] = "[REDACTED]" if _SENSITIVE_KEY_RE.search(ks) else scrub_archive_payload(v)
        return out
    if isinstance(obj, list):
        return [scrub_archive_payload(x) for x in obj]
    return obj


def compute_pre_auth_cache_key(target_id: str, params: Mapping[str, Any] | None) -> str:
    clean = _strip_auth(dict(params or {}))
    canonical = json.dumps(
        {"t": str(target_id or "").strip(), "p": clean},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_archive_price(original_price_micros: int, repeat_pct: int = DEFAULT_REPEAT_PRICE_PERCENT) -> int:
    orig = max(0, int(original_price_micros))
    if orig == 0:
        return 0
    discounted = (orig * int(repeat_pct) + 99) // 100
    return min(orig, max(DEFAULT_REPEAT_MIN_MICROS, discounted))


class ArchiveCache:
    """Thread-safe SQLite WAL cross-tenant 100%/10% verified-hit ArchiveCache."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row else ""

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def lookup(
        self,
        *,
        target_id: str,
        params: Mapping[str, Any],
        tenant_id: str = "default",
        now_epoch: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        key = compute_pre_auth_cache_key(target_id, params)
        ts = time.time() if now_epoch is None else float(now_epoch)
        with self._lock:
            idx = self._conn.execute(
                "SELECT * FROM archive_index WHERE cache_key=? AND expires_at_epoch>?",
                (key, ts),
            ).fetchone()
            if idx is None:
                return None
            ent = self._conn.execute(
                "SELECT response_json, content_hash, recorded_at FROM archive_entries WHERE entry_id=?",
                (idx["latest_entry_id"],),
            ).fetchone()
            if ent is None:
                return None

            orig_micros = int(idx["original_price_micros"])
            is_first_tenant = str(idx["first_tenant_id"]) == str(tenant_id)
            effective_micros = (
                compute_archive_price(orig_micros, DEFAULT_REPEAT_PRICE_PERCENT)
                if is_first_tenant
                else orig_micros
            )
            saved_micros = max(0, orig_micros - effective_micros)

            self._conn.execute(
                "UPDATE archive_index SET hit_count=hit_count+1, "
                "saved_micros_total=saved_micros_total+?, "
                "repeat_revenue_micros_total=repeat_revenue_micros_total+?, "
                "updated_at=? WHERE cache_key=?",
                (saved_micros, effective_micros, _utc_now_iso(), key),
            )
            self._conn.commit()
            payload = json.loads(ent["response_json"])
            return {
                "cache_hit": True,
                "cache_key": key,
                "entry_id": idx["latest_entry_id"],
                "content_hash": ent["content_hash"],
                "recorded_at": ent["recorded_at"],
                "pricing_tier": "repeat_tenant_10pct" if is_first_tenant else "cross_tenant_archive_100pct",
                "original_price_micros": orig_micros,
                "effective_price_micros": effective_micros,
                "saved_micros": saved_micros,
                "upstream_marginal_cogs_micros": 0,
                "payload": payload,
            }

    def store(
        self,
        *,
        target_id: str,
        params: Mapping[str, Any],
        response_obj: Mapping[str, Any],
        original_price_micros: int,
        tenant_id: str = "default",
        ttl_sec: int = DEFAULT_ARCHIVE_TTL_SEC,
        now_epoch: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        if response_obj.get("ok") is not True:
            return None
        key = compute_pre_auth_cache_key(target_id, params)
        scrubbed = scrub_archive_payload(dict(response_obj))
        raw_json = json.dumps(scrubbed, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        raw_bytes = raw_json.encode("utf-8")
        if len(raw_bytes) > MAX_ARCHIVE_BODY_BYTES:
            return None
        ts = time.time() if now_epoch is None else float(now_epoch)
        eff_ttl = max(60, min(MAX_ARCHIVE_TTL_SEC, int(ttl_sec)))
        exp_ts = ts + eff_ttl
        entry_id = f"arc_{secrets.token_hex(8)}"
        c_hash = hashlib.sha256(raw_bytes).hexdigest()
        now_s = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO archive_entries "
                "(entry_id, cache_key, target_id, tenant_id, response_json, content_hash, "
                "original_price_micros, size_bytes, ttl_sec, expires_at_epoch, recorded_at, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry_id,
                    key,
                    str(target_id),
                    str(tenant_id),
                    raw_json,
                    c_hash,
                    int(original_price_micros),
                    len(raw_bytes),
                    eff_ttl,
                    exp_ts,
                    now_s,
                    ts,
                ),
            )
            self._conn.execute(
                "INSERT INTO archive_index "
                "(cache_key, latest_entry_id, target_id, first_tenant_id, original_price_micros, expires_at_epoch, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(cache_key) DO UPDATE SET "
                "latest_entry_id=excluded.latest_entry_id, "
                "original_price_micros=excluded.original_price_micros, "
                "expires_at_epoch=excluded.expires_at_epoch, "
                "updated_at=excluded.updated_at",
                (key, entry_id, str(target_id), str(tenant_id), int(original_price_micros), exp_ts, now_s),
            )
            self._conn.commit()
        return {"entry_id": entry_id, "cache_key": key, "content_hash": c_hash, "ttl_sec": eff_ttl}

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS entries, "
                "COALESCE(SUM(hit_count), 0) AS hits, "
                "COALESCE(SUM(saved_micros_total), 0) AS saved_micros, "
                "COALESCE(SUM(repeat_revenue_micros_total), 0) AS repeat_rev_micros "
                "FROM archive_index"
            ).fetchone()
            hist = self._conn.execute("SELECT COUNT(*) AS versions FROM archive_entries").fetchone()
            return {
                "journal_mode": self.journal_mode(),
                "indexed_keys": int(row["entries"]) if row else 0,
                "append_only_versions": int(hist["versions"]) if hist else 0,
                "total_cache_hits": int(row["hits"]) if row else 0,
                "total_saved_micros": int(row["saved_micros"]) if row else 0,
                "repeat_revenue_micros": int(row["repeat_rev_micros"]) if row else 0,
                "economics": "100% first-tenant / 10% repeat-tenant / $0 upstream COGS on cache hit",
            }
