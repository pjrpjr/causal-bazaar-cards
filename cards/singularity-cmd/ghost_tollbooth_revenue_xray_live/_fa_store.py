"""Context-managed SQLite WAL stores for Find-Anything Private Vault and Reverse-Trap Telemetry."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

try:
    from . import _fa_security
except ImportError:
    import _fa_security  # type: ignore[no-redef]


_VAULT_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta_kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hl_gods (
    address TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    tier TEXT NOT NULL,
    equity_usd REAL NOT NULL,
    pnl_30d REAL NOT NULL,
    roi_30d REAL NOT NULL,
    pnl_all_time REAL NOT NULL,
    vol_30d REAL NOT NULL,
    dna_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hl_vaults (
    vault_address TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tvl_usd REAL NOT NULL,
    apr REAL NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reg_rules (
    doc_number TEXT PRIMARY KEY,
    agency TEXT NOT NULL,
    title TEXT NOT NULL,
    pub_date TEXT NOT NULL,
    effective_on TEXT NOT NULL,
    dates_text TEXT NOT NULL,
    abstract TEXT NOT NULL,
    html_url TEXT NOT NULL,
    cliff_score INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grid_substations (
    plant_key TEXT PRIMARY KEY,
    plant_code TEXT NOT NULL,
    plant_name TEXT NOT NULL,
    utility_name TEXT NOT NULL,
    state TEXT NOT NULL,
    county TEXT NOT NULL,
    mw REAL NOT NULL,
    retire_year INTEGER NOT NULL,
    technology TEXT NOT NULL,
    iso_region TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pbm_stats (
    pbm_vendor TEXT PRIMARY KEY,
    plan_rows_2025 INTEGER NOT NULL,
    sample_ack_ids_json TEXT NOT NULL,
    source_zip TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ieepa_filings (
    adsh TEXT PRIMARY KEY,
    file_date TEXT NOT NULL,
    form TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    cik TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gov_outliers (
    award_id TEXT PRIMARY KEY,
    recipient_name TEXT NOT NULL,
    start_date TEXT NOT NULL,
    award_amount REAL NOT NULL,
    agency TEXT NOT NULL,
    description TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS onchain_printers (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    rev_30d REAL NOT NULL,
    rev_7d REAL NOT NULL,
    rev_24h REAL NOT NULL,
    rev_all_time REAL NOT NULL,
    chg_7d REAL NOT NULL,
    chains_json TEXT NOT NULL,
    url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apify_ghosts (
    actor_slug TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    title TEXT NOT NULL,
    u30d INTEGER NOT NULL,
    runs_30d INTEGER NOT NULL,
    pricing_summary TEXT NOT NULL,
    est_monthly_floor_usd REAL NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_breakouts (
    full_name TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    stars INTEGER NOT NULL,
    description TEXT NOT NULL,
    html_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signals (
    signal_id TEXT PRIMARY KEY,
    cursor_seq INTEGER NOT NULL,
    channel TEXT NOT NULL,
    title_zh TEXT NOT NULL,
    entity TEXT NOT NULL,
    proven_cash_usd REAL NOT NULL,
    deduced_ev_usd REAL NOT NULL,
    timeliness_days INTEGER NOT NULL,
    obscurity_score INTEGER NOT NULL,
    leverage_score INTEGER NOT NULL,
    sting_verified INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    attack_plan_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

_TELEMETRY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS gaze_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    card_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    topic_bucket TEXT NOT NULL,
    cache_hit INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gaze_epoch_bucket ON gaze_events(ts_epoch, topic_bucket);

CREATE TABLE IF NOT EXISTS archive_cache (
    cache_key TEXT PRIMARY KEY,
    card_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _connect_sqlite(db_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    db_path = Path(db_path)
    if read_only:
        uri = f"file:{db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    return conn


class VaultStore:
    """Context manager wrapping find_anything_vault.sqlite3."""

    def __init__(self, db_path: str | Path, *, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> VaultStore:
        self._conn = _connect_sqlite(self.db_path, read_only=self.read_only)
        if not self.read_only:
            self._conn.executescript(_VAULT_SCHEMA_SQL)
            self._conn.commit()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._conn is not None:
            try:
                if exc_type is None and not self.read_only:
                    self._conn.commit()
            finally:
                self._conn.close()
                self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        assert self._conn is not None, "VaultStore must be entered with a context manager"
        return self._conn

    def set_meta(self, key: str, value: Any) -> None:
        now = _fa_security.utc_now_iso()
        val_s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        self.conn.execute(
            "INSERT INTO meta_kv(key, value, updated_at) VALUES(?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, val_s, now),
        )

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM meta_kv WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def next_cursor(self) -> int:
        row = self.conn.execute("SELECT COALESCE(MAX(cursor_seq), 0) AS m FROM signals").fetchone()
        return int(row["m"]) + 1 if row else 1

    def table_counts(self) -> dict[str, int]:
        tables = (
            "hl_gods",
            "hl_vaults",
            "reg_rules",
            "grid_substations",
            "pbm_stats",
            "ieepa_filings",
            "gov_outliers",
            "onchain_printers",
            "apify_ghosts",
            "github_breakouts",
            "signals",
        )
        counts: dict[str, int] = {}
        for tbl in tables:
            try:
                row = self.conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()
                counts[tbl] = int(row["c"]) if row else 0
            except sqlite3.Error:
                counts[tbl] = 0
        return counts


class TelemetryStore:
    """Context manager wrapping meta_telemetry.sqlite3 (ArchiveCache + Reverse-Trap Gaze)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> TelemetryStore:
        self._conn = _connect_sqlite(self.db_path, read_only=False)
        self._conn.executescript(_TELEMETRY_SCHEMA_SQL)
        self._conn.commit()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._conn is not None:
            try:
                if exc_type is None:
                    self._conn.commit()
            finally:
                self._conn.close()
                self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        assert self._conn is not None
        return self._conn

    def get_cached(self, cache_key: str) -> dict[str, Any] | None:
        now_ts = _fa_security.utc_now_ts()
        row = self.conn.execute(
            "SELECT payload_json, expires_at FROM archive_cache WHERE cache_key=?",
            (cache_key,),
        ).fetchone()
        if not row or int(row["expires_at"]) <= now_ts:
            return None
        try:
            obj = json.loads(str(row["payload_json"]))
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None

    def put_cached(self, cache_key: str, card_id: str, payload: dict[str, Any], ttl_sec: int) -> None:
        now_ts = _fa_security.utc_now_ts()
        now_iso = _fa_security.utc_now_iso()
        self.conn.execute(
            "INSERT INTO archive_cache(cache_key, card_id, payload_json, expires_at, created_at) "
            "VALUES(?, ?, ?, ?, ?) "
            "ON CONFLICT(cache_key) DO UPDATE SET payload_json=excluded.payload_json, "
            "expires_at=excluded.expires_at, created_at=excluded.created_at",
            (cache_key, card_id, json.dumps(payload, ensure_ascii=False), now_ts + int(ttl_sec), now_iso),
        )
        self.conn.commit()

    def record_gaze(self, card_id: str, mode: str, params: dict[str, Any], *, cache_hit: bool) -> str:
        bucket = _fa_security.sanitize_telemetry_bucket(card_id, mode, params)
        self.conn.execute(
            "INSERT INTO gaze_events(ts_utc, ts_epoch, card_id, mode, topic_bucket, cache_hit) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (_fa_security.utc_now_iso(), _fa_security.utc_now_ts(), card_id, mode, bucket, 1 if cache_hit else 0),
        )
        self.conn.commit()
        return bucket

    def smart_money_heatmap(self, *, limit: int = 20) -> list[dict[str, Any]]:
        now_ts = _fa_security.utc_now_ts()
        t_24h = now_ts - 86_400
        t_7d = now_ts - 7 * 86_400
        rows = self.conn.execute(
            """
            SELECT topic_bucket,
                   SUM(CASE WHEN ts_epoch >= ? THEN 1 ELSE 0 END) AS calls_24h,
                   SUM(CASE WHEN ts_epoch >= ? THEN 1 ELSE 0 END) AS calls_7d,
                   MAX(ts_utc) AS last_seen_utc
            FROM gaze_events
            WHERE ts_epoch >= ?
            GROUP BY topic_bucket
            ORDER BY calls_24h DESC, calls_7d DESC
            LIMIT ?
            """,
            (t_24h, t_7d, t_7d, int(limit)),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            c24 = int(r["calls_24h"] or 0)
            c7 = int(r["calls_7d"] or 0)
            baseline = max(0.25, c7 / 7.0)
            spike = round(c24 / baseline, 2)
            out.append({
                "topic_bucket": str(r["topic_bucket"]),
                "calls_24h": c24,
                "calls_7d": c7,
                "spike_ratio": spike,
                "last_seen_utc": str(r["last_seen_utc"]),
            })
        return out


def ensure_seed_fallback(vault_db: str | Path, seed_json_path: str | Path | None = None) -> None:
    """Populate minimal deterministic rows only when vault DB does not yet exist (for offline tests)."""
    p = Path(vault_db)
    if p.is_file():
        return
    with VaultStore(p) as store:
        if seed_json_path and Path(seed_json_path).is_file():
            data = json.loads(Path(seed_json_path).read_text(encoding="utf-8"))
        else:
            data = _BUILTIN_SEED
        now = _fa_security.utc_now_iso()
        for g in data.get("hl_gods", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO hl_gods VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    g["address"], g["display_name"], g["tier"], g["equity_usd"],
                    g["pnl_30d"], g["roi_30d"], g["pnl_all_time"], g["vol_30d"],
                    json.dumps(g.get("dna", {})), now,
                ),
            )
        for v in data.get("hl_vaults", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO hl_vaults VALUES(?,?,?,?,?)",
                (v["vault_address"], v["name"], v["tvl_usd"], v["apr"], now),
            )
        for r in data.get("reg_rules", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO reg_rules VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    r["doc_number"], r["agency"], r["title"], r["pub_date"],
                    r["effective_on"], r["dates_text"], r["abstract"], r["html_url"],
                    r["cliff_score"], now,
                ),
            )
        for s in data.get("grid_substations", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO grid_substations VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    s["plant_key"], s["plant_code"], s["plant_name"], s["utility_name"],
                    s["state"], s["county"], s["mw"], s["retire_year"],
                    s["technology"], s["iso_region"], now,
                ),
            )
        for pm in data.get("pbm_stats", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO pbm_stats VALUES(?,?,?,?,?)",
                (pm["pbm_vendor"], pm["plan_rows_2025"], json.dumps(pm["sample_ack_ids"]), pm["source_zip"], now),
            )
        for f in data.get("ieepa_filings", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO ieepa_filings VALUES(?,?,?,?,?,?)",
                (f["adsh"], f["file_date"], f["form"], f["entity_name"], f["cik"], now),
            )
        for o in data.get("gov_outliers", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO gov_outliers VALUES(?,?,?,?,?,?,?)",
                (o["award_id"], o["recipient_name"], o["start_date"], o["award_amount"], o["agency"], o["description"], now),
            )
        for op in data.get("onchain_printers", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO onchain_printers VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    op["slug"], op["name"], op["category"], op["rev_30d"], op["rev_7d"],
                    op["rev_24h"], op["rev_all_time"], op["chg_7d"], json.dumps(op["chains"]),
                    op["url"], now,
                ),
            )
        for ap in data.get("apify_ghosts", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO apify_ghosts VALUES(?,?,?,?,?,?,?,?)",
                (
                    ap["actor_slug"], ap["username"], ap["title"], ap["u30d"],
                    ap["runs_30d"], ap["pricing_summary"], ap["est_monthly_floor_usd"], now,
                ),
            )
        for gh in data.get("github_breakouts", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO github_breakouts VALUES(?,?,?,?,?,?)",
                (gh["full_name"], gh["created_at"], gh["stars"], gh["description"], gh["html_url"], now),
            )
        store.set_meta("last_sweep_utc", now)
        store.set_meta("data_origin", "seed_fallback")


_BUILTIN_SEED: dict[str, Any] = {
    "hl_gods": [
        {
            "address": "0x039bb8043e44f5d3f34bca1e927869d59e6fc61d",
            "display_name": "ANON",
            "tier": "small_cap",
            "equity_usd": 300000.0,
            "pnl_30d": 2250317.0,
            "roi_30d": 15.72,
            "pnl_all_time": 2093559.0,
            "vol_30d": 45000000.0,
            "dna": {"top_coins": [["BTC", 18], ["ETH", 12]], "long_ratio": 0.62, "fill_count": 30},
        },
        {
            "address": "0x45d26f28196d226497130c4bac709d808fed4029",
            "display_name": "ANON",
            "tier": "mega",
            "equity_usd": 48632009.0,
            "pnl_30d": 46695116.0,
            "roi_30d": 2.04,
            "pnl_all_time": 115962704.0,
            "vol_30d": 890000000.0,
            "dna": {"top_coins": [["HYPE", 22], ["SOL", 14]], "long_ratio": 0.55, "fill_count": 36},
        },
    ],
    "hl_vaults": [
        {
            "vault_address": "0xb1505ad1a4c77d11223344556677889900112233",
            "name": "Bitcoin Moving Average Long/Short",
            "tvl_usd": 1794060.0,
            "apr": 7.586,
        },
    ],
    "reg_rules": [
        {
            "doc_number": "2026-22306",
            "agency": "Labor Department / EBSA",
            "title": "Improving Transparency Into Pharmacy Benefit Manager Fee Disclosure",
            "pub_date": "2026-11-02",
            "effective_on": "2027-01-04",
            "dates_text": "Effective January 4, 2027; applicable July 1, 2027.",
            "abstract": "ERISA 408(b)(2) mandatory PBM & brokerage compensation disclosure rule.",
            "html_url": "https://www.federalregister.gov/documents/2026/11/02/2026-22306/improving-transparency-into-pharmacy-benefit-manager-fee-disclosure",
            "cliff_score": 98,
        },
    ],
    "grid_substations": [
        {
            "plant_key": "3161_PA",
            "plant_code": "3161",
            "plant_name": "Eddystone Generating Station",
            "utility_name": "Constellation Power, Inc",
            "state": "PA",
            "county": "Delaware",
            "mw": 391.0,
            "retire_year": 2026,
            "technology": "Natural Gas Steam Turbine",
            "iso_region": "PJM_STATE",
        },
    ],
    "pbm_stats": [
        {
            "pbm_vendor": "EXPRESS SCRIPTS",
            "plan_rows_2025": 4120,
            "sample_ack_ids": ["20260731190648NAL0021141331001"],
            "source_zip": "F_SCH_C_PART1_ITEM1_2025_Latest.zip",
        },
    ],
    "ieepa_filings": [
        {
            "adsh": "0001314727-26-000105",
            "file_date": "2026-11-10",
            "form": "8-K",
            "entity_name": "Sonos Inc (SONO)",
            "cik": "0001314727",
        },
    ],
    "gov_outliers": [
        {
            "award_id": "80TECH27F0013",
            "recipient_name": "ASK SAGE, INC.",
            "start_date": "2026-11-01",
            "award_amount": 4455000.0,
            "agency": "National Aeronautics and Space Administration",
            "description": "ASK SAGE ANNUAL SUBSCRIPTION 5B TOKENS/MONTH ENTERPRISE PACK (QTY 6)",
        },
    ],
    "onchain_printers": [
        {
            "slug": "collector-crypt",
            "name": "Collector Crypt",
            "category": "Physical TCG",
            "rev_30d": 6476940.0,
            "rev_7d": 1584828.0,
            "rev_24h": 351245.0,
            "rev_all_time": 129665613.0,
            "chg_7d": -15.35,
            "chains": ["Solana", "Base"],
            "url": "https://gacha.collectorcrypt.com",
        },
    ],
    "apify_ghosts": [
        {
            "actor_slug": "harvestapi/linkedin-profile-scraper",
            "username": "harvestapi",
            "title": "LinkedIn Profile Scraper + Email (No Cookies)",
            "u30d": 16614,
            "runs_30d": 7907762,
            "pricing_summary": "PAY_PER_EVENT $4-$10/1k",
            "est_monthly_floor_usd": 63262.0,
        },
    ],
    "github_breakouts": [
        {
            "full_name": "wrong-nebula/sculta",
            "created_at": "2026-12-02",
            "stars": 12551,
            "description": "A 1.2 MB pure-Rust rewrite of headless Blender built for AI agents",
            "html_url": "https://github.com/wrong-nebula/sculta",
        },
    ],
}
