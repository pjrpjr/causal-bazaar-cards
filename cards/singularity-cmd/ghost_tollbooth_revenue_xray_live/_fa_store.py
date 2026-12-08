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

CREATE TABLE IF NOT EXISTS pbm_sponsors (
    ack_id TEXT PRIMARY KEY,
    sponsor_name TEXT NOT NULL,
    ein TEXT NOT NULL,
    participants INTEGER NOT NULL,
    pbm_vendor TEXT NOT NULL,
    direct_comp_usd REAL NOT NULL,
    admin_name TEXT NOT NULL,
    admin_phone TEXT NOT NULL,
    state TEXT NOT NULL,
    city TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ieepa_residuals (
    adsh TEXT PRIMARY KEY,
    ticker TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    cik TEXT NOT NULL,
    form TEXT NOT NULL,
    file_date TEXT NOT NULL,
    refund_claimed_usd REAL,
    factory_payable_usd REAL,
    unbooked_usd REAL,
    market_cap_usd REAL,
    refund_to_mcap_ratio REAL,
    has_factory_clause INTEGER NOT NULL DEFAULT 0,
    customer_refund_program_flag INTEGER NOT NULL DEFAULT 0,
    customer_refund_usd REAL,
    ieepa_sentence TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL,
    filing_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS form_adv_d_stealth (
    filing_key TEXT PRIMARY KEY,
    filing_type TEXT NOT NULL,
    cik_or_crd TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    state TEXT NOT NULL,
    employees INTEGER,
    amount_usd REAL,
    amount_kind TEXT NOT NULL,
    cash_per_employee REAL,
    website TEXT NOT NULL,
    key_person TEXT NOT NULL,
    fund_type TEXT NOT NULL,
    file_date TEXT NOT NULL,
    source_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bankruptcy_claims (
    claim_key TEXT PRIMARY KEY,
    cik TEXT NOT NULL,
    ticker TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    form TEXT NOT NULL,
    file_date TEXT NOT NULL,
    signal_kind TEXT NOT NULL,
    snippet TEXT NOT NULL,
    filing_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gravity_anomalies (
    anomaly_key TEXT PRIMARY KEY,
    source_table TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    ticker_or_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    cash_usd REAL,
    cash_period TEXT NOT NULL,
    headcount INTEGER,
    headcount_source TEXT NOT NULL,
    cash_per_employee REAL,
    hn_hits_90d INTEGER,
    gdelt_articles_90d INTEGER,
    news_hits_90d INTEGER,
    media_mentions_90d INTEGER,
    silence_score REAL,
    idiot_index REAL,
    omega_alpha REAL,
    evidence_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS supply_chain_links (
    link_id TEXT PRIMARY KEY,
    importer_name TEXT NOT NULL,
    importer_slug TEXT NOT NULL,
    ticker TEXT NOT NULL,
    supplier_name TEXT NOT NULL,
    supplier_slug TEXT NOT NULL,
    supplier_country TEXT NOT NULL,
    supplier_country_code TEXT NOT NULL,
    supplier_city TEXT NOT NULL,
    total_shipments INTEGER,
    shipments_12m INTEGER,
    total_weight_kg REAL,
    total_teu REAL,
    hs_codes_json TEXT NOT NULL,
    product_descriptions TEXT NOT NULL,
    sample_bols_json TEXT NOT NULL,
    provider TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS federated_budget_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    provider TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    target_key TEXT NOT NULL,
    est_micros INTEGER NOT NULL,
    charged_micros INTEGER NOT NULL,
    outcome TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fed_budget_epoch ON federated_budget_ledger(ts_epoch);

CREATE TABLE IF NOT EXISTS enrichment_cache (
    cache_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sec_item402_blowups (
    adsh TEXT PRIMARY KEY,
    ticker TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    cik TEXT NOT NULL,
    form TEXT NOT NULL,
    file_date TEXT NOT NULL,
    item_code TEXT NOT NULL,
    market_cap_usd REAL,
    snippet TEXT NOT NULL,
    filing_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fda_prv_residuals (
    ticker TEXT PRIMARY KEY,
    entity_name TEXT NOT NULL,
    drug_name TEXT NOT NULL,
    pdufa_date TEXT NOT NULL,
    market_cap_usd REAL,
    est_prv_usd REAL,
    prv_to_mcap_ratio REAL,
    redteam_status TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS japan_ma_deals (
    deal_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    title_ja TEXT NOT NULL,
    category TEXT NOT NULL,
    region TEXT NOT NULL,
    ask_price_jpy REAL NOT NULL,
    ask_price_usd REAL NOT NULL,
    revenue_jpy_low REAL,
    profit_jpy_low REAL,
    profit_multiple REAL,
    employees_text TEXT NOT NULL,
    reason_ja TEXT NOT NULL,
    url TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    profit_status TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cn_1688_benchmarks (
    item_id TEXT PRIMARY KEY,
    query_term TEXT NOT NULL,
    related_ticker TEXT NOT NULL,
    supplier_name TEXT NOT NULL,
    product_title TEXT NOT NULL,
    province_city TEXT NOT NULL,
    unit_price_cny REAL,
    unit_price_usd REAL,
    moq INTEGER,
    us_benchmark_usd REAL,
    crossborder_idiot_index REAL,
    source_url TEXT NOT NULL,
    provider TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    us_benchmark_title TEXT,
    us_benchmark_url TEXT,
    match_rationale TEXT
);

CREATE TABLE IF NOT EXISTS eu_es_tenders (
    notice_id TEXT PRIMARY KEY,
    country_code TEXT NOT NULL,
    pub_date TEXT NOT NULL,
    title_local TEXT NOT NULL,
    lang_code TEXT NOT NULL,
    est_value_eur REAL,
    est_value_usd REAL,
    cpv_code TEXT NOT NULL,
    buyer_name TEXT NOT NULL DEFAULT '',
    buyer_city TEXT NOT NULL DEFAULT '',
    notice_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ad_burn_targets (
    burn_id TEXT PRIMARY KEY,
    brand_name TEXT NOT NULL,
    query_term TEXT NOT NULL,
    page_name TEXT NOT NULL,
    landing_url TEXT NOT NULL,
    landing_domain TEXT NOT NULL,
    active_ads_count INTEGER NOT NULL,
    oldest_ad_start TEXT NOT NULL,
    max_burn_days INTEGER NOT NULL,
    ad_copy_sample TEXT NOT NULL,
    autopsied_flag INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hl_consensus_alerts (
    alert_id TEXT PRIMARY KEY,
    ts_utc TEXT NOT NULL,
    active_whales_probed INTEGER NOT NULL,
    aligned_direction TEXT NOT NULL,
    aligned_count INTEGER NOT NULL,
    alignment_ratio REAL NOT NULL,
    total_notional_usd REAL NOT NULL,
    total_upnl_usd REAL NOT NULL,
    outlier_trades_json TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS autopsy_reports (
    target_host TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    js_files_scanned INTEGER NOT NULL,
    api_routes_json TEXT NOT NULL,
    feature_flags_json TEXT NOT NULL,
    public_configs_json TEXT NOT NULL,
    outsourced_stack_json TEXT NOT NULL,
    unit_econ_constants_json TEXT NOT NULL,
    wayback_pricing_json TEXT NOT NULL,
    clone_blueprint_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    wasm_analysis_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS redteam_kills (
    kill_id TEXT PRIMARY KEY,
    target_key TEXT NOT NULL,
    channel TEXT NOT NULL,
    title TEXT NOT NULL,
    killed_by_knife TEXT NOT NULL,
    kill_reason TEXT NOT NULL,
    primary_source_evidence TEXT NOT NULL,
    killed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kill_packets (
    packet_id TEXT PRIMARY KEY,
    blood_score INTEGER NOT NULL,
    channel TEXT NOT NULL,
    target_inbox TEXT NOT NULL,
    title_zh TEXT NOT NULL,
    entity TEXT NOT NULL,
    money_anatomy_json TEXT NOT NULL,
    live_target_roster_json TEXT NOT NULL,
    attack_blueprint_json TEXT NOT NULL,
    redteam_verdict_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entity_nodes (
    node_id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL,
    label TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entity_edges (
    edge_id TEXT PRIMARY KEY,
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    weight REAL NOT NULL,
    evidence_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collisions (
    collision_id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    blood_score INTEGER NOT NULL,
    hop_count INTEGER NOT NULL,
    title_zh TEXT NOT NULL,
    path_nodes_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    recommended_inbox TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    causal_chain_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS polymarket_anomalies (
    market_id TEXT PRIMARY KEY,
    question TEXT NOT NULL,
    slug TEXT NOT NULL,
    volume_usd REAL,
    liquidity_usd REAL,
    yes_price REAL,
    spread_bps REAL,
    end_date TEXT NOT NULL DEFAULT '',
    anomaly_kind TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ct_subdomain_spikes (
    host TEXT PRIMARY KEY,
    root_domain TEXT NOT NULL,
    new_subdomains_30d INTEGER NOT NULL DEFAULT 0,
    sample_subdomains_json TEXT NOT NULL DEFAULT '[]',
    cert_count_30d INTEGER NOT NULL DEFAULT 0,
    source_url TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensor_weights (
    channel TEXT PRIMARY KEY,
    weight REAL NOT NULL,
    redteam_survival_rate REAL,
    sibling_hits INTEGER NOT NULL DEFAULT 0,
    bazaar_paid_calls INTEGER NOT NULL DEFAULT 0,
    external_usd REAL NOT NULL DEFAULT 0.0,
    rationale TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_query_log (
    query_id TEXT PRIMARY KEY,
    ts_utc TEXT NOT NULL,
    caller_session TEXT NOT NULL,
    tool_or_cmd TEXT NOT NULL,
    raw_target TEXT NOT NULL,
    canonical_node_id TEXT NOT NULL,
    matched_edges_count INTEGER NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bounty_watches (
    watch_id TEXT PRIMARY KEY,
    owner_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    rule_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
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


def _migrate_vault_schema(conn: sqlite3.Connection) -> None:
    """Safely migrate legacy v2 tables (e.g. nullable IEEPA amounts) without losing existing rows."""
    cols = {
        str(r["name"]): dict(r)
        for r in conn.execute("PRAGMA table_info(ieepa_residuals)").fetchall()
    }
    needs_rebuild = bool(
        cols
        and (
            "customer_refund_program_flag" not in cols
            or int(cols.get("refund_claimed_usd", {}).get("notnull") or 0) == 1
        )
    )
    if needs_rebuild:
        has_cust_flag = "customer_refund_program_flag" in cols
        has_cust_usd = "customer_refund_usd" in cols
        has_sent = "ieepa_sentence" in cols
        conn.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS ieepa_residuals_v3 (
                adsh TEXT PRIMARY KEY,
                ticker TEXT NOT NULL,
                entity_name TEXT NOT NULL,
                cik TEXT NOT NULL,
                form TEXT NOT NULL,
                file_date TEXT NOT NULL,
                refund_claimed_usd REAL,
                factory_payable_usd REAL,
                unbooked_usd REAL,
                market_cap_usd REAL,
                refund_to_mcap_ratio REAL,
                has_factory_clause INTEGER NOT NULL DEFAULT 0,
                customer_refund_program_flag INTEGER NOT NULL DEFAULT 0,
                customer_refund_usd REAL,
                ieepa_sentence TEXT NOT NULL DEFAULT '',
                snippet TEXT NOT NULL,
                filing_url TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT OR REPLACE INTO ieepa_residuals_v3 (
                adsh, ticker, entity_name, cik, form, file_date,
                refund_claimed_usd, factory_payable_usd, unbooked_usd,
                market_cap_usd, refund_to_mcap_ratio, has_factory_clause,
                customer_refund_program_flag, customer_refund_usd, ieepa_sentence,
                snippet, filing_url, updated_at
            )
            SELECT
                adsh, ticker, entity_name, cik, form, file_date,
                NULLIF(refund_claimed_usd, 0.0), NULLIF(factory_payable_usd, 0.0), NULLIF(unbooked_usd, 0.0),
                NULLIF(market_cap_usd, 0.0), NULLIF(refund_to_mcap_ratio, 0.0), has_factory_clause,
                {"customer_refund_program_flag" if has_cust_flag else "0"},
                {"customer_refund_usd" if has_cust_usd else "NULL"},
                {"ieepa_sentence" if has_sent else "''"},
                snippet, filing_url, updated_at
            FROM ieepa_residuals;
            DROP TABLE ieepa_residuals;
            ALTER TABLE ieepa_residuals_v3 RENAME TO ieepa_residuals;
            """
        )
    jp_cols = list(conn.execute("PRAGMA table_info(japan_ma_deals)").fetchall())
    jp_col_names = {str(c["name"]) for c in jp_cols}
    if jp_cols and any(int(c["notnull"] or 0) == 1 and c["name"] in ("revenue_jpy_low", "profit_jpy_low", "profit_multiple") for c in jp_cols):
        has_pstatus = "profit_status" in jp_col_names
        conn.executescript(
            f"""
            CREATE TABLE japan_ma_deals_v3 (
                deal_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                title_ja TEXT NOT NULL,
                category TEXT NOT NULL,
                region TEXT NOT NULL,
                ask_price_jpy REAL NOT NULL,
                ask_price_usd REAL NOT NULL,
                revenue_jpy_low REAL,
                profit_jpy_low REAL,
                profit_multiple REAL,
                employees_text TEXT NOT NULL,
                reason_ja TEXT NOT NULL,
                url TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                profit_status TEXT NOT NULL DEFAULT ''
            );
            INSERT OR REPLACE INTO japan_ma_deals_v3(
                deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd,
                revenue_jpy_low, profit_jpy_low, profit_multiple, employees_text, reason_ja, url, updated_at, profit_status
            )
            SELECT
                deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd,
                CASE WHEN revenue_jpy_low < 0 THEN NULL ELSE revenue_jpy_low END,
                CASE WHEN profit_jpy_low <= 0 THEN NULL ELSE profit_jpy_low END,
                CASE WHEN profit_multiple >= 98.0 OR profit_jpy_low <= 0 THEN NULL ELSE profit_multiple END,
                employees_text, reason_ja, url, updated_at,
                {"profit_status" if has_pstatus else "''"}
            FROM japan_ma_deals;
            DROP TABLE japan_ma_deals;
            ALTER TABLE japan_ma_deals_v3 RENAME TO japan_ma_deals;
            """
        )
    elif jp_cols and "profit_status" not in jp_col_names:
        conn.execute("ALTER TABLE japan_ma_deals ADD COLUMN profit_status TEXT NOT NULL DEFAULT ''")

    eu_cols = {str(c["name"]) for c in conn.execute("PRAGMA table_info(eu_es_tenders)").fetchall()}
    if eu_cols:
        if "buyer_name" not in eu_cols:
            conn.execute("ALTER TABLE eu_es_tenders ADD COLUMN buyer_name TEXT NOT NULL DEFAULT ''")
        if "buyer_city" not in eu_cols:
            conn.execute("ALTER TABLE eu_es_tenders ADD COLUMN buyer_city TEXT NOT NULL DEFAULT ''")

    cn_cols = {str(c["name"]) for c in conn.execute("PRAGMA table_info(cn_1688_benchmarks)").fetchall()}
    if cn_cols:
        if "us_benchmark_title" not in cn_cols:
            conn.execute("ALTER TABLE cn_1688_benchmarks ADD COLUMN us_benchmark_title TEXT")
        if "us_benchmark_url" not in cn_cols:
            conn.execute("ALTER TABLE cn_1688_benchmarks ADD COLUMN us_benchmark_url TEXT")
        if "match_rationale" not in cn_cols:
            conn.execute("ALTER TABLE cn_1688_benchmarks ADD COLUMN match_rationale TEXT")

    au_cols = {str(c["name"]) for c in conn.execute("PRAGMA table_info(autopsy_reports)").fetchall()}
    if au_cols and "wasm_analysis_json" not in au_cols:
        conn.execute("ALTER TABLE autopsy_reports ADD COLUMN wasm_analysis_json TEXT NOT NULL DEFAULT '[]'")

    col_cols = {str(c["name"]) for c in conn.execute("PRAGMA table_info(collisions)").fetchall()}
    if col_cols and "causal_chain_json" not in col_cols:
        conn.execute("ALTER TABLE collisions ADD COLUMN causal_chain_json TEXT NOT NULL DEFAULT '[]'")

    s402_cols = list(conn.execute("PRAGMA table_info(sec_item402_blowups)").fetchall())
    if s402_cols and any(int(c["notnull"] or 0) == 1 and str(c["name"]) == "market_cap_usd" for c in s402_cols):
        conn.executescript(
            """
            CREATE TABLE sec_item402_blowups_v3 (
                adsh TEXT PRIMARY KEY,
                ticker TEXT NOT NULL,
                entity_name TEXT NOT NULL,
                cik TEXT NOT NULL,
                form TEXT NOT NULL,
                file_date TEXT NOT NULL,
                item_code TEXT NOT NULL,
                market_cap_usd REAL,
                snippet TEXT NOT NULL,
                filing_url TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT OR REPLACE INTO sec_item402_blowups_v3(
                adsh, ticker, entity_name, cik, form, file_date, item_code,
                market_cap_usd, snippet, filing_url, updated_at
            )
            SELECT
                adsh, ticker, entity_name, cik, form, file_date, item_code,
                CASE WHEN market_cap_usd <= 0 THEN NULL ELSE market_cap_usd END,
                snippet, filing_url, updated_at
            FROM sec_item402_blowups;
            DROP TABLE sec_item402_blowups;
            ALTER TABLE sec_item402_blowups_v3 RENAME TO sec_item402_blowups;
            """
        )

    prv_cols = list(conn.execute("PRAGMA table_info(fda_prv_residuals)").fetchall())
    if prv_cols and any(
        int(c["notnull"] or 0) == 1 and str(c["name"]) in ("market_cap_usd", "est_prv_usd", "prv_to_mcap_ratio")
        for c in prv_cols
    ):
        conn.executescript(
            """
            CREATE TABLE fda_prv_residuals_v3 (
                ticker TEXT PRIMARY KEY,
                entity_name TEXT NOT NULL,
                drug_name TEXT NOT NULL,
                pdufa_date TEXT NOT NULL,
                market_cap_usd REAL,
                est_prv_usd REAL,
                prv_to_mcap_ratio REAL,
                redteam_status TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT OR REPLACE INTO fda_prv_residuals_v3(
                ticker, entity_name, drug_name, pdufa_date,
                market_cap_usd, est_prv_usd, prv_to_mcap_ratio,
                redteam_status, evidence_json, updated_at
            )
            SELECT
                ticker, entity_name, drug_name, pdufa_date,
                CASE WHEN market_cap_usd <= 0 THEN NULL ELSE market_cap_usd END,
                CASE WHEN est_prv_usd <= 0 THEN NULL ELSE est_prv_usd END,
                CASE WHEN prv_to_mcap_ratio <= 0 THEN NULL ELSE prv_to_mcap_ratio END,
                redteam_status, evidence_json, updated_at
            FROM fda_prv_residuals;
            DROP TABLE fda_prv_residuals;
            ALTER TABLE fda_prv_residuals_v3 RENAME TO fda_prv_residuals;
            """
        )


class VaultStore:
    """Context manager wrapping find_anything_vault.sqlite3."""

    def __init__(self, db_path: str | Path, *, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> VaultStore:
        self._conn = _connect_sqlite(self.db_path, read_only=self.read_only)
        try:
            if not self.read_only:
                self._conn.executescript(_VAULT_SCHEMA_SQL)
                _migrate_vault_schema(self._conn)
                self._conn.commit()
        except Exception:
            self._conn.close()
            self._conn = None
            raise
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

    def upsert_polymarket_anomaly(self, record: dict[str, Any]) -> None:
        if self.read_only:
            return
        now = str(record.get("updated_at") or _fa_security.utc_now_iso())
        self.conn.execute(
            """
            INSERT INTO polymarket_anomalies(
                market_id, question, slug, volume_usd, liquidity_usd, yes_price,
                spread_bps, end_date, anomaly_kind, url, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(market_id) DO UPDATE SET
              question=excluded.question,
              slug=excluded.slug,
              volume_usd=excluded.volume_usd,
              liquidity_usd=excluded.liquidity_usd,
              yes_price=excluded.yes_price,
              spread_bps=excluded.spread_bps,
              end_date=excluded.end_date,
              anomaly_kind=excluded.anomaly_kind,
              url=excluded.url,
              updated_at=excluded.updated_at
            """,
            (
                str(record["market_id"])[:120],
                str(record.get("question") or "")[:360],
                str(record.get("slug") or "")[:180],
                float(record["volume_usd"]) if record.get("volume_usd") is not None else None,
                float(record["liquidity_usd"]) if record.get("liquidity_usd") is not None else None,
                float(record["yes_price"]) if record.get("yes_price") is not None else None,
                float(record["spread_bps"]) if record.get("spread_bps") is not None else None,
                str(record.get("end_date") or "")[:64],
                str(record.get("anomaly_kind") or "")[:64],
                str(record.get("url") or "")[:360],
                now,
            ),
        )

    def upsert_ct_subdomain_spike(self, record: dict[str, Any]) -> None:
        if self.read_only:
            return
        now = str(record.get("updated_at") or _fa_security.utc_now_iso())
        samples = record.get("sample_subdomains_json")
        if samples is None:
            samples = json.dumps(record.get("sample_subdomains") or [], ensure_ascii=False)
        elif not isinstance(samples, str):
            samples = json.dumps(samples, ensure_ascii=False)
        self.conn.execute(
            """
            INSERT INTO ct_subdomain_spikes(
                host, root_domain, new_subdomains_30d, sample_subdomains_json,
                cert_count_30d, source_url, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(host) DO UPDATE SET
              root_domain=excluded.root_domain,
              new_subdomains_30d=excluded.new_subdomains_30d,
              sample_subdomains_json=excluded.sample_subdomains_json,
              cert_count_30d=excluded.cert_count_30d,
              source_url=excluded.source_url,
              updated_at=excluded.updated_at
            """,
            (
                str(record["host"])[:180],
                str(record.get("root_domain") or "")[:140],
                int(record.get("new_subdomains_30d") or 0),
                samples,
                int(record.get("cert_count_30d") or 0),
                str(record.get("source_url") or "")[:360],
                now,
            ),
        )

    def upsert_sensor_weight(
        self,
        channel: str,
        *,
        weight: float,
        redteam_survival_rate: float | None = None,
        sibling_hits: int = 0,
        bazaar_paid_calls: int = 0,
        external_usd: float = 0.0,
        rationale: str = "",
        updated_at: str | None = None,
    ) -> None:
        if self.read_only:
            return
        now = updated_at or _fa_security.utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO sensor_weights(
                channel, weight, redteam_survival_rate, sibling_hits,
                bazaar_paid_calls, external_usd, rationale, updated_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(channel) DO UPDATE SET
              weight=excluded.weight,
              redteam_survival_rate=excluded.redteam_survival_rate,
              sibling_hits=excluded.sibling_hits,
              bazaar_paid_calls=excluded.bazaar_paid_calls,
              external_usd=excluded.external_usd,
              rationale=excluded.rationale,
              updated_at=excluded.updated_at
            """,
            (
                str(channel).strip()[:64],
                round(float(weight), 4),
                round(float(redteam_survival_rate), 4) if redteam_survival_rate is not None else None,
                int(sibling_hits),
                int(bazaar_paid_calls),
                round(float(external_usd), 4),
                str(rationale or "")[:400],
                now,
            ),
        )

    def get_sensor_weights(self) -> dict[str, dict[str, Any]]:
        try:
            rows = self.conn.execute("SELECT * FROM sensor_weights ORDER BY weight DESC, channel ASC").fetchall()
        except sqlite3.Error:
            return {}
        return {str(r["channel"]): dict(r) for r in rows}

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
            "pbm_sponsors",
            "ieepa_residuals",
            "form_adv_d_stealth",
            "bankruptcy_claims",
            "gravity_anomalies",
            "supply_chain_links",
            "sec_item402_blowups",
            "fda_prv_residuals",
            "japan_ma_deals",
            "hl_consensus_alerts",
            "autopsy_reports",
            "redteam_kills",
            "kill_packets",
            "entity_nodes",
            "entity_edges",
            "collisions",
            "session_query_log",
            "cn_1688_benchmarks",
            "eu_es_tenders",
            "ad_burn_targets",
            "bounty_watches",
            "polymarket_anomalies",
            "ct_subdomain_spikes",
            "sensor_weights",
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
        try:
            self._conn.executescript(_TELEMETRY_SCHEMA_SQL)
            self._conn.commit()
        except Exception:
            self._conn.close()
            self._conn = None
            raise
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
        for ps in data.get("pbm_sponsors", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO pbm_sponsors VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    ps["ack_id"], ps["sponsor_name"], ps["ein"], ps["participants"], ps["pbm_vendor"],
                    ps["direct_comp_usd"], ps["admin_name"], ps["admin_phone"], ps["state"], ps["city"], now,
                ),
            )
        for ir in data.get("ieepa_residuals", []):
            store.conn.execute(
                """
                INSERT OR IGNORE INTO ieepa_residuals(
                    adsh, ticker, entity_name, cik, form, file_date,
                    refund_claimed_usd, factory_payable_usd, unbooked_usd,
                    market_cap_usd, refund_to_mcap_ratio, has_factory_clause,
                    customer_refund_program_flag, customer_refund_usd, ieepa_sentence,
                    snippet, filing_url, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    ir["adsh"], ir["ticker"], ir["entity_name"], ir["cik"], ir["form"], ir["file_date"],
                    ir.get("refund_claimed_usd"), ir.get("factory_payable_usd"), ir.get("unbooked_usd"),
                    ir.get("market_cap_usd"), ir.get("refund_to_mcap_ratio"), ir.get("has_factory_clause", 0),
                    ir.get("customer_refund_program_flag", 0), ir.get("customer_refund_usd"),
                    ir.get("ieepa_sentence", ir.get("snippet", "")),
                    ir["snippet"], ir["filing_url"], now,
                ),
            )
        for s4 in data.get("sec_item402_blowups", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO sec_item402_blowups VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    s4["adsh"], s4["ticker"], s4["entity_name"], s4["cik"], s4["form"], s4["file_date"],
                    s4["item_code"], s4["market_cap_usd"], s4["snippet"], s4["filing_url"], now,
                ),
            )
        for fp in data.get("fda_prv_residuals", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO fda_prv_residuals VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    fp["ticker"], fp["entity_name"], fp["drug_name"], fp["pdufa_date"], fp["market_cap_usd"],
                    fp["est_prv_usd"], fp["prv_to_mcap_ratio"], fp["redteam_status"],
                    json.dumps(fp.get("evidence", {})), now,
                ),
            )
        for jp in data.get("japan_ma_deals", []):
            store.conn.execute(
                """
                INSERT OR IGNORE INTO japan_ma_deals(
                    deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd,
                    revenue_jpy_low, profit_jpy_low, profit_multiple, employees_text, reason_ja,
                    url, updated_at, profit_status
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    jp["deal_id"], jp["source"], jp["title_ja"], jp["category"], jp["region"],
                    jp["ask_price_jpy"], jp["ask_price_usd"], jp["revenue_jpy_low"], jp["profit_jpy_low"],
                    jp["profit_multiple"], jp["employees_text"], jp["reason_ja"], jp["url"], now,
                    jp.get("profit_status", "disclosed" if jp.get("profit_jpy_low") else ""),
                ),
            )
        for ar in data.get("autopsy_reports", []):
            store.conn.execute(
                """
                INSERT OR IGNORE INTO autopsy_reports(
                    target_host, target_url, js_files_scanned, api_routes_json, feature_flags_json,
                    public_configs_json, outsourced_stack_json, unit_econ_constants_json,
                    wayback_pricing_json, clone_blueprint_json, updated_at, wasm_analysis_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    ar["target_host"], ar["target_url"], ar["js_files_scanned"],
                    json.dumps(ar.get("api_routes", [])), json.dumps(ar.get("feature_flags", {})),
                    json.dumps(ar.get("public_configs", [])), json.dumps(ar.get("outsourced_stack", [])),
                    json.dumps(ar.get("unit_econ_constants", {})), json.dumps(ar.get("wayback_pricing", {})),
                    json.dumps(ar.get("clone_blueprint", {})), now,
                    json.dumps(ar.get("wasm_analysis", [])),
                ),
            )
        for rk in data.get("redteam_kills", []):
            store.conn.execute(
                "INSERT OR IGNORE INTO redteam_kills VALUES(?,?,?,?,?,?,?,?)",
                (
                    rk["kill_id"], rk["target_key"], rk["channel"], rk["title"],
                    rk["killed_by_knife"], rk["kill_reason"], rk["primary_source_evidence"], now,
                ),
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
    "pbm_sponsors": [
        {
            "ack_id": "20260731190648NAL0021141331001",
            "sponsor_name": "SEED MANUFACTURING CORP",
            "ein": "999999001",
            "participants": 25155,
            "pbm_vendor": "EXPRESS SCRIPTS",
            "direct_comp_usd": 196750000.0,
            "admin_name": "BENEFITS PLAN COMMITTEE",
            "admin_phone": "000-000-0000",
            "state": "NC",
            "city": "CHARLOTTE",
        },
    ],
    "ieepa_residuals": [
        {
            "adsh": "0001780522-26-000088",
            "ticker": "SN",
            "entity_name": "SharkNinja, Inc.",
            "cik": "0001780522",
            "form": "8-K",
            "file_date": "2026-11-04",
            "refund_claimed_usd": 243800000.0,
            "factory_payable_usd": 45200000.0,
            "unbooked_usd": 198600000.0,
            "market_cap_usd": 14500000000.0,
            "refund_to_mcap_ratio": 0.0168,
            "has_factory_clause": 1,
            "snippet": "IEEPA refund claim of $243.8M less $45.2M payable to factory partners.",
            "filing_url": "https://www.sec.gov/Archives/edgar/data/1780522/000178052226000088/sn-8k.htm",
        },
    ],
    "sec_item402_blowups": [
        {
            "adsh": "0001493152-26-011111",
            "ticker": "SEEDR",
            "entity_name": "Seed Restatement Example Inc.",
            "cik": "0001493152",
            "form": "8-K",
            "file_date": "2026-12-01",
            "item_code": "4.02",
            "market_cap_usd": 153000000.0,
            "snippet": "Item 4.02 Non-Reliance on Previously Issued Financial Statements.",
            "filing_url": "https://www.sec.gov/Archives/edgar/data/1493152/000149315226011111/seed.htm",
        },
    ],
    "fda_prv_residuals": [
        {
            "ticker": "CAPR",
            "entity_name": "Capricor Therapeutics, Inc.",
            "drug_name": "Deramiocel",
            "pdufa_date": "2026-11-20",
            "market_cap_usd": 114500000.0,
            "est_prv_usd": 205000000.0,
            "prv_to_mcap_ratio": 1.79,
            "redteam_status": "EXECUTED_BY_REDTEAM",
            "evidence": {"killed_reason": "FDA Complete Response Letter issued 2026-11-20"},
        },
    ],
    "japan_ma_deals": [
        {
            "deal_id": "tranbi_30514",
            "source": "tranbi",
            "title_ja": "【新宿区/旅館業/高評価多数】インバウンド向け民泊",
            "category": "簡易宿泊施設・民泊・ゲストハウス",
            "region": "東京都",
            "ask_price_jpy": 40000000.0,
            "ask_price_usd": 266667.0,
            "revenue_jpy_low": 10000000.0,
            "profit_jpy_low": 10000000.0,
            "profit_multiple": 4.0,
            "employees_text": "社員なし",
            "reason_ja": "早期売却希望",
            "url": "https://www.tranbi.com/buy/detail/?id=30514",
        },
    ],
    "autopsy_reports": [
        {
            "target_host": "gacha.collectorcrypt.com",
            "target_url": "https://gacha.collectorcrypt.com",
            "js_files_scanned": 50,
            "api_routes": ["/api/gachas/all", "/api/buyback", "/api/spearfish/config"],
            "feature_flags": {"spearfish_on": True},
            "public_configs": [{"endpoint": "/api/gachas/all", "machines": 293, "hidden_public_false": 3}],
            "outsourced_stack": ["privy", "coinflow", "helius", "ably", "vercel-blob"],
            "unit_econ_constants": {"instantBuybackPct": 85, "maxSpinUsd": 5000},
            "wayback_pricing": {"snapshots": 2, "price_hike_detected": False},
            "clone_blueprint": {"undercut_wedge": "Raise instantBuyback from 85% to 92% with lower take rate"},
        },
    ],
    "redteam_kills": [
        {
            "kill_id": "kill_CAPR_K1",
            "target_key": "CAPR",
            "channel": "fda_prv_residuals",
            "title": "Capricor Therapeutics (CAPR) PRV Residual Trap",
            "killed_by_knife": "K1_STALE_OR_DISPROVED",
            "kill_reason": "FDA issued Complete Response Letter (CRL) on 2026-11-20 citing HOPE-3 data integrity.",
            "primary_source_evidence": "SEC 8-K / openFDA CRL record 2026-11-20",
        },
    ],
}
