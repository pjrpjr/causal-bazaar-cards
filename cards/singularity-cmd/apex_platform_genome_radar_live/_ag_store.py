"""SQLite WAL genome store & ArchiveCache ledger (pure stdlib sqlite3)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from _ag_security import canonical_json, sha256_obj, sha256_text, utc_now_iso


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS platforms (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    category TEXT NOT NULL,
    yc_batch TEXT,
    github_repo TEXT,
    github_stars INTEGER,
    http_status INTEGER,
    has_llms_txt INTEGER DEFAULT 0,
    llms_txt_bytes INTEGER DEFAULT 0,
    sitemap_url_count INTEGER DEFAULT 0,
    ambitious_card_count INTEGER DEFAULT 0,
    interactive_playground_count INTEGER DEFAULT 0,
    x_video_count INTEGER DEFAULT 0,
    signal_score REAL DEFAULT 0.0,
    pricing_model TEXT,
    pricing_snippet TEXT,
    verification_status TEXT NOT NULL DEFAULT 'seeded',
    snapshot_json TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS launches (
    platform_slug TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    h1 TEXT,
    description TEXT,
    archetype TEXT NOT NULL,
    launch_date TEXT,
    published_cost_proof TEXT,
    interactive_playground INTEGER DEFAULT 0,
    media_x_links_json TEXT NOT NULL DEFAULT '[]',
    verification_status TEXT NOT NULL DEFAULT 'seeded',
    ambition_score INTEGER DEFAULT 50,
    ambition_tier TEXT DEFAULT 'B',
    causal_formula TEXT,
    legacy_cost_displaced TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (platform_slug, url)
);

CREATE TABLE IF NOT EXISTS x_video_patterns (
    id TEXT PRIMARY KEY,
    platform_slug TEXT NOT NULL,
    post_url TEXT NOT NULL,
    title TEXT NOT NULL,
    hook_3s TEXT,
    proof_mechanic TEXT,
    visual_format TEXT,
    cta_url TEXT,
    discovered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS diff_events (
    cursor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    platform_slug TEXT NOT NULL,
    item_key TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS archive_cache (
    cache_key TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    response_json TEXT NOT NULL,
    response_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_launches_score ON launches(ambition_score DESC);
CREATE INDEX IF NOT EXISTS idx_launches_tier ON launches(ambition_tier);
CREATE INDEX IF NOT EXISTS idx_launches_date ON launches(launch_date DESC);
CREATE INDEX IF NOT EXISTS idx_launches_arch ON launches(archetype);
CREATE INDEX IF NOT EXISTS idx_diff_type ON diff_events(event_type);
"""


class GenomeStore:
    """Thread-safe / WAL SQLite repository for Apex Platform Genome."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA_SQL)
        self._ensure_launch_columns()

    def _ensure_launch_columns(self) -> None:
        cols = {str(r[1]) for r in self._conn.execute("PRAGMA table_info(launches)").fetchall()}
        migrations = (
            ("ambition_score", "INTEGER DEFAULT 50"),
            ("ambition_tier", "TEXT DEFAULT 'B'"),
            ("causal_formula", "TEXT"),
            ("legacy_cost_displaced", "TEXT"),
        )
        for col, ddl in migrations:
            if col not in cols:
                self._conn.execute(f"ALTER TABLE launches ADD COLUMN {col} {ddl}")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "GenomeStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _begin(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def upsert_platform_snapshot(
        self,
        *,
        slug: str,
        name: str,
        domain: str,
        category: str,
        yc_batch: str | None,
        github_repo: str | None,
        github_stars: int | None,
        http_status: int | None,
        has_llms_txt: bool,
        llms_txt_bytes: int,
        sitemap_url_count: int,
        ambitious_card_count: int,
        interactive_playground_count: int,
        x_video_count: int,
        signal_score: float,
        pricing_model: str | None,
        pricing_snippet: str | None,
        verification_status: str,
        snapshot_obj: dict[str, Any],
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        now = now_iso or utc_now_iso()
        snap_json = canonical_json(snapshot_obj)
        snap_hash = sha256_text(snap_json)
        events_created: list[dict[str, Any]] = []

        self._begin()
        try:
            prev = self._conn.execute(
                "SELECT github_stars, sitemap_url_count, ambitious_card_count, pricing_snippet, snapshot_sha256 "
                "FROM platforms WHERE slug = ?",
                (slug,),
            ).fetchone()

            self._conn.execute(
                """
                INSERT INTO platforms (
                    slug, name, domain, category, yc_batch, github_repo, github_stars,
                    http_status, has_llms_txt, llms_txt_bytes, sitemap_url_count,
                    ambitious_card_count, interactive_playground_count, x_video_count,
                    signal_score, pricing_model, pricing_snippet, verification_status,
                    snapshot_json, snapshot_sha256, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    name=excluded.name,
                    domain=excluded.domain,
                    category=excluded.category,
                    yc_batch=excluded.yc_batch,
                    github_repo=excluded.github_repo,
                    github_stars=excluded.github_stars,
                    http_status=excluded.http_status,
                    has_llms_txt=excluded.has_llms_txt,
                    llms_txt_bytes=excluded.llms_txt_bytes,
                    sitemap_url_count=excluded.sitemap_url_count,
                    ambitious_card_count=excluded.ambitious_card_count,
                    interactive_playground_count=excluded.interactive_playground_count,
                    x_video_count=excluded.x_video_count,
                    signal_score=excluded.signal_score,
                    pricing_model=excluded.pricing_model,
                    pricing_snippet=excluded.pricing_snippet,
                    verification_status=excluded.verification_status,
                    snapshot_json=excluded.snapshot_json,
                    snapshot_sha256=excluded.snapshot_sha256,
                    updated_at=excluded.updated_at
                """,
                (
                    slug, name, domain, category, yc_batch, github_repo, github_stars,
                    http_status, 1 if has_llms_txt else 0, llms_txt_bytes, sitemap_url_count,
                    ambitious_card_count, interactive_playground_count, x_video_count,
                    round(signal_score, 3), pricing_model, pricing_snippet, verification_status,
                    snap_json, snap_hash, now,
                ),
            )

            if prev is None:
                events_created.append(self._insert_diff_event(
                    "PLATFORM_INDEXED", slug, slug,
                    {"name": name, "domain": domain, "category": category, "ambitious_cards": ambitious_card_count},
                    now,
                ))
            else:
                old_sitemap = prev["sitemap_url_count"] or 0
                if sitemap_url_count >= old_sitemap + 10:
                    events_created.append(self._insert_diff_event(
                        "ENDPOINT_SURGE", slug, f"sitemap:{sitemap_url_count}",
                        {"old_urls": old_sitemap, "new_urls": sitemap_url_count},
                        now,
                    ))
                if pricing_snippet and prev["pricing_snippet"] and pricing_snippet != prev["pricing_snippet"]:
                    events_created.append(self._insert_diff_event(
                        "PRICING_SHIFT", slug, f"pricing:{sha256_text(pricing_snippet)[:10]}",
                        {"pricing_snippet": pricing_snippet[:240]},
                        now,
                    ))

            self._conn.commit()
            return events_created
        except Exception:
            self._conn.rollback()
            raise

    def upsert_launch(
        self,
        *,
        platform_slug: str,
        url: str,
        title: str,
        h1: str | None,
        description: str | None,
        archetype: str,
        launch_date: str | None,
        published_cost_proof: str | None,
        interactive_playground: bool,
        media_x_links: list[str],
        verification_status: str,
        ambition_score: int = 50,
        ambition_tier: str = "B",
        causal_formula: str | None = None,
        legacy_cost_displaced: str | None = None,
        now_iso: str | None = None,
    ) -> bool:
        """Insert or update launch; return True iff newly discovered."""
        now = now_iso or utc_now_iso()
        media_json = canonical_json(media_x_links or [])
        self._begin()
        try:
            existing = self._conn.execute(
                "SELECT first_seen_at FROM launches WHERE platform_slug = ? AND url = ?",
                (platform_slug, url),
            ).fetchone()
            is_new = existing is None
            first_seen = existing["first_seen_at"] if existing else now
            self._conn.execute(
                """
                INSERT INTO launches (
                    platform_slug, url, title, h1, description, archetype,
                    launch_date, published_cost_proof, interactive_playground,
                    media_x_links_json, verification_status, ambition_score,
                    ambition_tier, causal_formula, legacy_cost_displaced,
                    first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(platform_slug, url) DO UPDATE SET
                    title=CASE WHEN length(excluded.title) > 0 THEN excluded.title ELSE launches.title END,
                    h1=COALESCE(excluded.h1, launches.h1),
                    description=COALESCE(excluded.description, launches.description),
                    archetype=excluded.archetype,
                    launch_date=COALESCE(excluded.launch_date, launches.launch_date),
                    published_cost_proof=COALESCE(excluded.published_cost_proof, launches.published_cost_proof),
                    interactive_playground=MAX(launches.interactive_playground, excluded.interactive_playground),
                    media_x_links_json=CASE WHEN length(excluded.media_x_links_json) > 2 THEN excluded.media_x_links_json ELSE launches.media_x_links_json END,
                    verification_status=excluded.verification_status,
                    ambition_score=excluded.ambition_score,
                    ambition_tier=excluded.ambition_tier,
                    causal_formula=COALESCE(excluded.causal_formula, launches.causal_formula),
                    legacy_cost_displaced=COALESCE(excluded.legacy_cost_displaced, launches.legacy_cost_displaced),
                    last_seen_at=excluded.last_seen_at
                """,
                (
                    platform_slug, url, title, h1, description, archetype,
                    launch_date, published_cost_proof, 1 if interactive_playground else 0,
                    media_json, verification_status, int(ambition_score), ambition_tier,
                    causal_formula, legacy_cost_displaced, first_seen, now,
                ),
            )
            if is_new:
                self._insert_diff_event(
                    "NEW_AMBITIOUS_CARD",
                    platform_slug,
                    url,
                    {
                        "title": title,
                        "archetype": archetype,
                        "ambition_score": int(ambition_score),
                        "ambition_tier": ambition_tier,
                        "url": url,
                        "published_cost_proof": published_cost_proof,
                        "interactive_playground": interactive_playground,
                    },
                    now,
                )
            self._conn.commit()
            return is_new
        except Exception:
            self._conn.rollback()
            raise

    def upsert_x_video(
        self,
        *,
        platform_slug: str,
        post_url: str,
        title: str,
        hook_3s: str | None,
        proof_mechanic: str | None,
        visual_format: str | None,
        cta_url: str | None,
        now_iso: str | None = None,
    ) -> bool:
        now = now_iso or utc_now_iso()
        dedup_key = f"{platform_slug}|{cta_url or post_url}"
        vid_id = sha256_text(dedup_key)[:24]
        self._begin()
        try:
            existing = self._conn.execute(
                "SELECT id FROM x_video_patterns WHERE id = ?", (vid_id,)
            ).fetchone()
            is_new = existing is None
            self._conn.execute(
                """
                INSERT INTO x_video_patterns (
                    id, platform_slug, post_url, title, hook_3s, proof_mechanic,
                    visual_format, cta_url, discovered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    post_url=excluded.post_url,
                    title=excluded.title,
                    hook_3s=COALESCE(excluded.hook_3s, x_video_patterns.hook_3s),
                    proof_mechanic=COALESCE(excluded.proof_mechanic, x_video_patterns.proof_mechanic),
                    visual_format=COALESCE(excluded.visual_format, x_video_patterns.visual_format),
                    cta_url=COALESCE(excluded.cta_url, x_video_patterns.cta_url)
                """,
                (vid_id, platform_slug, post_url, title, hook_3s, proof_mechanic, visual_format, cta_url, now),
            )
            if is_new:
                self._insert_diff_event(
                    "X_VIRAL_LAUNCH",
                    platform_slug,
                    post_url,
                    {"title": title, "hook_3s": hook_3s, "visual_format": visual_format, "post_url": post_url},
                    now,
                )
            self._conn.commit()
            return is_new
        except Exception:
            self._conn.rollback()
            raise

    def _insert_diff_event(
        self, event_type: str, platform_slug: str, item_key: str, summary: dict[str, Any], detected_at: str
    ) -> dict[str, Any]:
        summary_json = canonical_json(summary)
        digest = sha256_text(f"{event_type}|{platform_slug}|{item_key}|{summary_json}")
        cur = self._conn.execute(
            "INSERT INTO diff_events (event_type, platform_slug, item_key, summary_json, detected_at, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (event_type, platform_slug, item_key, summary_json, detected_at, digest),
        )
        return {
            "cursor_id": cur.lastrowid,
            "event_type": event_type,
            "platform_slug": platform_slug,
            "item_key": item_key,
            "summary": summary,
            "detected_at": detected_at,
            "sha256": digest,
        }

    def get_cache(self, cache_key: str, now_epoch: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT response_json, expires_at_epoch FROM archive_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row or int(row["expires_at_epoch"]) < now_epoch:
            return None
        return json.loads(row["response_json"])

    def put_cache(self, cache_key: str, mode: str, response: dict[str, Any], ttl_sec: int, now_epoch: int) -> None:
        resp_json = canonical_json(response)
        resp_hash = sha256_text(resp_json)
        self._begin()
        try:
            self._conn.execute(
                """
                INSERT INTO archive_cache (cache_key, mode, response_json, response_sha256, created_at, expires_at_epoch)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_json=excluded.response_json,
                    response_sha256=excluded.response_sha256,
                    created_at=excluded.created_at,
                    expires_at_epoch=excluded.expires_at_epoch
                """,
                (cache_key, mode, resp_json, resp_hash, utc_now_iso(), now_epoch + ttl_sec),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def count_stats(self) -> dict[str, int]:
        p_tot = self._conn.execute("SELECT COUNT(*) FROM platforms").fetchone()[0]
        p_live = self._conn.execute("SELECT COUNT(*) FROM platforms WHERE http_status BETWEEN 200 AND 399").fetchone()[0]
        l_tot = self._conn.execute("SELECT COUNT(*) FROM launches").fetchone()[0]
        s_tot = self._conn.execute("SELECT COUNT(*) FROM launches WHERE ambition_tier = 'S'").fetchone()[0]
        a_tot = self._conn.execute("SELECT COUNT(*) FROM launches WHERE ambition_tier = 'A'").fetchone()[0]
        x_tot = self._conn.execute("SELECT COUNT(*) FROM x_video_patterns").fetchone()[0]
        d_max = self._conn.execute("SELECT COALESCE(MAX(cursor_id), 0) FROM diff_events").fetchone()[0]
        return {
            "platforms_total": int(p_tot),
            "platforms_live_http": int(p_live),
            "ambitious_launches_total": int(l_tot),
            "s_tier_launches": int(s_tot),
            "a_tier_launches": int(a_tot),
            "x_video_patterns_total": int(x_tot),
            "latest_cursor": int(d_max),
        }

    def export_snapshot_dict(self) -> dict[str, Any]:
        stats = self.count_stats()
        platforms = [
            json.loads(r["snapshot_json"])
            for r in self._conn.execute(
                "SELECT snapshot_json FROM platforms ORDER BY signal_score DESC, ambitious_card_count DESC, COALESCE(github_stars, 0) DESC"
            ).fetchall()
        ]
        launches = []
        for r in self._conn.execute(
            "SELECT l.*, p.name AS platform_name, p.domain AS platform_domain "
            "FROM launches l JOIN platforms p ON l.platform_slug = p.slug "
            "ORDER BY l.ambition_score DESC, COALESCE(l.launch_date, '1970-01-01') DESC, l.last_seen_at DESC"
        ).fetchall():
            launches.append({
                "platform_slug": r["platform_slug"],
                "platform_name": r["platform_name"],
                "platform_domain": r["platform_domain"],
                "url": r["url"],
                "title": r["title"],
                "h1": r["h1"],
                "description": r["description"],
                "archetype": r["archetype"],
                "launch_date": r["launch_date"],
                "published_cost_proof": r["published_cost_proof"],
                "interactive_playground": bool(r["interactive_playground"]),
                "media_x_links": json.loads(r["media_x_links_json"]),
                "verification_status": r["verification_status"],
                "ambition_score": int(r["ambition_score"] or 50),
                "ambition_tier": str(r["ambition_tier"] or "B"),
                "causal_formula": r["causal_formula"],
                "legacy_cost_displaced": r["legacy_cost_displaced"],
            })
        x_videos = [
            dict(r) for r in self._conn.execute(
                "SELECT x.*, p.name AS platform_name FROM x_video_patterns x "
                "JOIN platforms p ON x.platform_slug = p.slug ORDER BY x.discovered_at DESC"
            ).fetchall()
        ]
        out = {
            "generated_at": utc_now_iso(),
            "stats": stats,
            "platforms": platforms,
            "launches": launches,
            "x_videos": x_videos,
        }
        out["sha256"] = sha256_obj(out)
        return out
