"""Unified 5-mode query engine v1.5: leaderboard | launches | dissect | x_videos | diff_feed."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from _ag_crawler import _http_fetch, classify_archetype, extract_html_metadata, probe_platform_live
from _ag_security import SSRFBlockedError, detect_fake_200, sha256_obj, sha256_text, utc_now_iso, validate_public_https_url
from _ag_store import GenomeStore

VALID_MODES = ("leaderboard", "launches", "dissect", "x_videos", "diff_feed")
LIST_PRICE_MICROS = 50_000
ARCHIVE_TTL_SEC = 86_400
CACHE_SCHEMA_VERSION = "v1.5"


def _make_billing(*, verified: bool, cache_hit: bool, price_micros: int = LIST_PRICE_MICROS, reason: str = "") -> dict[str, Any]:
    if not verified:
        return {
            "verified": False,
            "cache_hit": False,
            "charge_factor": 0.0,
            "price_micros_effective": 0,
            "charge_status": "zero_charge_voided",
            "void_reason": reason or "unverified_or_unreachable",
        }
    if cache_hit:
        return {
            "verified": True,
            "cache_hit": True,
            "charge_factor": 0.1,
            "price_micros_effective": int(round(price_micros * 0.1)),
            "charge_status": "archive_cache_10pct",
            "void_reason": "",
        }
    return {
        "verified": True,
        "cache_hit": False,
        "charge_factor": 1.0,
        "price_micros_effective": price_micros,
        "charge_status": "verified_100pct",
        "void_reason": "",
    }


def _on_demand_dissect_url(target_url: str) -> dict[str, Any] | None:
    validated = validate_public_https_url(target_url, resolve_dns=False)
    status, html, final_url = _http_fetch(validated, timeout_sec=10.0)
    is_fake, reason = detect_fake_200(status, html)
    if is_fake:
        raise ValueError(f"Unverified target '{validated}': {reason}")
    meta = extract_html_metadata(html)
    domain = validated.split("://", 1)[1].split("/", 1)[0].lower()
    llms_status, llms_txt, _ = _http_fetch(f"https://{domain}/llms.txt", timeout_sec=6.0, max_bytes=80_000)
    has_llms = llms_status == 200 and len(llms_txt.strip()) >= 80 and "<html" not in llms_txt[:200].lower()
    return {
        "slug": domain.replace(".", "_"),
        "name": meta["title"] or domain,
        "domain": domain,
        "category": "On-Demand External Target",
        "yc_batch": None,
        "github_repo": None,
        "github_stars": None,
        "x_handles": [],
        "http_status": status,
        "final_url": final_url,
        "verification_status": "live_on_demand_dissect",
        "homepage_title": meta["title"],
        "homepage_description": meta["description"],
        "homepage_h1": meta["h1"],
        "has_llms_txt": has_llms,
        "llms_txt_bytes": len(llms_txt.encode("utf-8")) if has_llms else 0,
        "detected_cost_proof": meta["cost_proof"],
        "interactive_playground": meta["interactive_playground"],
        "media_x_links": meta["media_x_links"],
        "archetype": classify_archetype(final_url, meta["title"], meta["description"]),
        "crawled_at": utc_now_iso(),
    }


def query_genome(payload: dict[str, Any], db_path: str | Path, *, price_micros: int = LIST_PRICE_MICROS) -> dict[str, Any]:
    req = dict(payload or {})
    mode = str(req.get("mode") or "leaderboard").strip().lower()
    if mode not in VALID_MODES:
        return {
            "ok": False,
            "mode": mode,
            "error": f"Unsupported mode '{mode}'. Expected one of: {', '.join(VALID_MODES)}",
            "billing": _make_billing(verified=False, cache_hit=False, price_micros=price_micros, reason="invalid_mode"),
            "witness": {"snapshot_at": utc_now_iso(), "db_platforms_live": 0, "sha256": sha256_text(mode)},
        }

    limit = max(1, min(100, int(req.get("limit") or 20)))
    now_epoch = int(time.time())
    use_cache = bool(req.get("use_cache", True)) and not bool(req.get("refresh", False)) and mode != "diff_feed"
    cache_key = sha256_obj({
        "v": CACHE_SCHEMA_VERSION,
        "mode": mode,
        **{k: v for k, v in req.items() if k not in ("use_cache", "refresh")},
    })

    with GenomeStore(db_path) as store:
        stats = store.count_stats()

        if use_cache:
            cached = store.get_cache(cache_key, now_epoch)
            if cached is not None:
                res = dict(cached)
                res["billing"] = _make_billing(verified=True, cache_hit=True, price_micros=price_micros)
                res["witness"] = {
                    "snapshot_at": utc_now_iso(),
                    "db_platforms_live": stats["platforms_live_http"],
                    "sha256": sha256_obj(res.get("data")),
                }
                return res

        data: dict[str, Any] = {}
        try:
            if mode == "leaderboard":
                clauses = ["1=1"]
                params: list[Any] = []
                if req.get("category"):
                    clauses.append("lower(category) LIKE ?")
                    params.append(f"%{str(req['category']).strip().lower()}%")
                if req.get("yc_only"):
                    clauses.append("yc_batch IS NOT NULL AND length(yc_batch) > 0")
                if req.get("min_launches") is not None:
                    clauses.append("ambitious_card_count >= ?")
                    params.append(int(req["min_launches"]))
                sql = (
                    "SELECT slug, name, domain, category, yc_batch, github_repo, github_stars, "
                    "http_status, has_llms_txt, sitemap_url_count, ambitious_card_count, "
                    "interactive_playground_count, x_video_count, signal_score, pricing_model, updated_at "
                    f"FROM platforms WHERE {' AND '.join(clauses)} "
                    "ORDER BY signal_score DESC, ambitious_card_count DESC, COALESCE(github_stars, 0) DESC LIMIT ?"
                )
                params.append(limit)
                rows = [dict(r) for r in store._conn.execute(sql, params).fetchall()]
                data = {"total_indexed": stats["platforms_total"], "count": len(rows), "platforms": rows}

            elif mode == "launches":
                clauses = ["1=1"]
                params = []
                if req.get("archetype"):
                    clauses.append("upper(l.archetype) = ?")
                    params.append(str(req["archetype"]).strip().upper())
                if req.get("platform"):
                    clauses.append("(lower(l.platform_slug) = ? OR lower(p.domain) = ?)")
                    p_q = str(req["platform"]).strip().lower()
                    params.extend([p_q, p_q])
                if req.get("interactive_only"):
                    clauses.append("l.interactive_playground = 1")
                min_tier = str(req.get("min_tier") or "").strip().upper()
                if min_tier == "S":
                    clauses.append("l.ambition_tier = 'S'")
                elif min_tier == "A":
                    clauses.append("l.ambition_tier IN ('S', 'A')")
                sort_mode = str(req.get("sort") or "ambition").strip().lower()
                order_sql = (
                    "ORDER BY COALESCE(l.launch_date, '1970-01-01') DESC, l.ambition_score DESC LIMIT ?"
                    if sort_mode == "recent"
                    else "ORDER BY l.ambition_score DESC, COALESCE(l.launch_date, '1970-01-01') DESC, l.last_seen_at DESC LIMIT ?"
                )
                sql = (
                    "SELECT l.platform_slug, p.name AS platform_name, p.domain AS platform_domain, "
                    "l.url, l.title, l.h1, l.description, l.archetype, l.launch_date, "
                    "l.published_cost_proof, l.interactive_playground, l.media_x_links_json, "
                    "l.verification_status, l.ambition_score, l.ambition_tier, "
                    "l.causal_formula, l.legacy_cost_displaced "
                    "FROM launches l JOIN platforms p ON l.platform_slug = p.slug "
                    f"WHERE {' AND '.join(clauses)} {order_sql}"
                )
                params.append(limit)
                rows = []
                for r in store._conn.execute(sql, params).fetchall():
                    item = dict(r)
                    item["interactive_playground"] = bool(item["interactive_playground"])
                    item["media_x_links"] = json.loads(item.pop("media_x_links_json") or "[]")
                    item["ambition_score"] = int(item.get("ambition_score") or 50)
                    rows.append(item)
                tier_rows = store._conn.execute(
                    "SELECT ambition_tier, COUNT(*) AS cnt FROM launches GROUP BY ambition_tier"
                ).fetchall()
                tier_counts = {str(tr["ambition_tier"] or "B"): int(tr["cnt"]) for tr in tier_rows}
                data = {
                    "schema_version": CACHE_SCHEMA_VERSION,
                    "count": len(rows),
                    "ambition_tier_counts": tier_counts,
                    "launches": rows,
                }

            elif mode == "x_videos":
                clauses = ["1=1"]
                params = []
                if req.get("platform"):
                    clauses.append("lower(x.platform_slug) = ?")
                    params.append(str(req["platform"]).strip().lower())
                sql = (
                    "SELECT x.*, p.name AS platform_name, p.domain AS platform_domain "
                    "FROM x_video_patterns x JOIN platforms p ON x.platform_slug = p.slug "
                    f"WHERE {' AND '.join(clauses)} ORDER BY x.discovered_at DESC LIMIT ?"
                )
                params.append(limit)
                rows = [dict(r) for r in store._conn.execute(sql, params).fetchall()]
                data = {
                    "count": len(rows),
                    "viral_formula_summary": [
                        "0-3s absurd outcome hook (never mention architecture)",
                        "Live per-call bill receipt counter ($0.005-$0.19) juxtaposed against legacy SaaS annual pricing",
                        "60fps zoomed scroll-animatic or split-screen render vs manual baseline",
                        "Zero-login interactive playground URL in final frame with one-click share-to-X CTA",
                    ],
                    "x_videos": rows,
                }

            elif mode == "dissect":
                target = str(req.get("target") or req.get("platform") or req.get("url") or "").strip()
                if not target:
                    raise ValueError("Missing required 'target' (platform slug, domain, or public https URL)")

                row = store._conn.execute(
                    "SELECT snapshot_json FROM platforms WHERE lower(slug) = ? OR lower(domain) = ?",
                    (target.lower(), target.lower().replace("https://", "").replace("http://", "").split("/", 1)[0]),
                ).fetchone()

                if row is not None and not bool(req.get("refresh", False)):
                    snap = json.loads(row["snapshot_json"])
                    data = {"source": "indexed_genome_store", "platform": snap}
                else:
                    candidate_url = target if "://" in target else f"https://{target.lstrip('/')}"
                    if row is not None and bool(req.get("refresh", False)):
                        snap_prev = json.loads(row["snapshot_json"])
                        seed_equiv = {
                            "slug": snap_prev["slug"],
                            "name": snap_prev["name"],
                            "domain": snap_prev["domain"],
                            "category": snap_prev["category"],
                            "yc_batch": snap_prev.get("yc_batch"),
                            "github_repo": snap_prev.get("github_repo"),
                            "x_handles": snap_prev.get("x_handles") or [],
                            "sitemap_urls": [f"https://{snap_prev['domain']}/sitemap.xml"],
                            "llms_txt_url": (snap_prev.get("urls") or {}).get("llms_txt"),
                            "pricing_url": (snap_prev.get("urls") or {}).get("pricing"),
                            "rankings_url": (snap_prev.get("urls") or {}).get("rankings"),
                            "showcase_url": (snap_prev.get("urls") or {}).get("showcase"),
                            "pricing_model": snap_prev.get("pricing_model"),
                            "known_ambitious_cards": snap_prev.get("ambitious_cards") or [],
                            "x_video_examples": snap_prev.get("x_video_examples") or [],
                        }
                        live_snap = probe_platform_live(seed_equiv, deep_probe_launches=True)
                        if not str(live_snap.get("verification_status", "")).startswith("live"):
                            raise ValueError(f"Live probe failed verification: {live_snap.get('verification_status')}")
                        data = {"source": "live_probe_refresh", "platform": live_snap}
                    else:
                        live_obj = _on_demand_dissect_url(candidate_url)
                        data = {"source": "live_on_demand_url", "platform": live_obj}

            elif mode == "diff_feed":
                since_cursor = max(0, int(req.get("since_cursor") or 0))
                clauses = ["cursor_id > ?"]
                params = [since_cursor]
                ev_types = req.get("event_types")
                if isinstance(ev_types, list) and ev_types:
                    placeholders = ",".join("?" for _ in ev_types)
                    clauses.append(f"upper(event_type) IN ({placeholders})")
                    params.extend(str(t).strip().upper() for t in ev_types)
                sql = (
                    "SELECT cursor_id, event_type, platform_slug, item_key, summary_json, detected_at, sha256 "
                    f"FROM diff_events WHERE {' AND '.join(clauses)} ORDER BY cursor_id ASC LIMIT ?"
                )
                params.append(limit + 1)
                fetched = store._conn.execute(sql, params).fetchall()
                has_more = len(fetched) > limit
                rows = fetched[:limit]
                events = []
                for r in rows:
                    events.append({
                        "cursor_id": r["cursor_id"],
                        "event_type": r["event_type"],
                        "platform_slug": r["platform_slug"],
                        "item_key": r["item_key"],
                        "summary": json.loads(r["summary_json"]),
                        "detected_at": r["detected_at"],
                        "sha256": r["sha256"],
                    })
                next_cursor = events[-1]["cursor_id"] if events else since_cursor
                data = {
                    "since_cursor": since_cursor,
                    "next_cursor": next_cursor,
                    "has_more": has_more,
                    "latest_cursor": stats["latest_cursor"],
                    "events_count": len(events),
                    "events": events,
                }

        except (SSRFBlockedError, ValueError) as exc:
            return {
                "ok": False,
                "mode": mode,
                "error": str(exc),
                "data": {},
                "billing": _make_billing(verified=False, cache_hit=False, price_micros=price_micros, reason=str(exc)),
                "witness": {
                    "snapshot_at": utc_now_iso(),
                    "db_platforms_live": stats["platforms_live_http"],
                    "sha256": sha256_text(str(exc)),
                },
            }

        response_payload = {
            "ok": True,
            "mode": mode,
            "data": data,
            "billing": _make_billing(verified=True, cache_hit=False, price_micros=price_micros),
            "witness": {
                "snapshot_at": utc_now_iso(),
                "db_platforms_live": stats["platforms_live_http"],
                "sha256": sha256_obj(data),
            },
        }
        if mode != "diff_feed":
            store.put_cache(cache_key, mode, response_payload, ARCHIVE_TTL_SEC, now_epoch)
        return response_payload
