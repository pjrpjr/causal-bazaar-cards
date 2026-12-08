"""Five desensitized Reverse-Trap Spy Telescopes with ArchiveCache 100%/10% and $0 void."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Callable

try:
    from . import _fa_autopsy, _fa_redteam, _fa_security, _fa_sensors, _fa_store
except ImportError:
    import _fa_autopsy  # type: ignore[no-redef]
    import _fa_redteam  # type: ignore[no-redef]
    import _fa_security  # type: ignore[no-redef]
    import _fa_sensors  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

CACHE_TTL_SEC = 86_400
HL_LIST_PRICE_MICROS = 50_000
US_REG_LIST_PRICE_MICROS = 80_000
GHOST_LIST_PRICE_MICROS = 50_000
AUTOPSY_LIST_PRICE_MICROS = 100_000
DARKMATTER_LIST_PRICE_MICROS = 120_000

WalletProbeFn = Callable[[str], dict[str, Any]]
ApifyProbeFn = Callable[[str], dict[str, Any]]
AutopsyProbeFn = Callable[[str, str], dict[str, Any]]
RedteamProbeFn = Callable[[str, str, dict[str, Any]], dict[str, Any]]


def _execute_telescope(
    *,
    card_id: str,
    hand_id: str,
    mode: str,
    valid_modes: tuple[str, ...],
    params: dict[str, Any],
    price_micros: int,
    vault_db: str | Path,
    telemetry_db: str | Path,
    compute_fn: Callable[[_fa_store.VaultStore, _fa_store.TelemetryStore], tuple[dict[str, Any], bool, str]],
    url_fields: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Shared 1mm telescope wrapper: SSRF check -> ArchiveCache -> verified compute -> anonymized gaze."""
    mode_clean = str(mode or "").strip()
    if mode_clean not in valid_modes:
        billing = _fa_security.make_billing(price_micros=price_micros, verified=False, cache_hit=False, void_reason=f"invalid_mode:{mode_clean}")
        return {
            "ok": False,
            "card_id": card_id,
            "hand_id": hand_id,
            "mode": mode_clean,
            "data": {},
            "billing": billing,
            "witness": {"sha256": _fa_security.sha256_obj({"card_id": card_id, "mode": mode_clean, "error": "invalid_mode"})},
        }

    try:
        for k, v in params.items():
            if isinstance(v, str) and v.strip():
                if k in url_fields:
                    _fa_security.safe_public_https_url(v, resolve_dns=False)
                else:
                    _fa_security.check_no_ssrf_injection(v, k)
    except _fa_security.ValidationInputError as exc:
        billing = _fa_security.make_billing(price_micros=price_micros, verified=False, cache_hit=False, void_reason=f"ssrf_or_invalid_input:{exc}")
        return {
            "ok": False,
            "card_id": card_id,
            "hand_id": hand_id,
            "mode": mode_clean,
            "data": {},
            "billing": billing,
            "witness": {"sha256": _fa_security.sha256_obj({"card_id": card_id, "mode": mode_clean, "void": str(exc)})},
        }

    vault_path = Path(vault_db)
    _fa_store.ensure_seed_fallback(vault_path)
    tel_path = Path(telemetry_db)

    with _fa_store.VaultStore(vault_path, read_only=True) as vstore, _fa_store.TelemetryStore(tel_path) as tstore:
        last_sweep = vstore.get_meta("last_sweep_utc", "")
        cache_key = _fa_security.sha256_obj({
            "v": "3.1",
            "card_id": card_id,
            "mode": mode_clean,
            "params": params,
            "vault_rev": last_sweep,
        })
        no_cache = bool(params.get("no_cache"))
        cached = None if no_cache else tstore.get_cached(cache_key)
        if cached is not None:
            bucket = tstore.record_gaze(card_id, mode_clean, params, cache_hit=True)
            billing = _fa_security.make_billing(price_micros=price_micros, verified=True, cache_hit=True)
            witness = {
                "snapshot_at": last_sweep or _fa_security.utc_now_iso(),
                "cache_hit": True,
                "telemetry_bucket": bucket,
                "sha256": _fa_security.sha256_obj(cached),
            }
            return {
                "ok": True,
                "card_id": card_id,
                "hand_id": hand_id,
                "mode": mode_clean,
                "data": cached,
                "billing": billing,
                "witness": witness,
            }

        try:
            data, ok, void_reason = compute_fn(vstore, tstore)
        except Exception as exc:
            billing = _fa_security.make_billing(price_micros=price_micros, verified=False, cache_hit=False, void_reason=str(exc))
            return {
                "ok": False,
                "card_id": card_id,
                "hand_id": hand_id,
                "mode": mode_clean,
                "data": {},
                "billing": billing,
                "witness": {"sha256": _fa_security.sha256_obj({"error": str(exc)})},
            }

        if not ok:
            billing = _fa_security.make_billing(price_micros=price_micros, verified=False, cache_hit=False, void_reason=void_reason or "empty_or_unverified")
            return {
                "ok": False,
                "card_id": card_id,
                "hand_id": hand_id,
                "mode": mode_clean,
                "data": data,
                "billing": billing,
                "witness": {"sha256": _fa_security.sha256_obj(data)},
            }

        bucket = tstore.record_gaze(card_id, mode_clean, params, cache_hit=False)
        tstore.put_cached(cache_key, card_id, data, CACHE_TTL_SEC)
        billing = _fa_security.make_billing(price_micros=price_micros, verified=True, cache_hit=False)
        witness = {
            "snapshot_at": last_sweep or _fa_security.utc_now_iso(),
            "cache_hit": False,
            "telemetry_bucket": bucket,
            "sha256": _fa_security.sha256_obj(data),
        }
        return {
            "ok": True,
            "card_id": card_id,
            "hand_id": hand_id,
            "mode": mode_clean,
            "data": data,
            "billing": billing,
            "witness": witness,
        }


def run_hyperliquid_wallet_dna(
    inputs: dict[str, Any],
    *,
    vault_db: str | Path,
    telemetry_db: str | Path,
    price_micros: int = HL_LIST_PRICE_MICROS,
    wallet_probe_fn: WalletProbeFn | None = None,
) -> dict[str, Any]:
    """Telescope 1: Anonymous Hyperliquid trading gods, vaults & live wallet DNA."""
    req = dict(inputs or {})
    mode = str(req.get("mode") or "top_gods").strip()
    valid = ("top_gods", "vault_leaderboard", "wallet_dna", "diff_feed")

    def _compute(vstore: _fa_store.VaultStore, _tstore: _fa_store.TelemetryStore) -> tuple[dict[str, Any], bool, str]:
        limit = _fa_security.clamp_limit(req.get("limit"), default=10, maximum=40)
        if mode == "top_gods":
            tier = str(req.get("tier") or "all").strip().lower()
            if tier not in ("all", "mega", "small_cap"):
                return {}, False, f"invalid_tier:{tier}"
            if tier == "all":
                rows = vstore.conn.execute(
                    "SELECT address, display_name, tier, equity_usd, pnl_30d, roi_30d, pnl_all_time, vol_30d, dna_json, updated_at "
                    "FROM hl_gods ORDER BY pnl_30d DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            elif tier == "small_cap":
                rows = vstore.conn.execute(
                    "SELECT address, display_name, tier, equity_usd, pnl_30d, roi_30d, pnl_all_time, vol_30d, dna_json, updated_at "
                    "FROM hl_gods WHERE tier='small_cap' ORDER BY roi_30d DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = vstore.conn.execute(
                    "SELECT address, display_name, tier, equity_usd, pnl_30d, roi_30d, pnl_all_time, vol_30d, dna_json, updated_at "
                    "FROM hl_gods WHERE tier='mega' ORDER BY pnl_30d DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                try:
                    d["dna"] = json.loads(d.pop("dna_json") or "{}")
                except json.JSONDecodeError:
                    d["dna"] = {}
                items.append(d)
            if not items:
                return {}, False, "no_gods_matched"
            return {"tier": tier, "count": len(items), "traders": items}, True, ""

        if mode == "vault_leaderboard":
            rows = vstore.conn.execute(
                "SELECT vault_address, name, tvl_usd, apr, updated_at FROM hl_vaults ORDER BY apr DESC LIMIT ?",
                (limit,),
            ).fetchall()
            items = [dict(r) for r in rows]
            if not items:
                return {}, False, "no_vaults_available"
            return {"count": len(items), "vaults": items}, True, ""

        if mode == "wallet_dna":
            addr = _fa_security.validate_eth_address(req.get("address") or "")
            live_flag = bool(req.get("live", True))
            cached_row = vstore.conn.execute("SELECT * FROM hl_gods WHERE address=?", (addr,)).fetchone()
            if not live_flag and cached_row:
                dna = json.loads(str(cached_row["dna_json"] or "{}"))
                if dna:
                    return {"address": addr, "source": "vault_cache", "profile": dict(cached_row), "dna": dna}, True, ""
            prober = wallet_probe_fn or _fa_sensors.fetch_live_wallet_dna
            dna = prober(addr)
            if not dna or (dna.get("account_value_usd", 0) == 0 and dna.get("recent_fills_sampled", 0) == 0 and not cached_row):
                return {"address": addr}, False, "empty_or_inactive_wallet"
            out: dict[str, Any] = {"address": addr, "source": "live_hyperliquid_info", "dna": dna}
            if cached_row:
                out["leaderboard_snapshot"] = {
                    "tier": cached_row["tier"],
                    "pnl_30d": cached_row["pnl_30d"],
                    "roi_30d": cached_row["roi_30d"],
                }
            return out, True, ""

        # diff_feed: latest top movers
        rows = vstore.conn.execute(
            "SELECT address, display_name, tier, equity_usd, pnl_30d, roi_30d, updated_at "
            "FROM hl_gods ORDER BY updated_at DESC, roi_30d DESC LIMIT ?",
            (limit,),
        ).fetchall()
        items = [dict(r) for r in rows]
        if not items:
            return {}, False, "empty_diff_feed"
        return {"count": len(items), "events": items}, True, ""

    return _execute_telescope(
        card_id="hyperliquid_apex_wallet_dna_live",
        hand_id="h_hl_apex_wallet_dna_v1",
        mode=mode,
        valid_modes=valid,
        params={k: v for k, v in req.items() if k != "mode"},
        price_micros=price_micros,
        vault_db=vault_db,
        telemetry_db=telemetry_db,
        compute_fn=_compute,
    )


def run_us_reg_grid_radar(
    inputs: dict[str, Any],
    *,
    vault_db: str | Path,
    telemetry_db: str | Path,
    price_micros: int = US_REG_LIST_PRICE_MICROS,
) -> dict[str, Any]:
    """Telescope 2: US regulatory cliffs, retiring EIA-860 substations, DOL PBM stats, IEEPA filings, USASpending."""
    req = dict(inputs or {})
    mode = str(req.get("mode") or "retiring_substations").strip()
    valid = ("imminent_rules", "retiring_substations", "pbm_target_stats", "ieepa_sec_filings", "gov_smallbiz_outliers")

    def _compute(vstore: _fa_store.VaultStore, _tstore: _fa_store.TelemetryStore) -> tuple[dict[str, Any], bool, str]:
        limit = _fa_security.clamp_limit(req.get("limit"), default=15, maximum=50)
        if mode == "retiring_substations":
            st = _fa_security.validate_state_code(req.get("state") or "")
            min_mw = float(req.get("min_mw") or 50.0)
            max_yr = int(req.get("max_retire_year") or 2030)
            sql = "SELECT * FROM grid_substations WHERE mw >= ? AND retire_year <= ?"
            args: list[Any] = [min_mw, max_yr]
            if st:
                sql += " AND state = ?"
                args.append(st)
            sql += " ORDER BY mw DESC LIMIT ?"
            args.append(limit)
            rows = [dict(r) for r in vstore.conn.execute(sql, tuple(args)).fetchall()]
            if not rows:
                return {"state": st or "ALL", "min_mw": min_mw}, False, "no_substations_matched"
            tot_mw = round(sum(float(r["mw"]) for r in rows), 1)
            return {"state": st or "ALL", "count": len(rows), "matched_mw": tot_mw, "substations": rows}, True, ""

        if mode == "imminent_rules":
            ag = str(req.get("agency") or "").strip().lower()
            min_score = int(req.get("min_score") or 0)
            sql = "SELECT * FROM reg_rules WHERE cliff_score >= ?"
            args_r: list[Any] = [min_score]
            if ag:
                sql += " AND LOWER(agency) LIKE ?"
                args_r.append(f"%{ag}%")
            sql += " ORDER BY cliff_score DESC, pub_date DESC LIMIT ?"
            args_r.append(limit)
            rows = [dict(r) for r in vstore.conn.execute(sql, tuple(args_r)).fetchall()]
            if not rows:
                return {}, False, "no_rules_matched"
            return {"count": len(rows), "rules": rows}, True, ""

        if mode == "pbm_target_stats":
            rows = []
            for r in vstore.conn.execute("SELECT * FROM pbm_stats ORDER BY plan_rows_2025 DESC LIMIT ?", (limit,)).fetchall():
                d = dict(r)
                try:
                    d["sample_ack_ids"] = json.loads(d.pop("sample_ack_ids_json") or "[]")
                except json.JSONDecodeError:
                    d["sample_ack_ids"] = []
                rows.append(d)
            if not rows:
                return {}, False, "no_pbm_stats_available"
            return {"count": len(rows), "pbm_vendors": rows}, True, ""

        if mode == "ieepa_sec_filings":
            rows = [dict(r) for r in vstore.conn.execute("SELECT * FROM ieepa_filings ORDER BY file_date DESC LIMIT ?", (limit,)).fetchall()]
            if not rows:
                return {}, False, "no_ieepa_filings_available"
            tot_hits = int(vstore.get_meta("sec_ieepa_total_hits", str(len(rows))) or len(rows))
            return {"sec_total_matches": tot_hits, "count": len(rows), "filings": rows}, True, ""

        # gov_smallbiz_outliers
        rows = [dict(r) for r in vstore.conn.execute("SELECT * FROM gov_outliers ORDER BY award_amount DESC LIMIT ?", (limit,)).fetchall()]
        if not rows:
            return {}, False, "no_gov_outliers_available"
        return {"count": len(rows), "awards": rows}, True, ""

    return _execute_telescope(
        card_id="us_regulatory_cliff_and_grid_radar_live",
        hand_id="h_us_reg_grid_radar_v1",
        mode=mode,
        valid_modes=valid,
        params={k: v for k, v in req.items() if k != "mode"},
        price_micros=price_micros,
        vault_db=vault_db,
        telemetry_db=telemetry_db,
        compute_fn=_compute,
    )


def run_ghost_tollbooth_xray(
    inputs: dict[str, Any],
    *,
    vault_db: str | Path,
    telemetry_db: str | Path,
    price_micros: int = GHOST_LIST_PRICE_MICROS,
    apify_probe_fn: ApifyProbeFn | None = None,
) -> dict[str, Any]:
    """Telescope 3: Ghost SaaS/Apify/On-Chain cash printers + Reverse-Trap anonymized smart-money gaze."""
    req = dict(inputs or {})
    mode = str(req.get("mode") or "apify_ghost_xray").strip()
    valid = ("onchain_net_printers", "apify_ghost_xray", "github_t0_breakouts", "smart_money_gaze")

    def _compute(vstore: _fa_store.VaultStore, tstore: _fa_store.TelemetryStore) -> tuple[dict[str, Any], bool, str]:
        limit = _fa_security.clamp_limit(req.get("limit"), default=10, maximum=40)
        if mode == "onchain_net_printers":
            cat = str(req.get("category") or "").strip().lower()
            sql = "SELECT * FROM onchain_printers"
            args_o: list[Any] = []
            if cat and cat != "all":
                sql += " WHERE LOWER(category) LIKE ?"
                args_o.append(f"%{cat}%")
            sql += " ORDER BY rev_30d DESC LIMIT ?"
            args_o.append(limit)
            rows = []
            for r in vstore.conn.execute(sql, tuple(args_o)).fetchall():
                d = dict(r)
                try:
                    d["chains"] = json.loads(d.pop("chains_json") or "[]")
                except json.JSONDecodeError:
                    d["chains"] = []
                rows.append(d)
            if not rows:
                return {}, False, "no_onchain_printers_matched"
            return {"count": len(rows), "protocols": rows}, True, ""

        if mode == "apify_ghost_xray":
            actor_slug = str(req.get("actor_slug") or "").strip()
            if actor_slug:
                tilde = _fa_security.validate_apify_slug(actor_slug)
                canon = tilde.replace("~", "/")
                prober = apify_probe_fn or _fa_sensors.fetch_live_apify_actor_xray
                xray = prober(canon)
                return {"mode": "single_actor_xray", "actor": xray}, True, ""
            rows = [dict(r) for r in vstore.conn.execute("SELECT * FROM apify_ghosts ORDER BY runs_30d DESC LIMIT ?", (limit,)).fetchall()]
            if not rows:
                return {}, False, "no_apify_ghosts_available"
            return {"count": len(rows), "actors": rows}, True, ""

        if mode == "github_t0_breakouts":
            rows = [dict(r) for r in vstore.conn.execute("SELECT * FROM github_breakouts ORDER BY stars DESC LIMIT ?", (limit,)).fetchall()]
            if not rows:
                return {}, False, "no_github_breakouts_available"
            return {"count": len(rows), "repos": rows}, True, ""

        # smart_money_gaze: anonymized topic heatmap from Reverse-Trap Telemetry
        heatmap = tstore.smart_money_heatmap(limit=limit)
        tot_row = tstore.conn.execute("SELECT COUNT(*) AS c FROM gaze_events").fetchone()
        total_events = int(tot_row["c"] or 0) if tot_row else 0
        return {
            "total_anonymized_events": total_events,
            "privacy_guarantee": "strictly_bucketed_zero_pii_zero_keys",
            "heatmap": heatmap,
        }, True, ""

    return _execute_telescope(
        card_id="ghost_tollbooth_revenue_xray_live",
        hand_id="h_ghost_tollbooth_xray_v1",
        mode=mode,
        valid_modes=valid,
        params={k: v for k, v in req.items() if k != "mode"},
        price_micros=price_micros,
        vault_db=vault_db,
        telemetry_db=telemetry_db,
        compute_fn=_compute,
    )


def _table_has_col(vstore: _fa_store.VaultStore, table: str, col: str) -> bool:
    try:
        return col in {str(r["name"]) for r in vstore.conn.execute(f"PRAGMA table_info({table})").fetchall()}
    except sqlite3.OperationalError:
        return False


def run_live_saas_js_api_autopsy(
    inputs: dict[str, Any],
    *,
    vault_db: str | Path,
    telemetry_db: str | Path,
    price_micros: int = AUTOPSY_LIST_PRICE_MICROS,
    autopsy_fn: AutopsyProbeFn | None = None,
) -> dict[str, Any]:
    """Telescope 4: Live first-party JS/WASM bundle, hidden /api/* routes, stack & verified Wayback pricing autopsy ($0.10)."""
    req = dict(inputs or {})
    mode = str(req.get("mode") or "routes_and_stack").strip()
    valid = ("full_autopsy", "routes_and_stack", "wayback_price_history", "cached_catalog")

    def _compute(vstore: _fa_store.VaultStore, _tstore: _fa_store.TelemetryStore) -> tuple[dict[str, Any], bool, str]:
        limit = _fa_security.clamp_limit(req.get("limit"), default=10, maximum=30)
        has_wasm_col = _table_has_col(vstore, "autopsy_reports", "wasm_analysis_json")
        sel_wasm = ", wasm_analysis_json" if has_wasm_col else ""

        if mode == "cached_catalog":
            try:
                rows = vstore.conn.execute(
                    f"SELECT target_host, target_url, js_files_scanned, api_routes_json, outsourced_stack_json, "
                    f"unit_econ_constants_json, wayback_pricing_json, clone_blueprint_json, updated_at{sel_wasm} "
                    f"FROM autopsy_reports ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            except Exception:
                rows = []
            items = []
            for r in rows:
                routes = json.loads(r["api_routes_json"] or "[]")
                stack = json.loads(r["outsourced_stack_json"] or "[]")
                uconst = json.loads(r["unit_econ_constants_json"] or "{}")
                wb = json.loads(r["wayback_pricing_json"] or "{}")
                bp = json.loads(r["clone_blueprint_json"] or "{}")
                wasm_raw = json.loads(r["wasm_analysis_json"] or "[]") if has_wasm_col else []
                wasm_exports = _fa_security.extract_wasm_exports(wasm_raw)
                hike_ok, hike_pct, matched_diffs = _fa_security.extract_verified_matched_tier_diffs(wb)
                pdiff = wb.get("price_diff") if isinstance(wb.get("price_diff"), dict) else {}
                items.append({
                    "target_host": r["target_host"],
                    "target_url": r["target_url"],
                    "js_files_scanned": r["js_files_scanned"],
                    "api_route_count": len(routes),
                    "sample_routes": routes[:10],
                    "outsourced_stack": stack,
                    "unit_econ_constants": uconst,
                    "wasm_modules_count": len(wasm_raw) if isinstance(wasm_raw, list) else 0,
                    "wasm_exports": wasm_exports[:20],
                    "wayback_snapshot_count": int(wb.get("snapshot_count") or 0),
                    "wayback_price_hike": hike_ok,
                    "wayback_price_hike_ge_25pct": hike_ok,
                    "wayback_price_hike_pct": hike_pct,
                    "matched_tier_diffs": matched_diffs,
                    "wayback_chosen_path": wb.get("chosen_path") or pdiff.get("probed_path") or "",
                    "wayback_oldest_month": pdiff.get("oldest_month"),
                    "wayback_newest_month": pdiff.get("newest_month"),
                    "wayback_oldest_archive_url": wb.get("oldest_archive_url") or pdiff.get("oldest_archive_url") or "",
                    "wayback_newest_archive_url": wb.get("newest_archive_url") or pdiff.get("newest_archive_url") or "",
                    "moat_assessment": bp.get("moat_assessment", ""),
                    "clone_blueprint": bp,
                    "updated_at": r["updated_at"],
                })
            if not items:
                return {}, False, "no_autopsy_catalog_available"
            return {"count": len(items), "targets": items}, True, ""

        raw_url = str(req.get("url") or "").strip()
        if not raw_url:
            return {}, False, "missing_required_url"
        validated_url = _fa_security.safe_public_https_url(raw_url, resolve_dns=True)

        if autopsy_fn is not None:
            rep = autopsy_fn(validated_url, mode)
            if not isinstance(rep, dict) or not rep:
                return {}, False, "empty_autopsy_result"
            return rep, True, ""

        if mode == "wayback_price_history":
            import urllib.parse as _up

            host = (_up.urlparse(validated_url).hostname or "").lower()
            vault_wasm_exports: list[str] = []
            vault_blueprint: dict[str, Any] = {}
            cached_wb: dict[str, Any] = {}
            if host:
                try:
                    arow = vstore.conn.execute(
                        f"SELECT wayback_pricing_json, clone_blueprint_json{sel_wasm} FROM autopsy_reports WHERE target_host=?",
                        (host,),
                    ).fetchone()
                    if arow:
                        cached_wb = json.loads(arow["wayback_pricing_json"] or "{}")
                        vault_blueprint = json.loads(arow["clone_blueprint_json"] or "{}")
                        if has_wasm_col:
                            vault_wasm_exports = _fa_security.extract_wasm_exports(json.loads(arow["wasm_analysis_json"] or "[]"))
                except Exception:
                    pass

            try:
                wb = _fa_autopsy.fetch_wayback_pricing_history(validated_url, timeout=12.0)
            except Exception as exc:
                wb = {"ok": False, "snapshots": [], "error": str(exc)}
            if not wb.get("snapshots") and cached_wb.get("snapshots"):
                wb = {**cached_wb, "ok": True, "source": "vault_autopsy_fallback"}
            if not wb.get("ok") or not wb.get("snapshots"):
                return wb, False, str(wb.get("error") or "no_wayback_snapshots")

            pdiff = wb.get("price_diff") if isinstance(wb.get("price_diff"), dict) else {}
            hike_ok, hike_pct, matched_diffs = _fa_security.extract_verified_matched_tier_diffs(wb)
            top_diff = matched_diffs[0] if matched_diffs else {}
            enriched_wb = {
                **wb,
                "price_hike_detected": hike_ok,
                "price_hike_ge_25pct": hike_ok,
                "price_hike_threshold_pct": 25.0,
                "price_hike_pct": hike_pct,
                "matched_tier_diffs": matched_diffs,
                "oldest_month": pdiff.get("oldest_month"),
                "newest_month": pdiff.get("newest_month"),
                "oldest_prices_usd": pdiff.get("oldest_prices_usd") or [],
                "newest_prices_usd": pdiff.get("newest_prices_usd") or [],
                "oldest_archive_url": wb.get("oldest_archive_url") or pdiff.get("oldest_archive_url") or top_diff.get("oldest_archive_url") or "",
                "newest_archive_url": wb.get("newest_archive_url") or pdiff.get("newest_archive_url") or top_diff.get("newest_archive_url") or "",
                "old_snippet": wb.get("old_snippet") or pdiff.get("old_snippet") or top_diff.get("old_snippet") or "",
                "new_snippet": wb.get("new_snippet") or pdiff.get("new_snippet") or top_diff.get("new_snippet") or "",
                "wasm_exports": vault_wasm_exports[:30],
                "clone_blueprint": vault_blueprint,
            }
            return enriched_wb, True, ""

        rep = _fa_autopsy.run_live_autopsy(
            validated_url,
            probe_public_json=bool(req.get("probe_public_json", True)),
            include_wayback=(mode == "full_autopsy"),
            max_js_files=int(req.get("max_js_files") or 80),
            timeout_sec=10.0,
        )
        wasm_raw = rep.get("wasm_analysis") or []
        wasm_exports = _fa_security.extract_wasm_exports(wasm_raw)
        if int(rep.get("js_files_scanned") or 0) == 0 and len(rep.get("api_routes") or []) == 0 and not wasm_raw:
            return {}, False, "empty_static_bundle_probe"
        wb_rep = rep.get("wayback_pricing") if isinstance(rep.get("wayback_pricing"), dict) else {}
        hike_ok, hike_pct, matched_diffs = _fa_security.extract_verified_matched_tier_diffs(wb_rep)
        rep_out = {
            **rep,
            "wasm_exports": wasm_exports,
            "matched_tier_diffs": matched_diffs,
            "verified_price_hike_ge_25pct": hike_ok,
            "verified_price_hike_pct": hike_pct,
        }
        return rep_out, True, ""

    return _execute_telescope(
        card_id="live_saas_js_api_autopsy_live",
        hand_id="h_live_saas_js_api_autopsy_v1",
        mode=mode,
        valid_modes=valid,
        params={k: v for k, v in req.items() if k != "mode"},
        price_micros=price_micros,
        vault_db=vault_db,
        telemetry_db=telemetry_db,
        compute_fn=_compute,
        url_fields=("url",),
    )


def _enrich_ticker_context_from_vault(
    vstore: _fa_store.VaultStore,
    tkr: str,
    req: dict[str, Any],
) -> dict[str, Any]:
    """Hydrate missing SEC/IEEPA/FDA/Item4.02 Vault metadata for ticker redteam verification."""
    ctx = dict(req)
    try:
        ir = vstore.conn.execute(
            "SELECT * FROM ieepa_residuals WHERE ticker=? ORDER BY has_factory_clause DESC, COALESCE(refund_claimed_usd, 0) DESC LIMIT 1",
            (tkr,),
        ).fetchone()
    except Exception:
        ir = None
    if ir:
        ctx.setdefault("channel", "ieepa_residuals")
        if ir["entity_name"] and not ctx.get("entity_name"):
            ctx["entity_name"] = ir["entity_name"]
        if ir["market_cap_usd"] and not ctx.get("market_cap_usd"):
            ctx["market_cap_usd"] = float(ir["market_cap_usd"])
        if ir["refund_claimed_usd"] is not None and ctx.get("refund_claimed_usd") is None:
            ctx["refund_claimed_usd"] = float(ir["refund_claimed_usd"])
        if ir["refund_to_mcap_ratio"] is not None and ctx.get("refund_to_mcap_ratio") is None:
            ctx["refund_to_mcap_ratio"] = float(ir["refund_to_mcap_ratio"])
        if ir["has_factory_clause"] and not ctx.get("has_factory_clause"):
            ctx["has_factory_clause"] = int(ir["has_factory_clause"])
        if ir["ieepa_sentence"] and not ctx.get("ieepa_sentence"):
            ctx["ieepa_sentence"] = ir["ieepa_sentence"]
        if ir["filing_url"] and not ctx.get("filing_url"):
            ctx["filing_url"] = ir["filing_url"]

    try:
        fr = vstore.conn.execute(
            "SELECT * FROM fda_prv_residuals WHERE ticker=? LIMIT 1",
            (tkr,),
        ).fetchone()
    except Exception:
        fr = None
    if fr:
        ctx.setdefault("channel", "fda_prv_residuals")
        if fr["entity_name"] and not ctx.get("entity_name"):
            ctx["entity_name"] = fr["entity_name"]
        if fr["market_cap_usd"] and not ctx.get("market_cap_usd"):
            ctx["market_cap_usd"] = float(fr["market_cap_usd"])
        if fr["est_prv_usd"] and not ctx.get("est_prv_usd"):
            ctx["est_prv_usd"] = float(fr["est_prv_usd"])

    try:
        b402 = vstore.conn.execute(
            "SELECT * FROM sec_item402_blowups WHERE ticker=? ORDER BY file_date DESC LIMIT 1",
            (tkr,),
        ).fetchone()
    except Exception:
        b402 = None
    if b402:
        ctx.setdefault("channel", "sec_item402_blowups")
        if b402["entity_name"] and not ctx.get("entity_name"):
            ctx["entity_name"] = b402["entity_name"]
        if b402["market_cap_usd"] and not ctx.get("market_cap_usd"):
            ctx["market_cap_usd"] = float(b402["market_cap_usd"])
        if b402["item_code"] and not ctx.get("item_code"):
            ctx["item_code"] = b402["item_code"]
        if b402["filing_url"] and not ctx.get("filing_url"):
            ctx["filing_url"] = b402["filing_url"]
    return ctx


def _vault_redteam_kill_fallback(
    vstore: _fa_store.VaultStore,
    tkr: str,
    live_verdict: dict[str, Any],
) -> dict[str, Any] | None:
    """Fallback to persisted primary-source SEC redteam_kills if live SEC EFTS is temporarily unreachable."""
    try:
        rk = vstore.conn.execute(
            "SELECT * FROM redteam_kills WHERE target_key=? ORDER BY killed_at DESC LIMIT 1",
            (tkr,),
        ).fetchone()
    except Exception:
        rk = None
    if not rk:
        return None
    knife = str(rk["killed_by_knife"] or "")
    if not knife.startswith(("K1_", "K2_", "K4_")):
        return None
    return {
        "status": "EXECUTED_BY_REDTEAM",
        "target": tkr,
        "target_type": "ticker",
        "channel": str(rk["channel"] or "vault_redteam_kills"),
        "killed_by_knife": knife,
        "kill_reason": f"{rk['kill_reason']} [vault_sec_fallback]",
        "primary_source_evidence": str(rk["primary_source_evidence"] or ""),
        "blood_score": 0,
        "fallback_source": "vault_redteam_kills",
        "live_check_status": str(live_verdict.get("status") or ""),
        "knives": [{"knife": knife, "passed": False, "detail": str(rk["kill_reason"] or "")}],
    }


def run_dark_matter_redteam_radar(
    inputs: dict[str, Any],
    *,
    vault_db: str | Path,
    telemetry_db: str | Path,
    price_micros: int = DARKMATTER_LIST_PRICE_MICROS,
    redteam_fn: RedteamProbeFn | None = None,
) -> dict[str, Any]:
    """Telescope 5: SEC IEEPA/Item4.02, Japan <=4x M&A, zero-PII PBM benchmarks, OEMs, Gravity, Polymarket, Verified Hikes & Red-Team 5-knife verifier ($0.12)."""
    req = dict(inputs or {})
    mode = str(req.get("mode") or "ieepa_clawback").strip()
    valid = (
        "ieepa_clawback",
        "item402_blowups",
        "japan_ma_undervalued",
        "pbm_industry_benchmarks",
        "gravity_anomalies",
        "supply_chain_oem",
        "polymarket_anomalies",
        "verified_price_hikes",
        "redteam_verify",
        "redteam_kill_log",
    )

    def _compute(vstore: _fa_store.VaultStore, _tstore: _fa_store.TelemetryStore) -> tuple[dict[str, Any], bool, str]:
        limit = _fa_security.clamp_limit(req.get("limit"), default=12, maximum=40)

        if mode == "ieepa_clawback":
            factory_only = bool(req.get("factory_only", False))
            tkr_filter = str(req.get("ticker") or "").strip()
            if tkr_filter:
                tkr_filter = _fa_security.validate_ticker(tkr_filter)
            sql = (
                "SELECT adsh, ticker, entity_name, form, file_date, refund_claimed_usd, factory_payable_usd, "
                "unbooked_usd, market_cap_usd, refund_to_mcap_ratio, has_factory_clause, "
                "customer_refund_program_flag, customer_refund_usd, ieepa_sentence, snippet, filing_url, updated_at "
                "FROM ieepa_residuals WHERE 1=1"
            )
            args: list[Any] = []
            if factory_only:
                sql += " AND has_factory_clause = 1"
            if tkr_filter:
                sql += " AND ticker = ?"
                args.append(tkr_filter)
            sql += " ORDER BY has_factory_clause DESC, COALESCE(refund_claimed_usd, 0) DESC LIMIT ?"
            args.append(limit)
            try:
                rows = [dict(r) for r in vstore.conn.execute(sql, tuple(args)).fetchall()]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_ieepa_residuals_matched"
            return {"count": len(rows), "filings": rows}, True, ""

        if mode == "item402_blowups":
            try:
                rows = [
                    dict(r)
                    for r in vstore.conn.execute(
                        "SELECT adsh, ticker, entity_name, form, file_date, item_code, market_cap_usd, snippet, filing_url, updated_at "
                        "FROM sec_item402_blowups ORDER BY file_date DESC, COALESCE(market_cap_usd, 0) DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                ]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_item402_blowups_available"
            return {"count": len(rows), "blowups": rows}, True, ""

        if mode == "japan_ma_undervalued":
            max_mult = float(req.get("max_multiple") or 4.0)
            src_filter = str(req.get("source") or "all").strip().lower()
            if src_filter not in ("all", "tranbi", "batonz", "rakkoma"):
                return {}, False, f"invalid_source:{src_filter}"
            has_ps = _table_has_col(vstore, "japan_ma_deals", "profit_status")
            sel_ps = ", profit_status" if has_ps else ""
            sql = (
                f"SELECT deal_id, source, title_ja, category, region, ask_price_jpy, ask_price_usd, "
                f"revenue_jpy_low, profit_jpy_low, profit_multiple, employees_text, reason_ja, url, updated_at{sel_ps} "
                f"FROM japan_ma_deals WHERE profit_jpy_low > 0 AND profit_multiple IS NOT NULL AND profit_multiple <= ? AND ask_price_jpy >= 10000"
            )
            args_j: list[Any] = [max_mult]
            if src_filter != "all":
                sql += " AND source = ?"
                args_j.append(src_filter)
            sql += " ORDER BY profit_multiple ASC, ask_price_jpy ASC LIMIT ?"
            args_j.append(limit)
            try:
                rows = [dict(r) for r in vstore.conn.execute(sql, tuple(args_j)).fetchall()]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_japan_ma_deals_matched"
            return {"count": len(rows), "max_multiple": max_mult, "deals": rows}, True, ""

        if mode == "pbm_industry_benchmarks":
            # STRICTLY DESENSITIZED AGGREGATE BY PBM VENDOR & STATE: ZERO SPONSOR NAMES, EINS, OR PHONES!
            try:
                rows = [
                    dict(r)
                    for r in vstore.conn.execute(
                        "SELECT pbm_vendor, state, COUNT(*) AS employer_count, SUM(participants) AS total_participants, "
                        "ROUND(SUM(direct_comp_usd), 2) AS total_direct_comp_usd, ROUND(MAX(direct_comp_usd), 2) AS max_single_contract_usd "
                        "FROM pbm_sponsors WHERE UPPER(pbm_vendor) NOT LIKE '%CIGNA HEALTH%' AND participants > 0 "
                        "GROUP BY pbm_vendor, state ORDER BY total_direct_comp_usd DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                ]
                if not rows:
                    rows = [
                        dict(r)
                        for r in vstore.conn.execute(
                            "SELECT pbm_vendor, state, COUNT(*) AS employer_count, SUM(participants) AS total_participants, "
                            "ROUND(SUM(direct_comp_usd), 2) AS total_direct_comp_usd, ROUND(MAX(direct_comp_usd), 2) AS max_single_contract_usd "
                            "FROM pbm_sponsors GROUP BY pbm_vendor, state ORDER BY total_direct_comp_usd DESC LIMIT ?",
                            (limit,),
                        ).fetchall()
                    ]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_pbm_benchmarks_available"
            return {
                "count": len(rows),
                "privacy_guarantee": "strictly_aggregated_zero_named_contacts_zero_pii",
                "benchmarks": rows,
            }, True, ""

        if mode == "gravity_anomalies":
            try:
                rows = [
                    dict(r)
                    for r in vstore.conn.execute(
                        "SELECT anomaly_key, source_table, entity_name, ticker_or_id, domain, "
                        "cash_usd, cash_period, headcount, headcount_source, cash_per_employee, "
                        "media_mentions_90d, silence_score, idiot_index, omega_alpha, updated_at "
                        "FROM gravity_anomalies ORDER BY COALESCE(omega_alpha, 0) DESC, COALESCE(idiot_index, 0) DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                ]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_gravity_anomalies_available"
            return {"count": len(rows), "anomalies": rows}, True, ""

        if mode == "supply_chain_oem":
            tkr_filter = str(req.get("ticker") or "").strip()
            if tkr_filter:
                tkr_filter = _fa_security.validate_ticker(tkr_filter)
            sql = (
                "SELECT importer_name, ticker, supplier_name, supplier_country, supplier_country_code, "
                "supplier_city, total_shipments, shipments_12m, hs_codes_json, provider, updated_at "
                "FROM supply_chain_links WHERE 1=1"
            )
            args_sc: list[Any] = []
            if tkr_filter:
                sql += " AND ticker = ?"
                args_sc.append(tkr_filter)
            sql += " ORDER BY COALESCE(total_shipments, 0) DESC LIMIT ?"
            args_sc.append(limit)
            try:
                rows = []
                for r in vstore.conn.execute(sql, tuple(args_sc)).fetchall():
                    d = dict(r)
                    try:
                        d["hs_codes"] = json.loads(d.get("hs_codes_json") or "[]")
                    except json.JSONDecodeError:
                        d["hs_codes"] = []
                    rows.append(d)
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_supply_chain_links_available"
            return {"count": len(rows), "links": rows}, True, ""

        if mode == "polymarket_anomalies":
            ak_filter = str(req.get("anomaly_kind") or "").strip().lower()
            min_vol = float(req.get("min_volume_usd") or 0.0)
            sql = (
                "SELECT market_id, question, slug, volume_usd, liquidity_usd, yes_price, spread_bps, "
                "end_date, anomaly_kind, url, updated_at FROM polymarket_anomalies WHERE COALESCE(volume_usd, 0) >= ?"
            )
            args_pm: list[Any] = [min_vol]
            if ak_filter and ak_filter != "all":
                sql += " AND LOWER(anomaly_kind) LIKE ?"
                args_pm.append(f"%{ak_filter}%")
            sql += " ORDER BY COALESCE(volume_usd, 0) DESC, COALESCE(spread_bps, 0) DESC LIMIT ?"
            args_pm.append(limit)
            try:
                rows = [dict(r) for r in vstore.conn.execute(sql, tuple(args_pm)).fetchall()]
            except Exception:
                rows = []
            if not rows:
                return {}, False, "no_polymarket_anomalies_available"
            return {"count": len(rows), "anomalies": rows}, True, ""

        if mode == "verified_price_hikes":
            min_hike = float(req.get("min_hike_pct") or 25.0)
            has_wasm_col = _table_has_col(vstore, "autopsy_reports", "wasm_analysis_json")
            sel_wasm = ", wasm_analysis_json" if has_wasm_col else ""
            try:
                raw_rows = vstore.conn.execute(
                    f"SELECT target_host, target_url, outsourced_stack_json, wayback_pricing_json, clone_blueprint_json, updated_at{sel_wasm} "
                    f"FROM autopsy_reports ORDER BY updated_at DESC",
                ).fetchall()
            except Exception:
                raw_rows = []
            hikes: list[dict[str, Any]] = []
            for r in raw_rows:
                wb = json.loads(r["wayback_pricing_json"] or "{}")
                hike_ok, hike_pct, matched_diffs = _fa_security.extract_verified_matched_tier_diffs(wb)
                if not (hike_ok and hike_pct is not None and hike_pct >= min_hike):
                    continue
                pdiff = wb.get("price_diff") if isinstance(wb.get("price_diff"), dict) else {}
                wasm_exports = _fa_security.extract_wasm_exports(json.loads(r["wasm_analysis_json"] or "[]")) if has_wasm_col else []
                hikes.append({
                    "target_host": r["target_host"],
                    "target_url": r["target_url"],
                    "chosen_path": wb.get("chosen_path") or pdiff.get("probed_path") or "",
                    "price_hike_pct": hike_pct,
                    "matched_tier_diffs": matched_diffs,
                    "oldest_archive_url": wb.get("oldest_archive_url") or pdiff.get("oldest_archive_url") or "",
                    "newest_archive_url": wb.get("newest_archive_url") or pdiff.get("newest_archive_url") or "",
                    "outsourced_stack": json.loads(r["outsourced_stack_json"] or "[]"),
                    "wasm_exports": wasm_exports[:20],
                    "clone_blueprint": json.loads(r["clone_blueprint_json"] or "{}"),
                    "updated_at": r["updated_at"],
                })
            hikes.sort(key=lambda x: float(x["price_hike_pct"]), reverse=True)
            hikes = hikes[:limit]
            if not hikes:
                return {}, False, "no_verified_price_hikes_available"
            return {"count": len(hikes), "min_hike_pct": min_hike, "hikes": hikes}, True, ""

        if mode == "redteam_verify":
            tkr = str(req.get("ticker") or "").strip()
            target_url = str(req.get("url") or "").strip()
            if not tkr and not target_url:
                return {}, False, "missing_ticker_or_url"
            if tkr:
                tkr = _fa_security.validate_ticker(tkr)
                enriched_ctx = _enrich_ticker_context_from_vault(vstore, tkr, req)
                verdict = (
                    redteam_fn("ticker", tkr, enriched_ctx)
                    if redteam_fn is not None
                    else _fa_redteam.verify_single_target(target_type="ticker", identifier=tkr, context=enriched_ctx, store=vstore)
                )
                if redteam_fn is None and verdict.get("status") != "EXECUTED_BY_REDTEAM":
                    fb_kill = _vault_redteam_kill_fallback(vstore, tkr, verdict)
                    if fb_kill is not None:
                        verdict = fb_kill
            else:
                validated_u = _fa_security.safe_public_https_url(target_url, resolve_dns=True)
                verdict = (
                    redteam_fn("url", validated_u, req)
                    if redteam_fn is not None
                    else _fa_redteam.verify_single_target(target_type="url", identifier=validated_u, context=req, store=vstore)
                )
            return verdict, True, ""

        # redteam_kill_log
        try:
            rows = [
                dict(r)
                for r in vstore.conn.execute(
                    "SELECT kill_id, target_key, channel, title, killed_by_knife, kill_reason, primary_source_evidence, killed_at "
                    "FROM redteam_kills ORDER BY killed_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
        except Exception:
            rows = []
        if not rows:
            return {}, False, "no_redteam_kills_recorded"
        return {"count": len(rows), "kills": rows}, True, ""

    return _execute_telescope(
        card_id="dark_matter_residual_and_redteam_radar_live",
        hand_id="h_dark_matter_redteam_radar_v1",
        mode=mode,
        valid_modes=valid,
        params={k: v for k, v in req.items() if k != "mode"},
        price_micros=price_micros,
        vault_db=vault_db,
        telemetry_db=telemetry_db,
        compute_fn=_compute,
        url_fields=("url",),
    )
