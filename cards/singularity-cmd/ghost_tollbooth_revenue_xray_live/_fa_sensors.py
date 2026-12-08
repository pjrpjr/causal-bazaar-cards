"""Live 4-channel espionage sensors over involuntary primary sources (pure Python stdlib)."""

from __future__ import annotations

import io
import json
import re
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from . import _fa_security, _fa_store
except ImportError:
    import _fa_security  # type: ignore[no-redef]
    import _fa_store  # type: ignore[no-redef]

_UA = "FastMeshFindAnything/1.0 (admin@fastmesh.dev)"
_CACHE_TTL_7D = 7 * 86_400

_DEFILLAMA_EXCLUDE = frozenset({
    "tether", "circle", "uniswap", "aave", "lido", "jito", "solana", "ethereum", "tron",
    "hyperliquid", "pump", "raydium", "pancakeswap", "meteora", "orca", "maker", "sky",
    "ethena", "pendle", "gmx", "dydx", "phantom", "metamask", "coinbase", "binance",
    "bitcoin", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "sui",
    "chainlink", "eigenlayer", "morpho", "compound", "curve", "balancer", "sushi",
    "paxos", "grayscale", "maple", "ondo", "justlend", "spark", "venus", "ether.fi",
    "ripple", "thorchain", "aerodrome", "trojan", "maestro", "banana gun", "photon",
    "bullx", "axiom", "gmgn", "polymarket", "kalshi", "opensea", "blur", "magiceden",
})

_APIFY_BIG_CREATORS = frozenset({
    "apify", "clockworks", "compass", "apidojo", "epctex", "lukaskrivka", "drobnikj",
    "junglee", "curious_coder", "streamers",
})

_PJM_MISO_ERCOT_STATES = {
    "PA": "PJM", "OH": "PJM", "VA": "PJM", "WV": "PJM", "MD": "PJM", "NJ": "PJM",
    "DE": "PJM", "KY": "PJM", "NC": "PJM", "IN": "PJM/MISO", "IL": "PJM/MISO",
    "MI": "MISO", "WI": "MISO", "MN": "MISO", "TX": "ERCOT",
}


def _http_bytes(url: str, *, data: Any = None, headers: dict[str, str] | None = None, timeout: float = 22.0) -> bytes:
    _fa_security.validate_public_https_url(url)
    hdrs = {"User-Agent": _UA, "Accept": "application/json, text/html, */*"}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_json(url: str, *, data: Any = None, headers: dict[str, str] | None = None, timeout: float = 22.0) -> Any:
    raw = _http_bytes(url, data=data, headers=headers, timeout=timeout)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _hl_post(payload: dict[str, Any], *, timeout: float = 12.0) -> Any:
    """POST a JSON payload to the public Hyperliquid Info API."""
    return _http_json("https://api.hyperliquid.xyz/info", data=payload, timeout=timeout)


def _cached_download(url: str, cache_path: Path, *, max_age_sec: int = _CACHE_TTL_7D, timeout: float = 45.0) -> Path:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    if cache_path.is_file() and (now - cache_path.stat().st_mtime) < max_age_sec and cache_path.stat().st_size > 10_000:
        return cache_path
    raw = _http_bytes(url, timeout=timeout)
    if len(raw) < 10_000:
        raise ValueError(f"Unexpected tiny download ({len(raw)} bytes) from {url}")
    tmp = cache_path.with_suffix(".tmp")
    tmp.write_bytes(raw)
    tmp.replace(cache_path)
    return cache_path


def fetch_live_wallet_dna(address: str, *, timeout: float = 12.0) -> dict[str, Any]:
    """Live Hyperliquid Info API DNA probe for an arbitrary 0x wallet address."""
    addr = _fa_security.validate_eth_address(address)
    st = _http_json("https://api.hyperliquid.xyz/info", data={"type": "clearinghouseState", "user": addr}, timeout=timeout)
    fills = _http_json("https://api.hyperliquid.xyz/info", data={"type": "userFills", "user": addr}, timeout=timeout)
    margin = st.get("marginSummary") or {}
    equity = float(margin.get("accountValue") or 0.0)
    positions = []
    for ap in (st.get("assetPositions") or [])[:8]:
        pos = ap.get("position") or {}
        positions.append({
            "coin": str(pos.get("coin") or ""),
            "szi": str(pos.get("szi") or "0"),
            "position_value_usd": round(float(pos.get("positionValue") or 0.0), 2),
            "unrealized_pnl_usd": round(float(pos.get("unrealizedPnl") or 0.0), 2),
            "leverage": pos.get("leverage"),
        })
    recent_fills = list(fills[:60]) if isinstance(fills, list) else []
    coin_counts: Counter[str] = Counter()
    buy_cnt = 0
    notionals: list[float] = []
    for fl in recent_fills:
        c = str(fl.get("coin") or "")
        if c:
            coin_counts[c] += 1
        if str(fl.get("side") or "").upper() == "B":
            buy_cnt += 1
        try:
            notionals.append(abs(float(fl.get("px") or 0.0) * float(fl.get("sz") or 0.0)))
        except (TypeError, ValueError):
            pass
    n_fills = len(recent_fills)
    avg_notional = round(sum(notionals) / max(1, len(notionals)), 2)
    return {
        "address": addr,
        "account_value_usd": round(equity, 2),
        "open_positions": positions,
        "recent_fills_sampled": n_fills,
        "top_coins": coin_counts.most_common(5),
        "long_ratio": round(buy_cnt / max(1, n_fills), 3),
        "avg_fill_notional_usd": avg_notional,
        "probed_at_utc": _fa_security.utc_now_iso(),
    }


def fetch_live_apify_actor_xray(actor_slug: str, *, timeout: float = 15.0) -> dict[str, Any]:
    """Live Apify Store X-Ray for a single 'user/actor-name' actor."""
    tilde_slug = _fa_security.validate_apify_slug(actor_slug)
    user, name = tilde_slug.split("~", 1)
    canonical = f"{user}/{name}"
    det = _http_json(f"https://api.apify.com/v2/acts/{tilde_slug}", timeout=timeout).get("data") or {}
    if not det or not det.get("title"):
        raise ValueError(f"Apify actor '{canonical}' not found")
    stats = det.get("stats") or {}
    u30 = int(stats.get("totalUsers30Days") or 0)
    runs_obj = stats.get("publicActorRunStats30Days") or {}
    runs30 = int(runs_obj.get("SUCCEEDED") or 0)
    total_runs = int(stats.get("totalRuns") or 0)
    pinfos = det.get("pricingInfos") or []
    last_pr = pinfos[-1] if pinfos else {}
    pmodel = str(last_pr.get("pricingModel") or "FREE")
    evs = ((last_pr.get("pricingPerEvent") or {}).get("actorChargeEvents") or {})
    ev_parts = []
    parsed_event_prices: list[float] = []
    for ek, ev in list(evs.items())[:5]:
        desc = str(ev.get("eventDescription") or "")
        ev_parts.append(f"{ek}:{desc}")
        if ev.get("eventPriceUsd") is not None:
            try:
                p_val = float(ev["eventPriceUsd"])
                if p_val > 0:
                    parsed_event_prices.append(p_val)
            except (TypeError, ValueError):
                pass
    pricing_summary = f"{pmodel} " + ("; ".join(ev_parts) if ev_parts else str(last_pr.get("pricePerUnitUsd") or ""))
    # Strictly derive monthly floor from actual parsed API pricing (zero hardcoded $0.004 or $10 fallbacks)
    est_floor = 0.0
    parsed_unit_usd: float | None = None
    if pmodel == "PAY_PER_EVENT":
        if parsed_event_prices:
            parsed_unit_usd = min(parsed_event_prices)
            est_floor = round(runs30 * parsed_unit_usd * 0.8, 2)
    elif pmodel in ("PRICE_PER_DATASET_ITEM", "FLAT_PRICE_PER_MONTH"):
        raw_unit = last_pr.get("pricePerUnitUsd")
        if raw_unit is not None:
            try:
                unit = float(raw_unit)
                if unit > 0:
                    parsed_unit_usd = unit
                    est_floor = round(u30 * unit * 0.8, 2)
            except (TypeError, ValueError):
                pass
    return {
        "actor_slug": canonical,
        "username": str(det.get("username") or user),
        "title": str(det.get("title") or "")[:140],
        "u30d": u30,
        "runs_30d": runs30,
        "total_runs": total_runs,
        "pricing_model": pmodel,
        "pricing_summary": pricing_summary[:220],
        "pricing_unit_usd": parsed_unit_usd,
        "est_monthly_floor_usd": est_floor,
        "probed_at_utc": _fa_security.utc_now_iso(),
    }


def sweep_hyperliquid(store: _fa_store.VaultStore) -> dict[str, Any]:
    """Channel 1: Hyperliquid 47k live leaderboard + top anonymous quant vaults + top-8 DNA."""
    now = _fa_security.utc_now_iso()
    stats = {"total_rows": 0, "mega_upserted": 0, "small_upserted": 0, "vaults_upserted": 0, "dna_probed": 0, "errors": []}

    gods_to_probe: list[str] = []
    try:
        lb = _http_json("https://stats-data.hyperliquid.xyz/Mainnet/leaderboard", timeout=20.0)
        rows = lb.get("leaderboardRows") or []
        stats["total_rows"] = len(rows)
        mega: list[tuple[float, dict[str, Any]]] = []
        small: list[tuple[float, dict[str, Any]]] = []
        for r in rows:
            addr = str(r.get("ethAddress") or "").lower()
            if not addr:
                continue
            av = float(r.get("accountValue") or 0.0)
            dn = str(r.get("displayName") or "ANON")
            wmap = {k: v for k, v in (r.get("windowPerformances") or [])}
            m = wmap.get("month") or {}
            at = wmap.get("allTime") or {}
            mpnl = float(m.get("pnl") or 0.0)
            mroi = float(m.get("roi") or 0.0)
            mvlm = float(m.get("vlm") or 0.0)
            atpnl = float(at.get("pnl") or 0.0)
            item = {
                "address": addr,
                "display_name": dn,
                "equity_usd": av,
                "pnl_30d": mpnl,
                "roi_30d": mroi,
                "pnl_all_time": atpnl,
                "vol_30d": mvlm,
            }
            if av >= 50_000 and mpnl >= 1_000_000 and mroi >= 0.40:
                mega.append((mpnl, item))
            if 50_000 <= av <= 3_000_000 and mpnl >= 400_000 and mroi >= 1.50:
                small.append((mroi, item))

        mega.sort(key=lambda x: x[0], reverse=True)
        small.sort(key=lambda x: x[0], reverse=True)
        selected: dict[str, tuple[str, dict[str, Any]]] = {}
        for _, it in mega[:80]:
            selected[it["address"]] = ("mega", it)
            stats["mega_upserted"] += 1
        for _, it in small[:80]:
            selected[it["address"]] = ("small_cap", it)
            stats["small_upserted"] += 1

        gods_to_probe = [it["address"] for _, it in small[:4]] + [it["address"] for _, it in mega[:4]]
        for addr, (tier, it) in selected.items():
            dna_obj: dict[str, Any] = {}
            if addr in gods_to_probe:
                try:
                    dna_obj = fetch_live_wallet_dna(addr, timeout=8.0)
                    stats["dna_probed"] += 1
                except Exception:
                    dna_obj = {}
            store.conn.execute(
                """
                INSERT INTO hl_gods(address, display_name, tier, equity_usd, pnl_30d, roi_30d, pnl_all_time, vol_30d, dna_json, updated_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                  display_name=excluded.display_name,
                  tier=excluded.tier,
                  equity_usd=excluded.equity_usd,
                  pnl_30d=excluded.pnl_30d,
                  roi_30d=excluded.roi_30d,
                  pnl_all_time=excluded.pnl_all_time,
                  vol_30d=excluded.vol_30d,
                  dna_json=CASE WHEN excluded.dna_json != '{}' THEN excluded.dna_json ELSE hl_gods.dna_json END,
                  updated_at=excluded.updated_at
                """,
                (
                    addr, it["display_name"], tier, it["equity_usd"], it["pnl_30d"],
                    it["roi_30d"], it["pnl_all_time"], it["vol_30d"],
                    json.dumps(dna_obj, ensure_ascii=False), now,
                ),
            )
    except Exception as exc:
        stats["errors"].append(f"hl_leaderboard:{exc}")

    try:
        vs = _http_json("https://stats-data.hyperliquid.xyz/Mainnet/vaults", timeout=20.0)
        good_v: list[tuple[float, dict[str, Any]]] = []
        for v in vs:
            s = v.get("summary") or {}
            if s.get("isClosed"):
                continue
            name = str(s.get("name") or "")
            low = name.lower()
            if "hlp" in low or "hyperliquidity" in low:
                continue
            tvl = float(s.get("tvl") or 0.0)
            apr = float(v.get("apr") or 0.0)
            vaddr = str(s.get("vaultAddress") or "").lower()
            if vaddr and tvl >= 500_000 and apr >= 0.25:
                good_v.append((tvl * min(apr, 6.0), {"vault_address": vaddr, "name": name, "tvl_usd": tvl, "apr": apr}))
        good_v.sort(key=lambda x: x[0], reverse=True)
        for _, it in good_v[:50]:
            store.conn.execute(
                """
                INSERT INTO hl_vaults(vault_address, name, tvl_usd, apr, updated_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(vault_address) DO UPDATE SET
                  name=excluded.name, tvl_usd=excluded.tvl_usd, apr=excluded.apr, updated_at=excluded.updated_at
                """,
                (it["vault_address"], it["name"], it["tvl_usd"], it["apr"], now),
            )
            stats["vaults_upserted"] += 1
    except Exception as exc:
        stats["errors"].append(f"hl_vaults:{exc}")

    store.conn.commit()
    return stats


def _parse_eia_operables(zip_path: Path) -> list[dict[str, Any]]:
    """Extract >=50 MW generators in PJM/MISO/ERCOT retiring 2026-2030 using pure stdlib XML."""
    rows_out: list[dict[str, Any]] = []
    with zipfile.ZipFile(zip_path) as outer:
        gen_names = [n for n in outer.namelist() if "3_1_Generator" in n and n.endswith(".xlsx")]
        if not gen_names:
            return rows_out
        gen_bytes = outer.read(gen_names[0])
    with zipfile.ZipFile(io.BytesIO(gen_bytes)) as xz:
        ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        ss: list[str] = []
        if "xl/sharedStrings.xml" in xz.namelist():
            root = ET.fromstring(xz.read("xl/sharedStrings.xml"))
            for si in root.findall("s:si", ns):
                ss.append("".join(t.text or "" for t in si.findall(".//s:t", ns)))
        wb = ET.fromstring(xz.read("xl/workbook.xml"))
        sheet_idx = 1
        for idx, sh in enumerate(wb.findall(".//s:sheet", ns), 1):
            if "operable" in (sh.attrib.get("name") or "").lower():
                sheet_idx = idx
                break
        sxml = ET.fromstring(xz.read(f"xl/worksheets/sheet{sheet_idx}.xml"))
        parsed_rows: list[dict[str, str]] = []
        for row in sxml.findall(".//s:row", ns):
            rvals: dict[str, str] = {}
            for c in row.findall("s:c", ns):
                ref = c.attrib.get("r", "")
                col = re.sub(r"\d+", "", ref)
                t = c.attrib.get("t", "")
                v = c.find("s:v", ns)
                if v is not None and v.text is not None:
                    rvals[col] = ss[int(v.text)] if t == "s" else v.text
            if rvals:
                parsed_rows.append(rvals)
        h_idx = 0
        for i, r in enumerate(parsed_rows[:12]):
            if any("Plant Name" in str(v) for v in r.values()):
                h_idx = i
                break
        if h_idx >= len(parsed_rows):
            return rows_out
        cmap = {v.strip(): k for k, v in parsed_rows[h_idx].items()}
        agg: dict[str, dict[str, Any]] = {}
        for r in parsed_rows[h_idx + 1:]:
            st = str(r.get(cmap.get("State", ""), "")).strip().upper()
            if st not in _PJM_MISO_ERCOT_STATES:
                continue
            ry_s = str(r.get(cmap.get("Planned Retirement Year", ""), "")).strip()
            try:
                ry = int(float(ry_s))
            except ValueError:
                continue
            if not (2026 <= ry <= 2030):
                continue
            try:
                mw = float(str(r.get(cmap.get("Nameplate Capacity (MW)", ""), "0")).strip())
            except ValueError:
                mw = 0.0
            if mw < 50.0:
                continue
            pc = str(r.get(cmap.get("Plant Code", ""), "")).strip()
            pn = str(r.get(cmap.get("Plant Name", ""), "")).strip()
            un = str(r.get(cmap.get("Utility Name", ""), "")).strip()
            cty = str(r.get(cmap.get("County", ""), "")).strip()
            tech = str(r.get(cmap.get("Technology", ""), "")).strip()
            pk = f"{pc}_{st}_{ry}"
            if pk not in agg:
                agg[pk] = {
                    "plant_key": pk,
                    "plant_code": pc,
                    "plant_name": pn,
                    "utility_name": un,
                    "state": st,
                    "county": cty,
                    "mw": 0.0,
                    "retire_year": ry,
                    "technology": tech,
                    "iso_region": _PJM_MISO_ERCOT_STATES[st],
                }
            agg[pk]["mw"] = round(agg[pk]["mw"] + mw, 1)
        rows_out = sorted(agg.values(), key=lambda x: x["mw"], reverse=True)
    return rows_out


def sweep_state_machine(store: _fa_store.VaultStore, cache_dir: Path) -> dict[str, Any]:
    """Channel 2: US Federal Register + EIA-860 Substations + DOL Form 5500 PBM + SEC IEEPA + USASpending."""
    now = _fa_security.utc_now_iso()
    utc_d = datetime.now(timezone.utc)
    start_90 = (utc_d - timedelta(days=90)).strftime("%Y-%m-%d")
    start_75 = (utc_d - timedelta(days=75)).strftime("%Y-%m-%d")
    start_60 = (utc_d - timedelta(days=60)).strftime("%Y-%m-%d")
    end_now = utc_d.strftime("%Y-%m-%d")
    stats: dict[str, Any] = {"rules": 0, "substations": 0, "pbm_vendors": 0, "ieepa": 0, "gov_outliers": 0, "errors": []}

    # 2A. Federal Register significant & agency cliffs
    try:
        seen_docs: set[str] = set()
        doc_candidates: list[str] = []
        qs = urllib.parse.urlencode({
            "conditions[type][]": "RULE",
            "conditions[significant]": "1",
            "conditions[publication_date][gte]": start_90,
            "per_page": "25",
            "order": "newest",
        })
        fr = _http_json("https://www.federalregister.gov/api/v1/documents.json?" + qs, timeout=18.0)
        for d in fr.get("results") or []:
            dn = str(d.get("document_number") or "")
            if dn and dn not in seen_docs:
                seen_docs.add(dn)
                doc_candidates.append(dn)
        for pinned_doc in ("2026-22306", "2026-24421", "2026-24013", "2026-23529"):
            if pinned_doc not in seen_docs:
                seen_docs.add(pinned_doc)
                doc_candidates.append(pinned_doc)
        for dn in doc_candidates[:20]:
            try:
                det = _http_json(f"https://www.federalregister.gov/api/v1/documents/{dn}.json", timeout=12.0)
                title = str(det.get("title") or "")
                eff = str(det.get("effective_on") or "")
                dates_txt = str(det.get("dates") or "")
                abstr = str(det.get("abstract") or "")[:450]
                ags = [a.get("name") for a in (det.get("agencies") or []) if a and a.get("name")]
                ag_str = " / ".join(ags[:2]) or "Federal"
                cliff_score = 70
                if eff >= end_now[:10]:
                    cliff_score += 20
                if any(k in (title + " " + abstr).lower() for k in ("pharmacy", "telemedicine", "auction", "tariff", "semiconductor", "disclosure")):
                    cliff_score += 10
                store.conn.execute(
                    """
                    INSERT INTO reg_rules(doc_number, agency, title, pub_date, effective_on, dates_text, abstract, html_url, cliff_score, updated_at)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(doc_number) DO UPDATE SET
                      agency=excluded.agency, title=excluded.title, pub_date=excluded.pub_date,
                      effective_on=excluded.effective_on, dates_text=excluded.dates_text,
                      abstract=excluded.abstract, html_url=excluded.html_url, cliff_score=excluded.cliff_score,
                      updated_at=excluded.updated_at
                    """,
                    (dn, ag_str, title, str(det.get("publication_date") or ""), eff, dates_txt[:220], abstr, str(det.get("html_url") or ""), min(100, cliff_score), now),
                )
                stats["rules"] += 1
            except Exception:
                continue
    except Exception as exc:
        stats["errors"].append(f"fedreg:{exc}")

    # 2B. EIA-860 retiring substations
    try:
        eia_index = _http_bytes("https://www.eia.gov/electricity/data/eia860/", timeout=18.0).decode("utf-8", errors="ignore")
        zips = sorted(set(re.findall(r'xls/eia860\d{4}\.zip', eia_index, re.I)))
        zip_rel = zips[-1] if zips else "xls/eia8602025.zip"
        eia_url = f"https://www.eia.gov/electricity/data/eia860/{zip_rel}"
        eia_local = _cached_download(eia_url, cache_dir / Path(zip_rel).name, timeout=45.0)
        subs = _parse_eia_operables(eia_local)
        for s in subs[:120]:
            store.conn.execute(
                """
                INSERT INTO grid_substations(plant_key, plant_code, plant_name, utility_name, state, county, mw, retire_year, technology, iso_region, updated_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(plant_key) DO UPDATE SET
                  mw=excluded.mw, utility_name=excluded.utility_name, retire_year=excluded.retire_year, updated_at=excluded.updated_at
                """,
                (s["plant_key"], s["plant_code"], s["plant_name"], s["utility_name"], s["state"], s["county"], s["mw"], s["retire_year"], s["technology"], s["iso_region"], now),
            )
            stats["substations"] += 1
    except Exception as exc:
        stats["errors"].append(f"eia860:{exc}")

    # 2C. DOL Form 5500 Schedule C live PBM targets (ITEM2 main service-provider table, ITEM1 fallback)
    try:
        dol_page = _http_bytes("https://www.dol.gov/agencies/ebsa/about-ebsa/our-activities/public-disclosure/foia/form-5500-datasets", timeout=20.0).decode("utf-8", errors="ignore")
        sched_links = re.findall(r'https?://[^\s"\']+F_SCH_C_PART1_ITEM2_2025_Latest\.zip', dol_page, re.I)
        if sched_links:
            dol_url = sched_links[0]
            dol_cache_name = "F_SCH_C_PART1_ITEM2_2025_Latest.zip"
        else:
            fallback_links = re.findall(r'https?://[^\s"\']+F_SCH_C_PART1_ITEM1_2025_Latest\.zip', dol_page, re.I)
            dol_url = fallback_links[0] if fallback_links else "https://askebsa.dol.gov/FOIA%20Files/2025/Latest/F_SCH_C_PART1_ITEM2_2025_Latest.zip"
            dol_cache_name = "F_SCH_C_PART1_ITEM2_2025_Latest.zip" if "ITEM2" in dol_url.upper() else "F_SCH_C_PART1_ITEM1_2025_Latest.zip"
        dol_local = _cached_download(dol_url, cache_dir / dol_cache_name, timeout=45.0)
        vendors = ("EXPRESS SCRIPTS", "OPTUMRX", "CAREMARK", "PRIME THERAPEUTICS", "NAVITUS", "MEDIMPACT")
        v_counts: dict[str, int] = {v: 0 for v in vendors}
        v_samples: dict[str, list[str]] = {v: [] for v in vendors}
        with zipfile.ZipFile(dol_local) as zf:
            csv_name = [n for n in zf.namelist() if n.lower().endswith(".csv")][0]
            with zf.open(csv_name) as f:
                _ = f.readline()
                for line in f:
                    up = line.decode("utf-8", errors="ignore").upper()
                    for v in vendors:
                        if v in up:
                            v_counts[v] += 1
                            if len(v_samples[v]) < 5:
                                ack = up.split(",", 1)[0].strip().strip('"')
                                v_samples[v].append(ack)
        for v in vendors:
            if v_counts[v] > 0:
                store.conn.execute(
                    """
                    INSERT INTO pbm_stats(pbm_vendor, plan_rows_2025, sample_ack_ids_json, source_zip, updated_at)
                    VALUES(?, ?, ?, ?, ?)
                    ON CONFLICT(pbm_vendor) DO UPDATE SET
                      plan_rows_2025=excluded.plan_rows_2025, sample_ack_ids_json=excluded.sample_ack_ids_json, source_zip=excluded.source_zip, updated_at=excluded.updated_at
                    """,
                    (v, v_counts[v], json.dumps(v_samples[v]), dol_local.name, now),
                )
                stats["pbm_vendors"] += 1
    except Exception as exc:
        stats["errors"].append(f"dol_5500:{exc}")

    # 2D. SEC EDGAR IEEPA Tariff Refund Filings
    try:
        qs = urllib.parse.urlencode({
            "q": '"IEEPA" "tariff" "refund"',
            "forms": "10-Q,10-K,8-K",
            "dateRange": "custom",
            "startdt": start_75,
            "enddt": end_now,
        })
        ed = _http_json("https://efts.sec.gov/LATEST/search-index?" + qs, timeout=18.0)
        total_ieepa = int(ed.get("hits", {}).get("total", {}).get("value", 0) or 0)
        store.set_meta("sec_ieepa_total_hits", str(total_ieepa))
        for h in (ed.get("hits", {}).get("hits") or [])[:30]:
            src = h.get("_source") or {}
            adsh = str(src.get("adsh") or "")
            if not adsh:
                continue
            names = src.get("display_names") or [""]
            ciks = src.get("ciks") or [""]
            store.conn.execute(
                """
                INSERT INTO ieepa_filings(adsh, file_date, form, entity_name, cik, updated_at)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(adsh) DO UPDATE SET updated_at=excluded.updated_at
                """,
                (adsh, str(src.get("file_date") or ""), str(src.get("form") or ""), str(names[0]), str(ciks[0]), now),
            )
            stats["ieepa"] += 1
    except Exception as exc:
        stats["errors"].append(f"sec_ieepa:{exc}")

    # 2E. USASpending Brand-New Small-Biz AI/Software Outliers
    try:
        payload = {
            "fields": ["Award ID", "Recipient Name", "Start Date", "Award Amount", "Awarding Agency", "Description"],
            "filters": {
                "time_period": [{"start_date": start_60, "end_date": end_now, "date_type": "new_awards_only"}],
                "award_type_codes": ["A", "B", "C", "D"],
                "award_amounts": [{"lower_bound": 800000, "upper_bound": 15000000}],
                "naics_codes": {"require": ["541511", "541512", "541519", "541715", "518210", "513210"]},
                "recipient_type_names": ["small_business"],
            },
            "page": 1,
            "limit": 40,
            "sort": "Award Amount",
            "order": "desc",
        }
        usa = _http_json("https://api.usaspending.gov/api/v2/search/spending_by_award/", data=payload, timeout=22.0)
        for r in (usa.get("results") or [])[:35]:
            aid = str(r.get("Award ID") or "")
            if not aid:
                continue
            store.conn.execute(
                """
                INSERT INTO gov_outliers(award_id, recipient_name, start_date, award_amount, agency, description, updated_at)
                VALUES(?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(award_id) DO UPDATE SET award_amount=excluded.award_amount, updated_at=excluded.updated_at
                """,
                (
                    aid, str(r.get("Recipient Name") or "").strip(), str(r.get("Start Date") or ""),
                    float(r.get("Award Amount") or 0.0), str(r.get("Awarding Agency") or ""),
                    str(r.get("Description") or "").replace("\n", " ")[:240], now,
                ),
            )
            stats["gov_outliers"] += 1
    except Exception as exc:
        stats["errors"].append(f"usaspending:{exc}")

    store.conn.commit()
    return stats


def sweep_ghost_tollbooths(store: _fa_store.VaultStore) -> dict[str, Any]:
    """Channel 3: DefiLlama Net Revenue + Apify Ghost Cash Actors + GitHub T+0 Breakouts."""
    now = _fa_security.utc_now_iso()
    stats: dict[str, Any] = {"onchain": 0, "apify": 0, "github": 0, "errors": []}

    # 3A. DefiLlama net dailyRevenue
    try:
        rev = _http_json("https://api.llama.fi/overview/fees?excludeTotalDataChart=true&excludeTotalDataChartBreakdown=true&dataType=dailyRevenue", timeout=22.0)
        candidates: list[tuple[float, dict[str, Any]]] = []
        for p in rev.get("protocols") or []:
            name = str(p.get("name") or "").strip()
            low = name.lower()
            if any(ex in low for ex in _DEFILLAMA_EXCLUDE):
                continue
            r30 = float(p.get("total30d") or 0.0)
            r7 = float(p.get("total7d") or 0.0)
            r24 = float(p.get("total24h") or 0.0)
            cat = str(p.get("category") or "")
            slug = str(p.get("slug") or "")
            if slug and 250_000 <= r30 <= 25_000_000:
                vel = (r7 * 4.3 / r30) if r30 else 0.0
                bonus = 2.0 if cat in ("Interface", "Telegram Bot", "Trading App", "Prediction Market", "Launchpad", "Physical TCG", "Derivatives") else 1.0
                candidates.append((vel * bonus * (r30 ** 0.35), {
                    "slug": slug, "name": name, "category": cat, "rev_30d": r30,
                    "rev_7d": r7, "rev_24h": r24, "rev_all_time": float(p.get("totalAllTime") or 0.0),
                    "chg_7d": float(p.get("change_7dover7d") or 0.0), "chains": p.get("chains") or [],
                }))
        candidates.sort(key=lambda x: x[0], reverse=True)
        for _, it in candidates[:45]:
            url_str = ""
            if len(it["chains"]) <= 5:
                url_str = f"https://defillama.com/protocol/{it['slug']}"
            store.conn.execute(
                """
                INSERT INTO onchain_printers(slug, name, category, rev_30d, rev_7d, rev_24h, rev_all_time, chg_7d, chains_json, url, updated_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                  rev_30d=excluded.rev_30d, rev_7d=excluded.rev_7d, rev_24h=excluded.rev_24h,
                  rev_all_time=excluded.rev_all_time, chg_7d=excluded.chg_7d, updated_at=excluded.updated_at
                """,
                (
                    it["slug"], it["name"], it["category"], it["rev_30d"], it["rev_7d"],
                    it["rev_24h"], it["rev_all_time"], it["chg_7d"], json.dumps(it["chains"][:5]),
                    url_str, now,
                ),
            )
            stats["onchain"] += 1
    except Exception as exc:
        stats["errors"].append(f"defillama:{exc}")

    # 3B. Apify Store Ghost X-Ray (top obscure paid actors)
    try:
        st = _http_json("https://api.apify.com/v2/store?limit=120&offset=0&sortBy=popularity", timeout=20.0)
        targets: list[tuple[int, str]] = []
        for it in (st.get("data", {}).get("items") or []):
            user = str(it.get("username") or "").lower()
            name = str(it.get("name") or "")
            u30 = int((it.get("stats") or {}).get("totalUsers30Days") or 0)
            pm = str((it.get("currentPricingInfo") or {}).get("pricingModel") or "FREE")
            if pm != "FREE" and u30 >= 300 and user not in _APIFY_BIG_CREATORS:
                targets.append((u30, f"{user}/{name}"))
        targets.sort(reverse=True)
        for _, slug in targets[:15]:
            try:
                xray = fetch_live_apify_actor_xray(slug, timeout=10.0)
                store.conn.execute(
                    """
                    INSERT INTO apify_ghosts(actor_slug, username, title, u30d, runs_30d, pricing_summary, est_monthly_floor_usd, updated_at)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(actor_slug) DO UPDATE SET
                      u30d=excluded.u30d, runs_30d=excluded.runs_30d,
                      pricing_summary=excluded.pricing_summary, est_monthly_floor_usd=excluded.est_monthly_floor_usd,
                      updated_at=excluded.updated_at
                    """,
                    (
                        xray["actor_slug"], xray["username"], xray["title"], xray["u30d"],
                        xray["runs_30d"], xray["pricing_summary"], xray["est_monthly_floor_usd"], now,
                    ),
                )
                stats["apify"] += 1
            except Exception:
                continue
    except Exception as exc:
        stats["errors"].append(f"apify:{exc}")

    # 3C. GitHub T+0 breakouts (last 21 days, >400 stars)
    try:
        since = (datetime.now(timezone.utc) - timedelta(days=21)).strftime("%Y-%m-%d")
        qs = urllib.parse.urlencode({"q": f"created:>{since} stars:>400", "sort": "stars", "order": "desc", "per_page": "15"})
        gh = _http_json("https://api.github.com/search/repositories?" + qs, timeout=15.0)
        for r in gh.get("items") or []:
            fn = str(r.get("full_name") or "")
            if not fn:
                continue
            store.conn.execute(
                """
                INSERT INTO github_breakouts(full_name, created_at, stars, description, html_url, updated_at)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(full_name) DO UPDATE SET stars=excluded.stars, description=excluded.description, updated_at=excluded.updated_at
                """,
                (
                    fn, str(r.get("created_at") or "")[:10], int(r.get("stargazers_count") or 0),
                    str(r.get("description") or "")[:220], str(r.get("html_url") or ""), now,
                ),
            )
            stats["github"] += 1
    except Exception as exc:
        stats["errors"].append(f"github:{exc}")

    store.conn.commit()
    return stats


def sweep_meta_gaze(vault_store: _fa_store.VaultStore, telemetry_db: Path) -> list[dict[str, Any]]:
    """Channel 4 (Reverse-Trap Flywheel): Distill 24h vs 7d external Bazaar query spikes."""
    with _fa_store.TelemetryStore(telemetry_db) as tstore:
        heatmap = tstore.smart_money_heatmap(limit=15)
    vault_store.set_meta("meta_gaze_top_buckets", heatmap[:8])
    vault_store.conn.commit()
    return heatmap
