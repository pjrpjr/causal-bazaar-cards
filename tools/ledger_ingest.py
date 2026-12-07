#!/usr/bin/env python3
"""14-Day Ambition Master Ledger -> Sovereign Cards Monorepo S0 Intake Bridge (`ledger_ingest.py`).

Connects `integrator`'s `ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json` (and optional legacy
`ninety_card_hypergraph_manifest.json` / `LIVING_CAPABILITY_HYPERGRAPH.json`) to
`pjrpjr/causal-bazaar-cards` WITHOUT creating fragmented mini-repos:
  - Identifies existing `S0` (or `S1`) cards not yet hosted in `cards_manifest.json`.
  - Classifies each card under `SPEC-004` 3-layer shelf rules (`L0_leaf`, `L1_meta_routed`, `L2_sovereign_organism`).
  - Separates monorepo stateless `Causal Hand`s from dedicated standalone flagship Star/PyPI repos.
  - Supports `--plan` (dry-run deterministic intake plan) and `--apply --limit N` (scaffold batch + rebuild manifest).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import build_manifest  # noqa: E402

DEFAULT_MASTER_LEDGER = Path("/Users/a1-6/.omega-cp/ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json")
MOTHER_ALIASES: dict[str, str] = {
    "ambition-90card": "ambition-main",
    "ambition-main": "ambition-main",
    "90card": "ambition-main",
    "ambition-expansion": "ambition-expansion",
    "expansion": "ambition-expansion",
    "ambition-wilder": "ambition-wilder",
    "wilder": "ambition-wilder",
    "ambition-fastcash": "ambition-fastcash",
    "fastcash": "ambition-fastcash",
    "singularity": "singularity-cmd",
    "singularity-cmd": "singularity-cmd",
    "singularity-commander": "singularity-cmd",
    "infra-ainaive": "infra-ainaive",
    "ainaive": "infra-ainaive",
    "bazaar-meta": "bazaar-meta",
}


def normalize_slug(raw: str, *, prefix: str = "card") -> str:
    s = re.sub(r"[^a-z0-9_-]+", "_", str(raw or "").strip().lower()).strip("_-")
    if len(s) < 3:
        s = f"{prefix}_{s or 'item'}"
    if not s[0].isalnum():
        s = f"{prefix}_{s}"
    return s[:72]


def normalize_mother(raw: str) -> str:
    key = str(raw or "").strip().lower()
    if key in MOTHER_ALIASES:
        return MOTHER_ALIASES[key]
    for alias, target in MOTHER_ALIASES.items():
        if alias in key:
            return target
    return "ambition-main"


def infer_scale_and_layer(item: dict[str, Any]) -> tuple[str, str, str]:
    raw_scale = str(item.get("scale") or "").strip().lower()
    scale_map = {
        "quark": "quark",
        "夸克": "quark",
        "molecule": "molecule",
        "分子": "molecule",
        "organ": "organ",
        "器官": "organ",
        "organism": "organism",
        "生命体": "organism",
        "civilization": "civilization",
        "文明": "civilization",
    }
    scale = scale_map.get(raw_scale, "molecule")
    raw_layer = str(item.get("layer") or "").strip()
    if raw_layer in build_manifest.VALID_LAYERS:
        layer = raw_layer
    elif str(item.get("kind") or "").lower() in ("leaf", "supplier", "adapter_leaf"):
        layer = "L0_leaf"
    elif scale in ("quark", "molecule"):
        layer = "L1_meta_routed"
    else:
        layer = "L2_sovereign_organism"

    tier = "lab" if layer == "L0_leaf" else str(item.get("tier") or "curated")
    if tier not in build_manifest.VALID_TIERS:
        tier = "lab" if layer == "L0_leaf" else "curated"
    return scale, layer, tier


def extract_ledger_cards(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, list):
        return [x for x in doc if isinstance(x, dict)]
    if not isinstance(doc, dict):
        return []
    for key in ("cards", "items", "entries", "records"):
        val = doc.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        if isinstance(val, dict):
            out = []
            for k, v in val.items():
                if isinstance(v, dict):
                    row = dict(v)
                    row.setdefault("card_id", k)
                    out.append(row)
            return out
    return []


def build_intake_plan(
    *,
    ledger_path: Path,
    repo_root: Path = REPO_ROOT,
    stages: set[str] | None = None,
    has_code_only: bool = False,
    layer_filter: str = "",
    sort_by: str = "topo_rank",
) -> dict[str, Any]:
    target_stages = {s.upper() for s in (stages or {"S0"})}
    manifest = build_manifest.build_manifest(repo_root)
    existing_ids = {c["card_id"] for c in manifest["cards"]}
    existing_hands = set(manifest["hand_id_index"].keys())

    if not ledger_path.is_file():
        return {
            "ok": True,
            "ledger_exists": False,
            "ledger_path": str(ledger_path),
            "existing_monorepo_cards": len(existing_ids),
            "candidates_total": 0,
            "candidates": [],
            "note": "Master ledger not found yet; re-run once integrator writes ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json.",
        }

    raw_doc = json.loads(ledger_path.read_text(encoding="utf-8"))
    rows = extract_ledger_cards(raw_doc)
    candidates: list[dict[str, Any]] = []
    already_hosted = 0
    standalone_flagships = 0

    for idx, row in enumerate(rows):
        stage = str(row.get("stage") or row.get("state") or "S0").upper()
        if target_stages and stage not in target_stages:
            continue
        raw_id = str(row.get("card_id") or row.get("slug") or row.get("id") or f"s0_card_{idx:04d}")
        card_id = normalize_slug(raw_id)
        if card_id in existing_ids:
            already_hosted += 1
            continue
        has_code = bool(row.get("has_code") or row.get("has_source_code"))
        if has_code_only and not has_code:
            continue
        mother = normalize_mother(str(row.get("mother") or row.get("foreman") or row.get("source_mother") or ""))
        scale, layer, tier = infer_scale_and_layer(row)
        if layer_filter and layer != layer_filter:
            continue
        is_standalone_flagship = bool(row.get("standalone_oss_flagship")) and scale in ("organism", "civilization")
        if is_standalone_flagship:
            standalone_flagships += 1
        hand_id = normalize_slug(str(row.get("hand_id") or f"h_{card_id}_v1"), prefix="h")
        if hand_id in existing_hands:
            hand_id = normalize_slug(f"h_{mother}_{card_id}_v1", prefix="h")
        title = str(row.get("title") or row.get("name") or card_id.replace("_", " ").title()).strip()[:120]
        exec_class = str(row.get("execution_class") or "stateless_inline")
        if exec_class not in build_manifest.VALID_EXEC_CLASSES:
            exec_class = "stateless_inline"
        parent_meta = str(row.get("parent_meta") or ("bazaar.meta" if layer == "L0_leaf" else ""))
        topo_rank = int(row["topo_rank"]) if row.get("topo_rank") is not None else 999_999
        candidates.append(
            {
                "topo_rank": topo_rank,
                "topo_tier": str(row.get("topo_tier") or ""),
                "has_code": has_code,
                "card_id": card_id,
                "hand_id": hand_id,
                "mother": mother,
                "stage": stage,
                "scale": scale,
                "layer": layer,
                "tier": tier,
                "parent_meta": parent_meta,
                "execution_class": exec_class,
                "title": title,
                "repo_route": "standalone_flagship_plus_hand" if is_standalone_flagship else "monorepo_causal_hand",
                "source_code_hint": str(row.get("handler_path") or row.get("code_path") or row.get("repo_hint") or ""),
                "owner_session_id": str(row.get("conversation_id") or row.get("owner_session_id") or ""),
            }
        )

    if sort_by == "topo_rank":
        candidates.sort(key=lambda c: (c["topo_rank"], not c["has_code"], c["card_id"]))

    return {
        "ok": True,
        "ledger_exists": True,
        "ledger_path": str(ledger_path),
        "target_stages": sorted(target_stages),
        "has_code_only": has_code_only,
        "layer_filter": layer_filter,
        "sort_by": sort_by,
        "ledger_rows_total": len(rows),
        "existing_monorepo_cards": len(existing_ids),
        "already_hosted_in_monorepo": already_hosted,
        "standalone_flagships_flagged": standalone_flagships,
        "candidates_total": len(candidates),
        "candidates": candidates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan or ingest S0 cards from ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json.")
    parser.add_argument("--ledger", default=str(DEFAULT_MASTER_LEDGER), help="Path to 14D master ledger JSON")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to causal-bazaar-cards repo root")
    parser.add_argument("--stages", default="S0", help="Comma-separated stages to include (default: S0)")
    parser.add_argument("--has-code-only", action="store_true", help="Only include cards with has_code=true")
    parser.add_argument("--layer", default="", help="Filter by SPEC-004 layer (L0_leaf|L1_meta_routed|L2_sovereign_organism)")
    parser.add_argument("--sort-by", default="topo_rank", choices=["topo_rank", "ledger_order"])
    parser.add_argument("--plan", action="store_true", help="Print dry-run ingestion plan (default)")
    parser.add_argument("--apply", action="store_true", help="Scaffold planned S0 cards into cards/<mother>/<card_id>/")
    parser.add_argument("--limit", type=int, default=20, help="Max cards to scaffold per --apply invocation")
    args = parser.parse_args(argv)

    stages = {s.strip().upper() for s in args.stages.split(",") if s.strip()}
    root = Path(args.repo_root).expanduser().resolve()
    plan = build_intake_plan(
        ledger_path=Path(args.ledger).expanduser().resolve(),
        repo_root=root,
        stages=stages,
        has_code_only=args.has_code_only,
        layer_filter=args.layer,
        sort_by=args.sort_by,
    )

    if args.apply and plan.get("candidates"):
        scaffolded: list[str] = []
        for cand in plan["candidates"][: max(0, args.limit)]:
            cdir = build_manifest.scaffold_card(
                repo_root=root,
                mother=cand["mother"],
                card_id=cand["card_id"],
                hand_id=cand["hand_id"],
                title=cand["title"],
                layer=cand["layer"],
                tier=cand["tier"],
                parent_meta=cand["parent_meta"],
                scale=cand["scale"],
                execution_class=cand["execution_class"],
                owner_session_id=cand["owner_session_id"],
            )
            scaffolded.append(str(cdir.relative_to(root)))
        _, manifest = build_manifest.write_manifest(root)
        plan["applied"] = True
        plan["scaffolded_count"] = len(scaffolded)
        plan["scaffolded_paths"] = scaffolded
        plan["new_cards_total"] = manifest["cards_total"]
        plan["manifest_sha256"] = manifest["manifest_sha256"]

    print(json.dumps(plan, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
