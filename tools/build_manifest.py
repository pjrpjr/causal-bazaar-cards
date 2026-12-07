#!/usr/bin/env python3
"""SPEC-004 Sovereign Card Validator, Manifest Compiler & Scaffolder (`build_manifest.py`).

Enforces `SOVEREIGN_CARD_CHARTER.md §5` and `BAZAAR_SHARED_SPEC.md SPEC-004`:
  1. Standardized directory layout: `cards/<mother>/<card_id>/{card.yaml, handler.py, test_card.py, HANDOFF.md}`.
  2. 3-Layer Shelf Anti-Junk Law:
     - `L0_leaf` MUST set `tier: lab` AND non-empty `parent_meta` (blocks single-site junk from `curated`).
     - `L1_meta_routed` & `L2_sovereign_organism` support `curated` or `lab`.
  3. Pure Python 3.12+ stdlib compliance (AST import audit against `sys.stdlib_module_names`).
  4. Zero raw secret leaks across all card artifacts.
  5. Deterministic `cards_manifest.json` generation + `--check` CI drift guard + `--scaffold` generator.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import card_yaml  # noqa: E402

REQUIRED_FILES = ("card.yaml", "handler.py", "test_card.py", "HANDOFF.md")
VALID_MOTHERS = frozenset(
    {
        "infra-ainaive",
        "ambition-main",
        "ambition-expansion",
        "ambition-wilder",
        "ambition-fastcash",
        "singularity-cmd",
        "bazaar-meta",
    }
)
VALID_LAYERS = frozenset({"L0_leaf", "L1_meta_routed", "L2_sovereign_organism"})
VALID_TIERS = frozenset({"curated", "lab"})
VALID_SCALES = frozenset({"quark", "molecule", "organ", "organism", "civilization"})
VALID_EXEC_CLASSES = frozenset({"stateless_inline", "offload_daytona", "offload_codespace"})
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,80}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.+-]+)?$")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("store_key", re.compile(r"\bsk2_[A-Za-z0-9_-]{12,}")),
    ("github_pat", re.compile(r"\bgh[po]_[A-Za-z0-9]{20,}")),
    ("daytona_key", re.compile(r"\bdtn_[A-Za-z0-9_-]{16,}")),
    ("e2b_key", re.compile(r"\be2b_[A-Za-z0-9_-]{16,}")),
    ("jina_key", re.compile(r"\bjina_[A-Za-z0-9_-]{16,}")),
    ("firecrawl_key", re.compile(r"\bfc-[A-Za-z0-9]{20,}")),
    ("stripe_live", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


class ValidationError(ValueError):
    """Raised when one or more card contract invariants fail."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def scan_text_for_secrets(text: str, rel_path: str) -> list[str]:
    issues: list[str] = []
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            issues.append(f"{rel_path}: potential hardcoded secret matched pattern '{label}'")
    return issues


def audit_handler_ast(handler_path: Path, entrypoint_func: str, card_dir: Path) -> list[str]:
    issues: list[str] = []
    rel = handler_path.resolve().relative_to(card_dir.resolve().parent.parent.parent)
    try:
        src = handler_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(handler_path))
    except Exception as exc:
        return [f"{rel}: failed to parse Python AST: {exc}"]

    local_modules = {p.stem for p in card_dir.glob("*.py")}
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    defined_funcs: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined_funcs.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib_names and top not in local_modules:
                    issues.append(f"{rel}: non-stdlib import '{alias.name}' forbidden in stateless Causal Hand")
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            if node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib_names and top not in local_modules:
                    issues.append(f"{rel}: non-stdlib import 'from {node.module}' forbidden in stateless Causal Hand")

    if entrypoint_func not in defined_funcs:
        issues.append(f"{rel}: entrypoint function '{entrypoint_func}' not defined")
    return issues


def validate_card_dir(card_dir: Path, repo_root: Path) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    rel_dir = card_dir.relative_to(repo_root)
    parts = rel_dir.parts
    if len(parts) != 3 or parts[0] != "cards":
        return None, [f"{rel_dir}: expected layout cards/<mother>/<card_id>"]

    mother_dir, card_id_dir = parts[1], parts[2]
    if mother_dir not in VALID_MOTHERS:
        errors.append(f"{rel_dir}: invalid mother '{mother_dir}' (valid: {sorted(VALID_MOTHERS)})")
    if not SLUG_RE.match(card_id_dir):
        errors.append(f"{rel_dir}: invalid card_id directory slug '{card_id_dir}'")

    for fname in REQUIRED_FILES:
        fpath = card_dir / fname
        if not fpath.is_file():
            errors.append(f"{rel_dir}: missing required file '{fname}'")
        else:
            errors.extend(scan_text_for_secrets(fpath.read_text(encoding="utf-8", errors="replace"), f"{rel_dir}/{fname}"))

    yaml_path = card_dir / "card.yaml"
    if not yaml_path.is_file():
        return None, errors

    try:
        meta = card_yaml.loads(yaml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{rel_dir}/card.yaml: YAML parse error: {exc}")
        return None, errors

    if not isinstance(meta, dict):
        errors.append(f"{rel_dir}/card.yaml: root must be a YAML mapping")
        return None, errors

    if str(meta.get("schema_version") or "") != "causal-hand/1.0":
        errors.append(f"{rel_dir}/card.yaml: schema_version must be 'causal-hand/1.0'")

    card_id = str(meta.get("card_id") or "")
    if card_id != card_id_dir:
        errors.append(f"{rel_dir}/card.yaml: card_id '{card_id}' must match directory '{card_id_dir}'")

    mother = str(meta.get("mother") or "")
    if mother != mother_dir:
        errors.append(f"{rel_dir}/card.yaml: mother '{mother}' must match directory '{mother_dir}'")

    hand_id = str(meta.get("hand_id") or "")
    if not SLUG_RE.match(hand_id):
        errors.append(f"{rel_dir}/card.yaml: invalid hand_id '{hand_id}'")

    title = str(meta.get("title") or "").strip()
    if len(title) < 4:
        errors.append(f"{rel_dir}/card.yaml: title must be at least 4 characters")

    version = str(meta.get("version") or "")
    if not SEMVER_RE.match(version):
        errors.append(f"{rel_dir}/card.yaml: version '{version}' must be semver (e.g. 1.0.0)")

    layer = str(meta.get("layer") or "")
    tier = str(meta.get("tier") or "")
    parent_meta = str(meta.get("parent_meta") or "").strip()
    if layer not in VALID_LAYERS:
        errors.append(f"{rel_dir}/card.yaml: layer must be one of {sorted(VALID_LAYERS)}, got '{layer}'")
    if tier not in VALID_TIERS:
        errors.append(f"{rel_dir}/card.yaml: tier must be one of {sorted(VALID_TIERS)}, got '{tier}'")
    if layer == "L0_leaf":
        if tier != "lab":
            errors.append(f"{rel_dir}/card.yaml: SPEC-004 violation — L0_leaf MUST use tier='lab' (got '{tier}')")
        if not parent_meta:
            errors.append(f"{rel_dir}/card.yaml: SPEC-004 violation — L0_leaf MUST declare non-empty parent_meta")

    scale = str(meta.get("scale") or "")
    if scale not in VALID_SCALES:
        errors.append(f"{rel_dir}/card.yaml: scale must be one of {sorted(VALID_SCALES)}, got '{scale}'")

    runtime = str(meta.get("runtime") or "")
    if runtime != "python3.12-stdlib":
        errors.append(f"{rel_dir}/card.yaml: runtime must be 'python3.12-stdlib', got '{runtime}'")

    entrypoint = str(meta.get("entrypoint") or "handler.py:handle")
    if ":" not in entrypoint:
        errors.append(f"{rel_dir}/card.yaml: entrypoint must be '<file>.py:<func>', got '{entrypoint}'")
        ep_file, ep_func = "handler.py", "handle"
    else:
        ep_file, ep_func = entrypoint.split(":", 1)
    handler_path = (card_dir / ep_file).resolve()
    if not str(handler_path).startswith(str(card_dir.resolve())):
        errors.append(f"{rel_dir}/card.yaml: entrypoint escapes card directory")
    elif handler_path.is_file():
        errors.extend(audit_handler_ast(handler_path, ep_func, card_dir))
        # Audit all sibling helper .py files (excluding test_card.py) for stdlib purity & secrets
        for py_file in sorted(card_dir.glob("*.py")):
            if py_file.resolve() == handler_path.resolve() or py_file.name == "test_card.py":
                continue
            errors.extend(scan_text_for_secrets(py_file.read_text(encoding="utf-8", errors="replace"), f"{rel_dir}/{py_file.name}"))
            # Audit stdlib-only imports (no entrypoint func requirement for helper modules)
            helper_errs = [e for e in audit_handler_ast(py_file, "__helper__", card_dir) if "entrypoint function '__helper__'" not in e]
            errors.extend(helper_errs)
    else:
        errors.append(f"{rel_dir}/card.yaml: entrypoint file '{ep_file}' does not exist")

    exec_class = str(meta.get("execution_class") or "stateless_inline")
    if exec_class not in VALID_EXEC_CLASSES:
        errors.append(f"{rel_dir}/card.yaml: invalid execution_class '{exec_class}'")

    timeout_sec = meta.get("timeout_sec", 15)
    if not isinstance(timeout_sec, int) or not (1 <= timeout_sec <= 120):
        errors.append(f"{rel_dir}/card.yaml: timeout_sec must be integer 1..120")

    max_memory_mb = meta.get("max_memory_mb", 64)
    if not isinstance(max_memory_mb, int) or not (16 <= max_memory_mb <= 192):
        errors.append(f"{rel_dir}/card.yaml: max_memory_mb must be integer 16..192")

    price_micros = meta.get("price_micros", 0)
    if not isinstance(price_micros, int) or price_micros < 0:
        errors.append(f"{rel_dir}/card.yaml: price_micros must be integer >= 0")

    archive_cache_ttl_sec = meta.get("archive_cache_ttl_sec", 0)
    if not isinstance(archive_cache_ttl_sec, int) or archive_cache_ttl_sec < 0:
        errors.append(f"{rel_dir}/card.yaml: archive_cache_ttl_sec must be integer >= 0")

    used_cards = meta.get("used_cards") or []
    if not isinstance(used_cards, list) or not all(isinstance(x, str) for x in used_cards):
        errors.append(f"{rel_dir}/card.yaml: used_cards must be a list of strings")

    req_out = meta.get("required_output_keys") or []
    if not isinstance(req_out, list) or not all(isinstance(x, str) for x in req_out):
        errors.append(f"{rel_dir}/card.yaml: required_output_keys must be a list of strings")

    outputs_spec = str(meta.get("outputs_spec") or "").strip()
    if not outputs_spec:
        errors.append(f"{rel_dir}/card.yaml: outputs_spec must be non-empty")

    if errors:
        return None, errors

    entry = {
        "card_id": card_id,
        "mother": mother,
        "hand_id": hand_id,
        "title": title,
        "version": version,
        "layer": layer,
        "tier": tier,
        "parent_meta": parent_meta,
        "scale": scale,
        "runtime": runtime,
        "path": str(rel_dir).replace("\\", "/"),
        "entrypoint": entrypoint,
        "execution_class": exec_class,
        "timeout_sec": timeout_sec,
        "max_memory_mb": max_memory_mb,
        "price_micros": price_micros,
        "archive_cache_ttl_sec": archive_cache_ttl_sec,
        "external_egress": bool(meta.get("external_egress", False)),
        "used_cards": list(used_cards),
        "owner_session_id": str(meta.get("owner_session_id") or ""),
        "required_output_keys": list(req_out),
        "outputs_spec": outputs_spec,
        "inputs_example": meta.get("inputs_example") if isinstance(meta.get("inputs_example"), dict) else {},
        "card_yaml_sha256": sha256_file(yaml_path),
        "handler_sha256": sha256_file(handler_path),
    }
    return entry, []


def build_manifest(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    repo_root = repo_root.expanduser().resolve()
    cards_root = repo_root / "cards"
    if not cards_root.is_dir():
        raise ValidationError(f"Missing cards/ directory in {repo_root}")

    all_errors: list[str] = []
    entries: list[dict[str, Any]] = []
    seen_card_ids: dict[str, str] = {}
    seen_hand_ids: dict[str, str] = {}

    card_dirs = sorted(
        p for mother_dir in cards_root.iterdir() if mother_dir.is_dir() and not mother_dir.name.startswith(".")
        for p in mother_dir.iterdir() if p.is_dir() and not p.name.startswith(".")
    )

    for cdir in card_dirs:
        entry, errs = validate_card_dir(cdir, repo_root)
        all_errors.extend(errs)
        if entry is not None:
            cid = entry["card_id"]
            hid = entry["hand_id"]
            if cid in seen_card_ids:
                all_errors.append(f"Duplicate card_id '{cid}' in {entry['path']} and {seen_card_ids[cid]}")
            seen_card_ids[cid] = entry["path"]
            if hid in seen_hand_ids:
                all_errors.append(f"Duplicate hand_id '{hid}' in {entry['path']} and {seen_hand_ids[hid]}")
            seen_hand_ids[hid] = entry["path"]
            entries.append(entry)

    # Validate L0_leaf parent_meta exists when referencing local card_id (optional external meta allowed if prefixed)
    known_ids = set(seen_card_ids.keys())
    for e in entries:
        if e["layer"] == "L0_leaf" and e["parent_meta"] and "." not in e["parent_meta"]:
            if e["parent_meta"] not in known_ids:
                all_errors.append(
                    f"{e['path']}: L0_leaf parent_meta '{e['parent_meta']}' not found in monorepo cards "
                    f"(use canonical dotted meta id like 'bazaar.people' if external)"
                )

    if all_errors:
        raise ValidationError("Card validation failed:\n  - " + "\n  - ".join(all_errors))

    entries.sort(key=lambda x: (x["mother"], x["card_id"]))

    counts_by_layer = {k: 0 for k in sorted(VALID_LAYERS)}
    counts_by_tier = {k: 0 for k in sorted(VALID_TIERS)}
    counts_by_mother: dict[str, int] = {}
    counts_by_exec = {k: 0 for k in sorted(VALID_EXEC_CLASSES)}
    hand_id_index: dict[str, str] = {}

    for e in entries:
        counts_by_layer[e["layer"]] = counts_by_layer.get(e["layer"], 0) + 1
        counts_by_tier[e["tier"]] = counts_by_tier.get(e["tier"], 0) + 1
        counts_by_mother[e["mother"]] = counts_by_mother.get(e["mother"], 0) + 1
        counts_by_exec[e["execution_class"]] = counts_by_exec.get(e["execution_class"], 0) + 1
        hand_id_index[e["hand_id"]] = e["card_id"]

    canonical_cards_bytes = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    manifest = {
        "schema_version": "causal-bazaar-cards-manifest/1.0",
        "spec_ref": "SPEC-004",
        "cards_total": len(entries),
        "counts_by_layer": counts_by_layer,
        "counts_by_tier": counts_by_tier,
        "counts_by_mother": dict(sorted(counts_by_mother.items())),
        "counts_by_execution_class": counts_by_exec,
        "hand_id_index": dict(sorted(hand_id_index.items())),
        "manifest_sha256": sha256_bytes(canonical_cards_bytes),
        "cards": entries,
    }
    return manifest


def write_manifest(repo_root: Path = REPO_ROOT) -> tuple[Path, dict[str, Any]]:
    manifest = build_manifest(repo_root)
    out_path = repo_root / "cards_manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path, manifest


def check_manifest(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    expected = build_manifest(repo_root)
    manifest_path = repo_root / "cards_manifest.json"
    if not manifest_path.is_file():
        raise ValidationError("cards_manifest.json is missing; run `python3 tools/build_manifest.py`")
    current = json.loads(manifest_path.read_text(encoding="utf-8"))
    if current != expected:
        raise ValidationError(
            "cards_manifest.json is out of sync with cards/*/*/card.yaml; run `python3 tools/build_manifest.py`"
        )
    return expected


def scaffold_card(
    *,
    repo_root: Path,
    mother: str,
    card_id: str,
    hand_id: str,
    title: str,
    layer: str = "L1_meta_routed",
    tier: str = "curated",
    parent_meta: str = "",
    scale: str = "molecule",
    execution_class: str = "stateless_inline",
    price_micros: int = 0,
    owner_session_id: str = "",
) -> Path:
    if mother not in VALID_MOTHERS:
        raise ValidationError(f"Invalid mother: {mother}")
    if not SLUG_RE.match(card_id):
        raise ValidationError(f"Invalid card_id: {card_id}")
    if not SLUG_RE.match(hand_id):
        raise ValidationError(f"Invalid hand_id: {hand_id}")
    if layer == "L0_leaf":
        tier = "lab"
        if not parent_meta:
            raise ValidationError("L0_leaf requires --parent-meta")

    cdir = repo_root / "cards" / mother / card_id
    if cdir.exists():
        raise ValidationError(f"Card directory already exists: {cdir}")
    cdir.mkdir(parents=True, exist_ok=False)

    (cdir / "card.yaml").write_text(
        f'''schema_version: "causal-hand/1.0"
card_id: "{card_id}"
mother: "{mother}"
hand_id: "{hand_id}"
title: "{title}"
version: "1.0.0"
layer: "{layer}"
tier: "{tier}"
parent_meta: "{parent_meta}"
scale: "{scale}"
runtime: "python3.12-stdlib"
entrypoint: "handler.py:handle"
execution_class: "{execution_class}"
timeout_sec: 15
max_memory_mb: 64
price_micros: {price_micros}
archive_cache_ttl_sec: 60
external_egress: false
owner_session_id: "{owner_session_id}"
used_cards: []
required_output_keys: ["ok", "card_id"]
outputs_spec: "Verified JSON result object containing ok, card_id, and structured deterministic output."
inputs_example: {{"input": "sample"}}
''',
        encoding="utf-8",
    )

    (cdir / "handler.py").write_text(
        f'''"""Stateless Causal Hand: {title} ({card_id})."""

from __future__ import annotations

from typing import Any


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    req = dict(inputs or {{}})
    _ = ctx
    return {{
        "ok": True,
        "card_id": "{card_id}",
        "echo": req,
    }}
''',
        encoding="utf-8",
    )

    (cdir / "test_card.py").write_text(
        f'''"""Unit tests for {card_id}."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_{card_id}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCard(unittest.TestCase):
    def test_handle_basic(self) -> None:
        mod = _load_handler()
        res = mod.handle({{"input": "hello"}})
        self.assertTrue(res["ok"])
        self.assertEqual(res["card_id"], "{card_id}")


if __name__ == "__main__":
    unittest.main()
''',
        encoding="utf-8",
    )

    (cdir / "HANDOFF.md").write_text(
        f'''# {title} (`{card_id}`)

- **Mother**: `{mother}` | **Scale**: `{scale}` | **Layer / Tier**: `{layer}` / `{tier}`
- **Hand ID**: `{hand_id}` | **Execution Class**: `{execution_class}`
- **Runtime Contract**: Pure Python 3.12+ stdlib stateless `Causal Hand` hosted by `bazaar-hand-runner` (`0 MB` idle RAM).
- **Next Action**: Replace placeholder logic in `handler.py` with verified production behavior, expand `test_card.py`, and run `python3 tools/build_manifest.py`.
''',
        encoding="utf-8",
    )
    return cdir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate SPEC-004 Causal Bazaar cards and build cards_manifest.json.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to causal-bazaar-cards repository root")
    parser.add_argument("--check", action="store_true", help="Verify cards_manifest.json matches cards/ with zero drift")
    parser.add_argument("--scaffold", action="store_true", help="Scaffold a new compliant card directory")
    parser.add_argument("--mother", default="infra-ainaive")
    parser.add_argument("--card-id", default="")
    parser.add_argument("--hand-id", default="")
    parser.add_argument("--title", default="")
    parser.add_argument("--layer", default="L1_meta_routed")
    parser.add_argument("--tier", default="curated")
    parser.add_argument("--parent-meta", default="")
    parser.add_argument("--scale", default="molecule")
    parser.add_argument("--execution-class", default="stateless_inline")
    parser.add_argument("--price-micros", type=int, default=0)
    parser.add_argument("--owner-session-id", default="")
    args = parser.parse_args(argv)

    root = Path(args.repo_root).expanduser().resolve()
    try:
        if args.scaffold:
            if not args.card_id or not args.hand_id or not args.title:
                raise ValidationError("--scaffold requires --card-id, --hand-id, and --title")
            cdir = scaffold_card(
                repo_root=root,
                mother=args.mother,
                card_id=args.card_id,
                hand_id=args.hand_id,
                title=args.title,
                layer=args.layer,
                tier=args.tier,
                parent_meta=args.parent_meta,
                scale=args.scale,
                execution_class=args.execution_class,
                price_micros=args.price_micros,
                owner_session_id=args.owner_session_id,
            )
            _, manifest = write_manifest(root)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "action": "scaffold",
                        "card_dir": str(cdir),
                        "cards_total": manifest["cards_total"],
                        "manifest_sha256": manifest["manifest_sha256"],
                    },
                    indent=2,
                )
            )
            return 0

        if args.check:
            manifest = check_manifest(root)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "action": "check",
                        "cards_total": manifest["cards_total"],
                        "counts_by_layer": manifest["counts_by_layer"],
                        "manifest_sha256": manifest["manifest_sha256"],
                    },
                    indent=2,
                )
            )
            return 0

        out_path, manifest = write_manifest(root)
        print(
            json.dumps(
                {
                    "ok": True,
                    "action": "build",
                    "manifest_path": str(out_path),
                    "cards_total": manifest["cards_total"],
                    "counts_by_layer": manifest["counts_by_layer"],
                    "manifest_sha256": manifest["manifest_sha256"],
                },
                indent=2,
            )
        )
        return 0
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
