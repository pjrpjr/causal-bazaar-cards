"""Stateless Causal Hand: Atom-2 Active Protocol Interrogator & Sandboxed AST Security Scanner."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import json
from pathlib import Path
from typing import Any

import atom_kernel


def _to_jsonable(obj: Any) -> Any:
    if isinstance(obj, Fraction):
        return float(obj)
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_to_jsonable(v) for v in obj]
    return obj


class _TableOracle:
    def __init__(self, initial_state: str, transitions: dict[str, dict[str, list[str]]]) -> None:
        self._init = initial_state
        self._trans = transitions
        self._state = initial_state

    def reset(self) -> None:
        self._state = self._init

    def step(self, sym: str) -> str:
        row = self._trans.get(self._state, {})
        nxt, out = row.get(sym, [self._state, "ERR"])
        self._state = str(nxt)
        return str(out)


def _make_table_oracle(initial_state: str, transitions: dict[str, dict[str, list[str]]]) -> _TableOracle:
    return _TableOracle(initial_state, transitions)


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    op = str(req.get("op") or "info").strip()
    try:
        if op == "scan_python_tree":
            return {"ok": False, "outcome": "fail", "error": "HOST_FS_SCAN_BLOCKED", "detail": "Use op='scan_python_code' with inline 'code' in multi-tenant runner."}
        if op == "scan_python_code":
            code = str(req.get("code") or "")
            if not code.strip() or len(code) > 65_536:
                raise ValueError("code must be a non-empty string <= 65536 chars")
            fname = Path(str(req.get("filename") or "inline.py")).name
            rules = set(req["rules"]) if isinstance(req.get("rules"), list) else set(atom_kernel.AST_RULES)
            findings = atom_kernel._scan_module_ast(Path(fname), code, rules)
            raw_res = {"filename": fname, "finding_count": len(findings), "findings": findings, "rules_applied": sorted(rules)}
        elif op == "learn_mealy_from_table":
            oracle = _make_table_oracle(str(req["initial_state"]), dict(req["transitions"]))
            alphabet = list(req["alphabet"])
            raw_res = atom_kernel.learn_mealy(
                oracle,
                alphabet,
                max_depth=int(req.get("max_depth", 3)),
                max_rounds=int(req.get("max_rounds", 12)),
                max_w_queries=int(req.get("max_w_queries", 200)),
            )
        else:
            raw_res = atom_kernel.execute(req)
        res = _to_jsonable(raw_res)
        canon = json.dumps(res, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return {
            "ok": True,
            "atom_id": "atom2_active_interrogator",
            "op": op,
            "result": res,
            "result_sha256": hashlib.sha256(canon).hexdigest(),
        }
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "ATOM_EXEC_FAILED", "detail": str(exc)[:300]}
