"""Stateless Causal Hand wrapper for atom8_streaming_spectral_core (1mm pure-stdlib mathematical micro-kernel)."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import json
from typing import Any

import atom_kernel


def _to_jsonable(obj: Any) -> Any:
    if isinstance(obj, Fraction):
        return {"num": obj.numerator, "den": obj.denominator, "float": float(obj)}
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_to_jsonable(v) for v in obj]
    return obj


def handle(inputs: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    _ = ctx
    req = dict(inputs or {})
    op = str(req.get("op") or "info").strip()
    if "op" not in req:
        req["op"] = op
    try:
        raw_res = atom_kernel.execute(req)
        res = _to_jsonable(raw_res)
        canon = json.dumps(res, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return {
            "ok": True,
            "atom_id": "atom8_streaming_spectral_core",
            "op": op,
            "result": res,
            "result_sha256": hashlib.sha256(canon).hexdigest(),
        }
    except Exception as exc:
        return {"ok": False, "outcome": "fail", "error": "ATOM_EXEC_FAILED", "detail": str(exc)[:300]}
