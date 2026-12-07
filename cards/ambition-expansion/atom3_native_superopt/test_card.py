"""Isolated unit tests for atom3_native_superopt (offload_daytona)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("atom3_superopt_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAtom3NativeSuperopt(unittest.TestCase):
    def test_capabilities_op(self) -> None:
        mod = _load()
        res = mod.handle({"action": "capabilities"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["atom_id"], "atom3_native_superopt")
        self.assertEqual(res["execution_class"], "offload_daytona")
        self.assertEqual(len(res["result_sha256"]), 64)

    def test_c_superopt_differential_speedup_and_unconditional_destroy(self) -> None:
        mod = _load()
        destroyed: list[str] = []

        def fake_spawn(snap: str):
            self.assertEqual(snap, "daytona-small")
            return {"id": "sb-atom3-1", "networkBlockAll": True, "spawn_ms": 40}

        def fake_exec(sid: str, script: str, timeout_sec: int):
            self.assertIn("gcc -O3", script)
            self.assertIn("baseline.py", script)
            payload = {"native_ms": 1.2, "baseline_ms": 48.0, "speedup_ratio": 40.0, "outputs_equivalent": True, "native_stdout": "5050", "baseline_stdout": "5050"}
            return {"exit_code": 0, "stdout": json.dumps(payload) + "\n", "stderr": "", "exec_ms": 80}

        def fake_delete(sid: str):
            destroyed.append(sid)
            return {"destroyed": True, "destroy_ms": 12}

        out = mod.run_native_superopt(
            lang="c",
            source_code='#include <stdio.h>\nint main(){printf("5050\\n");return 0;}',
            baseline_py="print(sum(range(101)))",
            spawn_fn=fake_spawn,
            exec_fn=fake_exec,
            delete_fn=fake_delete,
        )
        self.assertTrue(out["ok"])
        self.assertTrue(out["airgapped_network_blocked"])
        self.assertTrue(out["ephemeral_destroyed"])
        self.assertEqual(destroyed, ["sb-atom3-1"])
        self.assertEqual(out["speedup_ratio"], 40.0)
        self.assertTrue(out["outputs_equivalent"])


if __name__ == "__main__":
    unittest.main()
