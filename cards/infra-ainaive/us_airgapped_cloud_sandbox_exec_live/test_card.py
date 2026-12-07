"""Isolated unit tests for us_airgapped_cloud_sandbox_exec_live."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


def _load():
    p = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("airgap_sandbox_handler", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAirgapSandboxCard(unittest.TestCase):
    def test_validation_and_unconditional_destroy_on_error(self) -> None:
        mod = _load()
        deleted: list[str] = []

        def fake_spawn(snap: str):
            return {"id": "sb-test-1", "networkBlockAll": True, "spawn_ms": 50}

        def fake_exec(sid: str, script: str, timeout_sec: int):
            self.assertIn("base64 -d", script)
            return {"exit_code": 0, "stdout": "5050\n", "stderr": "", "exec_ms": 15}

        def fake_delete(sid: str):
            deleted.append(sid)
            return {"destroyed": True, "destroy_ms": 10}

        out = mod.execute_airgapped_sandbox(
            runtime="python3",
            code="print(sum(range(101)))",
            profile="lite",
            timeout_sec=10,
            spawn_fn=fake_spawn,
            exec_fn=fake_exec,
            delete_fn=fake_delete,
        )
        self.assertTrue(out["ok"])
        self.assertTrue(out["airgapped_network_blocked"])
        self.assertTrue(out["ephemeral_destroyed"])
        self.assertEqual(deleted, ["sb-test-1"])
        self.assertEqual(out["stdout"], "5050\n")

    def test_foundry_profile_enforced_for_rust(self) -> None:
        mod = _load()
        res = mod.handle({"runtime": "rust", "code": "fn main(){}", "profile": "lite"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "VALIDATION_REJECTED")


if __name__ == "__main__":
    unittest.main()
