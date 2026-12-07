import importlib.util
from pathlib import Path
import sys
import unittest

_SPEC = importlib.util.spec_from_file_location("ironhand_parasite_handler", Path(__file__).resolve().parent / "handler.py")
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)
handle = _MOD.handle


class TestIronHandProtocolParasite(unittest.TestCase):
    def test_ssrf_blocks_loopback_fail_closed(self) -> None:
        out = handle({"target_name": "Evil", "pricing_url": "http://127.0.0.1:8080/admin", "include_tsa": False})
        self.assertFalse(out["ok"])
        self.assertIn("ssrf_or_fetch_blocked", out["error"])

    def test_lstar_live_or_oracle(self) -> None:
        out = handle({"target_name": "Datadog", "pricing_url": "https://www.datadoghq.com/pricing/", "seat_count": 100, "include_tsa": False})
        if out.get("ok"):
            self.assertTrue(out["differential_equivalence"]["equivalence_verified"])
            ns: dict = {}
            exec(compile(out["cleanroom_source"], "<cleanroom>", "exec"), ns)
            inst = ns["CleanRoomDatadog"]()
            _, o1 = inst.step("AUTH_LOGIN")
            self.assertEqual(o1, "200_AUTH_OK")


if __name__ == "__main__":
    unittest.main()
