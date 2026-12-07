"""End-to-end, Red-Team & 1,000-Card Scale Tests for causal-bazaar-cards & bazaar-hand-runner."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from runner import bazaar_hand_runner as bhr  # noqa: E402
from runner import bazaar_store_bridge as bsb  # noqa: E402
from runner import edge_bridge_client as ebc  # noqa: E402
from tools import build_manifest, card_yaml, ledger_ingest  # noqa: E402


class TestSpec004ValidatorAndRedTeam(unittest.TestCase):
    def test_real_repo_manifest_is_valid_and_synced(self) -> None:
        manifest = build_manifest.check_manifest(REPO_ROOT)
        self.assertGreaterEqual(manifest["cards_total"], 6)
        self.assertGreaterEqual(manifest["counts_by_layer"]["L0_leaf"], 1)
        self.assertGreaterEqual(manifest["counts_by_layer"]["L1_meta_routed"], 3)
        self.assertGreaterEqual(manifest["counts_by_layer"]["L2_sovereign_organism"], 1)

    def test_redteam_blocks_l0_leaf_on_curated_shelf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cdir = root / "cards" / "bazaar-meta" / "bad_leaf_junk"
            cdir.mkdir(parents=True)
            (cdir / "card.yaml").write_text(
                'schema_version: "causal-hand/1.0"\n'
                'card_id: "bad_leaf_junk"\n'
                'mother: "bazaar-meta"\n'
                'hand_id: "h_bad_leaf_junk_v1"\n'
                'title: "Bad Curated Leaf"\n'
                'version: "1.0.0"\n'
                'layer: "L0_leaf"\n'
                'tier: "curated"\n'
                'parent_meta: ""\n'
                'scale: "quark"\n'
                'runtime: "python3.12-stdlib"\n'
                'entrypoint: "handler.py:handle"\n'
                'execution_class: "stateless_inline"\n'
                'outputs_spec: "ok"\n',
                encoding="utf-8",
            )
            (cdir / "handler.py").write_text("def handle(inputs): return {'ok': True}\n", encoding="utf-8")
            (cdir / "test_card.py").write_text("import unittest\n", encoding="utf-8")
            (cdir / "HANDOFF.md").write_text("# Junk\n", encoding="utf-8")
            with self.assertRaises(build_manifest.ValidationError) as ctx:
                build_manifest.build_manifest(root)
            self.assertIn("L0_leaf MUST use tier='lab'", str(ctx.exception))
            self.assertIn("non-empty parent_meta", str(ctx.exception))

    def test_redteam_blocks_third_party_imports_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cdir = root / "cards" / "infra-ainaive" / "bad_deps_card"
            cdir.mkdir(parents=True)
            (cdir / "card.yaml").write_text(
                'schema_version: "causal-hand/1.0"\n'
                'card_id: "bad_deps_card"\n'
                'mother: "infra-ainaive"\n'
                'hand_id: "h_bad_deps_v1"\n'
                'title: "Bad Deps Card"\n'
                'version: "1.0.0"\n'
                'layer: "L1_meta_routed"\n'
                'tier: "curated"\n'
                'scale: "quark"\n'
                'runtime: "python3.12-stdlib"\n'
                'entrypoint: "handler.py:handle"\n'
                'execution_class: "stateless_inline"\n'
                'outputs_spec: "ok"\n',
                encoding="utf-8",
            )
            (cdir / "handler.py").write_text(
                "import requests\nTOKEN = 'sk2_0123456789abcdef'\ndef handle(inputs): return {'ok': True}\n",
                encoding="utf-8",
            )
            (cdir / "test_card.py").write_text("import unittest\n", encoding="utf-8")
            (cdir / "HANDOFF.md").write_text("# Bad\n", encoding="utf-8")
            with self.assertRaises(build_manifest.ValidationError) as ctx:
                build_manifest.build_manifest(root)
            msg = str(ctx.exception)
            self.assertIn("non-stdlib import 'requests'", msg)
            self.assertIn("potential hardcoded secret", msg)

    def test_yaml_parser_handles_nested_lists_and_inline_json(self) -> None:
        parsed = card_yaml.loads(
            'card_id: "demo_card"\n'
            'price_micros: 20000\n'
            'used_cards: ["a", "b"]\n'
            'inputs_example: {"x": 1, "ok": true}\n'
            'nested:\n'
            '  - name: first\n'
            '    val: 10\n'
        )
        self.assertEqual(parsed["price_micros"], 20000)
        self.assertEqual(parsed["used_cards"], ["a", "b"])
        self.assertEqual(parsed["inputs_example"], {"x": 1, "ok": True})
        self.assertEqual(parsed["nested"][0]["val"], 10)


class TestRunnerServerlessAndScale(unittest.TestCase):
    def test_http_invoke_archive_cache_auth_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            engine = bhr.HandRunnerEngine(repo_root=REPO_ROOT, state_dir=state_dir, max_concurrency=4)
            token = "bhr_test_token_1234567890"
            server = bhr.create_server(host="127.0.0.1", port=0, engine=engine, auth_token=token)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                # 1. Non-loopback bind refused
                with self.assertRaises(ValueError):
                    bhr.create_server(host="0.0.0.0", port=0, engine=engine, auth_token=token)

                # 2. Health endpoint 200 OK & 0 loaded modules in parent
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                    h = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(h["ok"])
                self.assertEqual(h["idle_card_ram_mb"], 0.0)
                self.assertEqual(h["loaded_card_modules_in_parent"], 0)
                self.assertLess(h["rss_mb"], 200.0)

                # 3. Unauthorized POST /invoke rejected 401
                unauth = urllib.request.Request(
                    f"http://127.0.0.1:{port}/invoke/rfc3161_sha256_merkle_witness",
                    data=b'{"records":["a"]}',
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as exc_ctx:
                    urllib.request.urlopen(unauth, timeout=5)
                self.assertEqual(exc_ctx.exception.code, 401)
                exc_ctx.exception.close()

                # 4. Authenticated invoke -> cold subprocess then ArchiveCache hit
                payload = json.dumps({"records": [{"a": 1}, {"b": 2}], "verify_index": 0}).encode("utf-8")
                req1 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/invoke/rfc3161_sha256_merkle_witness",
                    data=payload,
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(req1, timeout=25) as resp:
                    r1 = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(r1["ok"])
                self.assertTrue(r1["billable"])
                self.assertFalse(r1["cache_hit"])
                self.assertTrue(r1["result"]["proof_verified"])

                # Same payload via hand_id alias -> must hit ArchiveCache
                req2 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/hands/h_rfc3161_sha256_merkle_v1/invoke",
                    data=payload,
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(req2, timeout=10) as resp:
                    r2 = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(r2["ok"])
                self.assertTrue(r2["cache_hit"])
                self.assertEqual(r2["result"]["merkle_root"], r1["result"]["merkle_root"])

                # 4b. Edge-invoke unwrapped output + 10% ArchiveCache X-Causal-Paid-Micros header
                edge_req1 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/edge-invoke/rfc3161_sha256_merkle_witness",
                    data=json.dumps({"records": [{"edge": 1}], "verify_index": 0}).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(edge_req1, timeout=10) as resp:
                    er1 = json.loads(resp.read().decode("utf-8"))
                    hdr1 = resp.headers.get("X-Causal-Paid-Micros")
                self.assertTrue(er1["ok"])
                self.assertIn("merkle_root", er1)
                self.assertIsNone(hdr1)

                edge_req2 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/edge-invoke/rfc3161_sha256_merkle_witness",
                    data=json.dumps({"records": [{"edge": 1}], "verify_index": 0}).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(edge_req2, timeout=10) as resp:
                    er2 = json.loads(resp.read().decode("utf-8"))
                    hdr2 = resp.headers.get("X-Causal-Paid-Micros")
                self.assertTrue(er2["ok"])
                self.assertEqual(hdr2, "200")  # 10% of 2000 micros

                # Edge bridge client shim test (via token_file in temp dir)
                tok_file = Path(td) / ".runner_tok"
                tok_file.write_text(token, encoding="utf-8")
                shim_res = ebc.invoke_runner_card(
                    "rfc3161_sha256_merkle_witness",
                    {"records": [{"edge": 1}], "verify_index": 0},
                    runner_url=f"http://127.0.0.1:{port}",
                    token_file=str(tok_file),
                    price_micros=2000,
                )
                self.assertTrue(shim_res["ok"])
                self.assertTrue(shim_res["archive_cache_hit"])
                self.assertEqual(shim_res["paid_micros"], 200)

                shim_fail = ebc.invoke_runner_card(
                    "rfc3161_sha256_merkle_witness",
                    {"records": []},
                    runner_url=f"http://127.0.0.1:{port}",
                    token_file=str(tok_file),
                    price_micros=2000,
                )
                self.assertFalse(shim_fail["ok"])
                self.assertEqual(shim_fail["outcome"], "fail")

                # 5. Hot reload endpoint
                rel_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/reload",
                    data=b"{}",
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(rel_req, timeout=5) as resp:
                    rel_out = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(rel_out["ok"])
                self.assertEqual(rel_out["reload_count"], 2)
            finally:
                server.shutdown()
                server.server_close()
                engine.close()

    def test_1000_card_manifest_cold_boot_under_1500ms_and_200mb(self) -> None:
        """Synthesizes a 1,200-card manifest pointing at real handlers and proves <1.5s boot & <200 MB RSS."""
        with tempfile.TemporaryDirectory() as td:
            tmp_manifest = Path(td) / "cards_manifest.json"
            synthetic_cards = []
            for i in range(1200):
                synthetic_cards.append(
                    {
                        "card_id": f"synth_card_{i:04d}",
                        "mother": "ambition-main",
                        "hand_id": f"h_synth_{i:04d}_v1",
                        "title": f"Synthetic Card {i}",
                        "version": "1.0.0",
                        "layer": "L0_leaf" if i % 3 == 0 else "L1_meta_routed",
                        "tier": "lab" if i % 3 == 0 else "curated",
                        "parent_meta": "bazaar.meta" if i % 3 == 0 else "",
                        "scale": "quark",
                        "path": "cards/infra-ainaive/cloud_cost_arbitrage_oracle",
                        "entrypoint": "handler.py:handle",
                        "execution_class": "stateless_inline",
                        "timeout_sec": 10,
                        "max_memory_mb": 32,
                        "price_micros": 1000,
                        "archive_cache_ttl_sec": 60,
                        "required_output_keys": ["ok", "recommended_tier"],
                        "handler_sha256": f"sha_{i:04d}",
                    }
                )
            tmp_manifest.write_text(
                json.dumps({"schema_version": "causal-bazaar-cards-manifest/1.0", "cards_total": 1200, "cards": synthetic_cards}),
                encoding="utf-8",
            )
            t0 = time.monotonic()
            engine = bhr.HandRunnerEngine(repo_root=REPO_ROOT, manifest_path=tmp_manifest, state_dir=Path(td) / "st")
            boot_ms = (time.monotonic() - t0) * 1000.0
            try:
                h = engine.health()
                self.assertEqual(h["cards_total"], 1200)
                self.assertEqual(h["idle_card_ram_mb"], 0.0)
                self.assertLess(boot_ms, 1500.0)
                self.assertLess(h["rss_mb"], 200.0)
                # Lazily invoke card #1199
                code, out = engine.invoke("synth_card_1199", {"workload_type": "stateless_hand", "ram_mb": 48})
                self.assertEqual(code, 200)
                self.assertTrue(out["ok"])
                self.assertEqual(out["result"]["recommended_tier"], "racknerd_bazaar_hand_runner")
            finally:
                engine.close()

    def test_14d_master_ledger_s0_intake_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger_path = Path(td) / "ALL_AMBITION_CARDS_14D_MASTER_LEDGER.json"
            ledger_path.write_text(
                json.dumps(
                    {
                        "summary": {"total_cards": 3, "cleared_s2_s3": 1},
                        "cards": [
                            {"card_id": "us_zero_ram_web_markdown_fetch_live", "mother": "infra-ainaive", "stage": "S0", "scale": "molecule"},
                            {"card_id": "sec_8k_holiday_clock", "mother": "ambition-wilder", "stage": "S0", "scale": "quark", "title": "SEC 8-K Clock"},
                            {"card_id": "flagship_clearing_civ", "mother": "singularity-cmd", "stage": "S0", "scale": "civilization", "standalone_oss_flagship": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            plan = ledger_ingest.build_intake_plan(ledger_path=ledger_path, repo_root=REPO_ROOT, stages={"S0"})
            self.assertTrue(plan["ok"])
            self.assertEqual(plan["already_hosted_in_monorepo"], 1)
            self.assertEqual(plan["candidates_total"], 2)
            self.assertEqual(plan["standalone_flagships_flagged"], 1)
            routes = {c["card_id"]: c["repo_route"] for c in plan["candidates"]}
            self.assertEqual(routes["sec_8k_holiday_clock"], "monorepo_causal_hand")
            self.assertEqual(routes["flagship_clearing_civ"], "standalone_flagship_plus_hand")


class _FakeStoreClient:
    def __init__(self, whoami: dict, existing_cards: dict[str, dict]) -> None:
        self.store_url = "https://bazaar.fastmesh.dev"
        self.token = "sk2_fake_bridge_secret_123456"
        self._whoami = whoami
        self._existing = existing_cards
        self.posted_hands: list[dict] = []
        self.posted_cards: list[dict] = []
        self.fulfilled: list[dict] = []

    def request_json(self, method: str, path: str, payload=None, *, timeout: float = 10.0, auth: bool = True):
        if method == "GET" and path == "/whoami":
            return 200, dict(self._whoami)
        if method == "GET" and path.startswith("/card/"):
            cid = path[len("/card/"):]
            if cid in self._existing:
                return 200, {"ok": True, "card": self._existing[cid]}
            return 404, {"ok": False, "error": "not_found"}
        if method == "POST" and path == "/hand":
            self.posted_hands.append(dict(payload))
            return 200, {"ok": True}
        if method == "POST" and path == "/card":
            cid = str(payload.get("card_id") or "")
            ex = self._existing.get(cid)
            if ex and ex.get("_immutable_price") and int(payload.get("price_micros") or 0) > int(ex.get("price_micros") or 0):
                return 409, {"ok": False, "error": "card hand_id is immutable and price_micros cannot increase after first attempt", "code": "conflict"}
            self.posted_cards.append(dict(payload))
            return 200, {"ok": True}
        if method == "POST" and path == "/presence":
            return 200, {"ok": True}
        if method == "POST" and path == "/hand/fulfill":
            self.fulfilled.append(dict(payload))
            return 200, {"ok": True}
        return 404, {"ok": False}


class _FakeRunnerClient:
    def __init__(self, cards: list[dict]) -> None:
        self.runner_token = "bhr_fake_runner_secret_987654"
        self._cards = cards

    def fetch_curated_catalog(self) -> list[dict]:
        return [c for c in self._cards if c.get("tier") == "curated"]

    def invoke_hand(self, hand_id: str, inputs: dict, *, run_id: str = "", timeout: float = 60.0):
        return 200, {
            "ok": True,
            "billable": True,
            "result": {"ok": True, "echo": inputs, "leak_test": "sk2_fake_bridge_secret_123456"},
        }


class TestMultiplexedStoreBridge(unittest.TestCase):
    def test_refuses_founder_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = _FakeStoreClient({"owner_id": "founder", "kind": "founder"}, {})
            bridge = bsb.MultiplexedStoreBridge(
                store_client=store,  # type: ignore[arg-type]
                runner_client=_FakeRunnerClient([]),  # type: ignore[arg-type]
                status_path=Path(td) / "status.json",
            )
            with self.assertRaises(RuntimeError) as ctx:
                bridge.verify_seat()
            self.assertIn("founder", str(ctx.exception).lower())
            bridge.stop()

    def test_curated_only_foreign_owner_skip_and_fulfill_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = _FakeStoreClient(
                {"owner_id": "p2p_runner_01", "kind": "external", "per_call_limit_micros": 50000, "daily_limit_micros": 5000000},
                {"foreign_card": {"card_id": "foreign_card", "owner_id": "p2p_other_seat", "hand_id": "h_foreign"}},
            )
            runner = _FakeRunnerClient(
                [
                    {"card_id": "foreign_card", "hand_id": "h_foreign", "layer": "L1_meta_routed", "tier": "curated", "price_micros": 5000, "handler_sha256": "a"},
                    {"card_id": "leaf_junk", "hand_id": "h_leaf", "layer": "L0_leaf", "tier": "lab", "price_micros": 0, "handler_sha256": "b"},
                    {"card_id": "atom1_cliff_arb", "hand_id": "h_atom1_cliff_arb_v1", "layer": "L1_meta_routed", "tier": "curated", "price_micros": 5000, "handler_sha256": "c", "outputs_spec": "ok"},
                ]
            )
            bridge = bsb.MultiplexedStoreBridge(
                store_client=store,  # type: ignore[arg-type]
                runner_client=runner,  # type: ignore[arg-type]
                status_path=Path(td) / "status.json",
            )
            try:
                bridge.verify_seat()
                sync = bridge.sync_curated_catalog()
                self.assertTrue(sync["ok"])
                self.assertEqual(sync["newly_mounted"], ["atom1_cliff_arb"])
                self.assertEqual(sync["skipped_foreign"], {"foreign_card": "p2p_other_seat"})
                self.assertEqual([c["card_id"] for c in store.posted_cards], ["atom1_cliff_arb"])

                ev_res = bridge.handle_event({"run_id": "r_test_1", "hand_id": "h_atom1_cliff_arb_v1", "card_id": "atom1_cliff_arb", "input": {"x": 1}, "max_cost_micros": 10000})
                self.assertTrue(ev_res["ok"])
                self.assertEqual(store.fulfilled[0]["outcome"], "ok")
                self.assertEqual(store.fulfilled[0]["paid_micros"], 5000)
                self.assertEqual(store.fulfilled[0]["output"]["leak_test"], "[REDACTED]")
            finally:
                bridge.stop()

    def test_spec006_refuses_zero_price_downgrade_and_reprices_on_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = _FakeStoreClient(
                {"owner_id": "p2p_9c0d3f3e50ff", "kind": "internal", "per_call_limit_micros": 0, "daily_limit_micros": 0},
                {"atom1_cliff_arb": {"card_id": "atom1_cliff_arb", "owner_id": "p2p_9c0d3f3e50ff", "hand_id": "h_atom1_cliff_arb_v1", "price_micros": 0}},
            )
            runner = _FakeRunnerClient(
                [
                    {"card_id": "atom1_cliff_arb", "hand_id": "h_atom1_cliff_arb_v1", "layer": "L1_meta_routed", "tier": "curated", "price_micros": 5000, "handler_sha256": "c", "outputs_spec": "ok"},
                    {"card_id": "free_giveaway_curated", "hand_id": "h_free_giveaway", "layer": "L1_meta_routed", "tier": "curated", "price_micros": 0, "handler_sha256": "z", "outputs_spec": "ok"},
                ]
            )
            bridge = bsb.MultiplexedStoreBridge(
                store_client=store,  # type: ignore[arg-type]
                runner_client=runner,  # type: ignore[arg-type]
                status_path=Path(td) / "status.json",
            )
            try:
                bridge.verify_seat()
                sync0 = bridge.sync_curated_catalog()
                # SPEC-006: must refuse silent $0 mount of paid card AND block $0 curated giveaway
                self.assertEqual(sync0["mounted_total"], 0)
                self.assertEqual(sync0["blocked_seat_cap_count"], 1)
                self.assertEqual(sync0["blocked_zero_price"], ["free_giveaway_curated"])
                self.assertEqual(store.posted_cards, [])

                # Simulate Custodian upgrading seat limit to $5.00
                store._whoami["per_call_limit_micros"] = 5_000_000
                store._whoami["daily_limit_micros"] = 20_000_000
                sync1 = bridge.sync_curated_catalog()
                self.assertEqual(sync1["mounted_total"], 1)
                self.assertEqual(sync1["repriced"], ["atom1_cliff_arb"])
                self.assertEqual(store.posted_cards[0]["price_micros"], 5000)

                ev_res = bridge.handle_event({"run_id": "r_paid_1", "hand_id": "h_atom1_cliff_arb_v1", "card_id": "atom1_cliff_arb", "input": {"op": "info"}, "max_cost_micros": 5000})
                self.assertTrue(ev_res["ok"])
                self.assertEqual(store.fulfilled[0]["paid_micros"], 5000)
            finally:
                bridge.stop()

    def test_spec006_409_immutable_price_delists_zero_and_rolls_to_paid_card(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = _FakeStoreClient(
                {"owner_id": "p2p_9c0d3f3e50ff", "kind": "internal", "per_call_limit_micros": 5_000_000, "daily_limit_micros": 20_000_000},
                {"eu_nis2_24h_sla_witness": {"card_id": "eu_nis2_24h_sla_witness", "owner_id": "p2p_9c0d3f3e50ff", "hand_id": "h_eu_nis2_24h_sla_witness_v1", "price_micros": 0, "_immutable_price": True}},
            )
            runner = _FakeRunnerClient(
                [{"card_id": "eu_nis2_24h_sla_witness", "hand_id": "h_eu_nis2_24h_sla_witness_v1", "layer": "L2_sovereign_organism", "tier": "curated", "price_micros": 150000, "handler_sha256": "n1", "outputs_spec": "ok"}]
            )
            bridge = bsb.MultiplexedStoreBridge(
                store_client=store,  # type: ignore[arg-type]
                runner_client=runner,  # type: ignore[arg-type]
                status_path=Path(td) / "status.json",
            )
            try:
                bridge.verify_seat()
                sync = bridge.sync_curated_catalog()
                self.assertTrue(sync["ok"])
                self.assertEqual(sync["mounted_total"], 1)
                # Legacy $0 card delisted (is_public=0), paid rollover published at 150000
                delisted = [c for c in store.posted_cards if c["card_id"] == "eu_nis2_24h_sla_witness" and c["is_public"] == 0]
                paid = [c for c in store.posted_cards if c["card_id"] == "eu_nis2_24h_sla_witness_paid" and c["price_micros"] == 150000]
                self.assertEqual(len(delisted), 1)
                self.assertEqual(len(paid), 1)
                ev_res = bridge.handle_event({"run_id": "r_nis2_paid", "hand_id": "h_eu_nis2_24h_sla_witness_v1_paid", "card_id": "eu_nis2_24h_sla_witness_paid", "input": {}, "max_cost_micros": 200000})
                self.assertTrue(ev_res["ok"])
                self.assertEqual(store.fulfilled[0]["paid_micros"], 150000)
            finally:
                bridge.stop()

    def test_spec006_restart_after_delist_remounts_paid_card(self) -> None:
        """Regression guard: after legacy $0 card is delisted (GET->404), restart MUST discover & keep `_paid` card `in`."""
        with tempfile.TemporaryDirectory() as td:
            # Legacy `atom1_cliff_arb` is NOT returned by GET (404 because is_public=0), while `atom1_cliff_arb_paid` exists!
            store = _FakeStoreClient(
                {"owner_id": "p2p_9c0d3f3e50ff", "kind": "internal", "per_call_limit_micros": 5_000_000, "daily_limit_micros": 20_000_000},
                {"atom1_cliff_arb_paid": {"card_id": "atom1_cliff_arb_paid", "owner_id": "p2p_9c0d3f3e50ff", "hand_id": "h_atom1_cliff_arb_v1_paid", "price_micros": 5000}},
            )
            runner = _FakeRunnerClient(
                [{"card_id": "atom1_cliff_arb", "hand_id": "h_atom1_cliff_arb_v1", "layer": "L1_meta_routed", "tier": "curated", "price_micros": 5000, "handler_sha256": "a1", "outputs_spec": "ok"}]
            )
            bridge = bsb.MultiplexedStoreBridge(
                store_client=store,  # type: ignore[arg-type]
                runner_client=runner,  # type: ignore[arg-type]
                status_path=Path(td) / "status.json",
            )
            try:
                bridge.verify_seat()
                sync = bridge.sync_curated_catalog()
                self.assertTrue(sync["ok"])
                self.assertEqual(sync["mounted_total"], 1)
                self.assertEqual([c["card_id"] for c in store.posted_cards], ["atom1_cliff_arb_paid"])
                self.assertEqual(store.posted_cards[0]["price_micros"], 5000)
            finally:
                bridge.stop()


if __name__ == "__main__":
    unittest.main()
