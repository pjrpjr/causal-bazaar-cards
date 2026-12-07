"""Comprehensive unit tests for openapi_graphql_mealy_testbench_quark (PD-006)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import time
import unittest


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_openapi_graphql_mealy_testbench_quark", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _public_dns(_host: str, _port: int):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


_SAMPLE_OPENAPI_CRUD = {
    "openapi": "3.0.3",
    "info": {"title": "Widget Ledger API", "version": "1.0.0"},
    "servers": [{"url": "https://widgets.example.com/v1"}],
    "components": {
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
        "schemas": {
            "Widget": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "id": {"type": "string", "format": "uuid"},
                    "name": {"type": "string", "example": "flux-capacitor"},
                    "qty": {"type": "integer", "default": 5},
                },
            }
        },
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/auth/login": {
            "post": {
                "operationId": "loginUser",
                "security": [],
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"user": {"type": "string"}}}}}},
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/widgets": {
            "get": {"operationId": "listWidgets", "responses": {"200": {"description": "List"}}},
            "post": {
                "operationId": "createWidget",
                "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Widget"}}}},
                "responses": {"201": {"description": "Created"}},
            },
        },
        "/widgets/{widgetId}": {
            "parameters": [{"name": "widgetId", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": {"operationId": "getWidget", "responses": {"200": {"description": "OK"}, "404": {"description": "Missing"}}},
            "put": {
                "operationId": "updateWidget",
                "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Widget"}}}},
                "responses": {"200": {"description": "Updated"}},
            },
            "delete": {"operationId": "deleteWidget", "responses": {"200": {"description": "Deleted"}}},
        },
    },
}

_SAMPLE_OPENAPI_YAML = """openapi: 3.0.4
info:
  title: Petstore YAML Sample
  description: |-
    Multi-line description with [link](https://swagger.io) and indented text.
  version: 1.0.27
servers:
- url: /api/v3
x-shared-responses: &std_resps
  "200":
    description: OK
  "404":
    description: Not found
paths:
  /pets:
    post:
      operationId: createPet
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name:
                  type: string
                  example: dingo
      responses:
        <<: *std_resps
        "201":
          description: Created
  /pets/{petId}:
    get:
      operationId: getPet
      parameters:
      - name: petId
        in: path
        required: true
        schema:
          type: integer
      responses: *std_resps
    delete:
      operationId: deletePet
      parameters:
      - name: petId
        in: path
        required: true
        schema:
          type: integer
      responses: *std_resps
"""

_SAMPLE_GRAPHQL_SDL = '''
"""Root schema"""
schema {
  query: Query
  mutation: Mutation
}

enum OrderStatus {
  OPEN
  FILLED
  CANCELLED
}

input OrderInput {
  symbol: String!
  qty: Int!
  status: OrderStatus = OPEN
}

type Order {
  id: ID!
  symbol: String!
  qty: Int!
  status: OrderStatus!
}

type Query {
  order(id: ID!): Order
  orders(limit: Int): [Order!]!
}

type Mutation {
  # Create a new order
  createOrder(input: OrderInput!): Order!
  updateOrder(id: ID!, input: OrderInput!): Order!
  deleteOrder(id: ID!): Boolean!
}
'''


class TestOpenAPIGraphQLMealyTestbenchQuark(unittest.TestCase):
    def test_ssrf_and_fail_closed_validation(self) -> None:
        mod = _load_handler()
        bad_urls = [
            "",
            "file:///etc/passwd",
            "ftp://example.com/openapi.json",
            "gopher://127.0.0.1:6379/_INFO",
            "http://127.0.0.1/openapi.json",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/openapi.json",
            "http://[::ffff:127.0.0.1]/openapi.json",
            "http://localhost/openapi.json",
            "https://internal.service.local/openapi.json",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://2130706433/openapi.json",
            "https://0x7f000001/openapi.json",
            "https://user:pass@petstore3.swagger.io/api/v3/openapi.json",
            "https://petstore3.swagger.io:8443/api/v3/openapi.json",
        ]
        for bad in bad_urls:
            res = mod.handle({"openapi_url": bad}, dns_resolver=_public_dns)
            self.assertFalse(res["ok"], f"expected fail-closed for URL {bad!r}")
            self.assertEqual(res["paid_micros"], 0)

        def _private_dns(_host: str, _port: int):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]

        dns_block = mod.handle({"openapi_url": "https://rebind.example.com/openapi.json"}, dns_resolver=_private_dns)
        self.assertFalse(dns_block["ok"])
        self.assertEqual(dns_block["paid_micros"], 0)

        def _redirect_to_loopback(url: str, _hdrs: dict[str, str], _t: float):
            if url == "https://public.example.com/spec":
                return 302, {"location": "http://127.0.0.1:8080/internal.json"}, ""
            return 200, {}, "{}"

        redir_block = mod.handle(
            {"openapi_url": "https://public.example.com/spec"},
            transport=_redirect_to_loopback,
            dns_resolver=_public_dns,
        )
        self.assertFalse(redir_block["ok"])
        self.assertEqual(redir_block["paid_micros"], 0)

        bad_payloads = [
            {},
            {"openapi_url": "https://example.com/a.json", "graphql_sdl": _SAMPLE_GRAPHQL_SDL},
            {"openapi_spec": "not-a-dict"},
            {"openapi_spec": {"openapi": "3.0.0", "paths": {}}},
            {"openapi_spec": {"info": {"title": "No version"}, "paths": {"/x": {"get": {}}}}},
            {"graphql_sdl": "type User { id: ID!"},  # unbalanced brace
            {"graphql_sdl": "type User { id: ID! }"},  # no Query or Mutation
            {"openapi_spec": _SAMPLE_OPENAPI_CRUD, "extra_depth": 4},
            {"openapi_spec": _SAMPLE_OPENAPI_CRUD, "extra_depth": -1},
            {"openapi_spec": _SAMPLE_OPENAPI_CRUD, "extra_depth": True},
            {"openapi_spec": _SAMPLE_OPENAPI_CRUD, "bogus_key": 123},
        ]
        for payload in bad_payloads:
            res = mod.handle(payload, dns_resolver=_public_dns)
            self.assertFalse(res["ok"], f"expected fail-closed for payload {payload!r}")
            self.assertEqual(res["paid_micros"], 0)

    def test_openapi_spec_lstar_and_w_method_all_depths(self) -> None:
        mod = _load_handler()
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "pd006.sqlite3"
            for depth in (0, 1, 2, 3):
                res = mod.handle(
                    {"openapi_spec": _SAMPLE_OPENAPI_CRUD, "extra_depth": depth, "include_tsr": False},
                    ctx={"cache_db_path": str(db_path)},
                )
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["spec_kind"], "openapi")
                self.assertEqual(res["initial_state"], "S0")
                # UNAUTH + AUTH_UNCREATED + AUTH_CREATED + AUTH_UPDATED + AUTH_DELETED = 5
                self.assertEqual(res["states_count"], 5)
                self.assertGreaterEqual(res["w_set_size"], 1)
                self.assertGreater(len(res["test_sequences"]), 0)
                self.assertEqual(len(res["test_sequences"]), len({tuple(s) for s in res["test_sequences"]}))
                self.assertEqual(len(res["harness_sha256"]), 64)
                self.assertEqual(res["paid_micros"], 15000)

                # Verify http_harness symbol mappings & learned Mealy FSM consistency
                sym_map = res["http_harness"]["symbol_to_request"]
                self.assertEqual(set(res["alphabet"]), set(sym_map.keys()))
                self.assertIn("POST_WIDGETS", sym_map)
                self.assertEqual(sym_map["POST_WIDGETS"]["body_example"]["name"], "flux-capacitor")

                fsm_dict = res["http_harness"]["learned_mealy_fsm"]
                for seq in res["test_sequences"]:
                    cur = fsm_dict["initial_state"]
                    for sym in seq:
                        cur, _ = fsm_dict["transitions"][cur][sym]
                    self.assertIn(cur, fsm_dict["states"])

    def test_openapi_yaml_and_swagger2_url_fetch(self) -> None:
        mod = _load_handler()

        def fake_tx(url: str, _hdrs: dict[str, str], _t: float):
            if url.endswith("openapi.yaml"):
                return 200, {"content-type": "application/yaml"}, _SAMPLE_OPENAPI_YAML
            if url.endswith("swagger.json"):
                return 200, {"content-type": "application/json"}, json.dumps(
                    {
                        "swagger": "2.0",
                        "info": {"title": "Swagger2 Orders", "version": "2.0"},
                        "host": "orders.example.com",
                        "basePath": "/v2",
                        "schemes": ["https"],
                        "securityDefinitions": {"api_key": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}},
                        "security": [{"api_key": []}],
                        "paths": {
                            "/orders": {
                                "post": {
                                    "operationId": "createOrder",
                                    "parameters": [{"name": "body", "in": "body", "schema": {"type": "object", "properties": {"sku": {"type": "string"}}}}],
                                    "responses": {"201": {"description": "Created"}},
                                }
                            },
                            "/orders/{id}": {
                                "get": {
                                    "operationId": "getOrder",
                                    "parameters": [{"name": "id", "in": "path", "required": True, "type": "string"}],
                                    "responses": {"200": {"description": "OK"}},
                                }
                            },
                        },
                    }
                )
            return 404, {}, "not found"

        with tempfile.TemporaryDirectory() as td:
            ctx = {"cache_db_path": str(Path(td) / "yaml_sw2.sqlite3")}
            res_yaml = mod.handle(
                {"openapi_url": "https://petstore3.swagger.io/api/v3/openapi.yaml", "extra_depth": 1, "include_tsr": False},
                ctx=ctx,
                transport=fake_tx,
                dns_resolver=_public_dns,
            )
            self.assertTrue(res_yaml["ok"], res_yaml)
            self.assertEqual(res_yaml["spec_kind"], "openapi")
            self.assertEqual(res_yaml["http_harness"]["base_url"], "https://petstore3.swagger.io/api/v3")
            self.assertIn("POST_PETS", res_yaml["alphabet"])
            self.assertIn("GET_PETS_BY_PET_ID", res_yaml["alphabet"])
            self.assertIn("DELETE_PETS_BY_PET_ID", res_yaml["alphabet"])
            self.assertEqual(res_yaml["states_count"], 3)  # UNCREATED, CREATED, DELETED

            res_sw2 = mod.handle(
                {"openapi_url": "https://orders.example.com/v2/swagger.json", "extra_depth": 1, "include_tsr": False},
                ctx=ctx,
                transport=fake_tx,
                dns_resolver=_public_dns,
            )
            self.assertTrue(res_sw2["ok"], res_sw2)
            self.assertEqual(res_sw2["spec_version"], "2.0")
            self.assertIn("HARNESS_AUTH_SET", res_sw2["alphabet"])
            self.assertEqual(res_sw2["states_count"], 3)  # UNAUTH, AUTH_UNCREATED, AUTH_CREATED

    def test_graphql_sdl_parser_and_archive_cache_and_rfc3161_tsa(self) -> None:
        mod = _load_handler()
        tsa_calls: list[str] = []

        def fake_tsa(digest_hex: str, _timeout: float):
            tsa_calls.append(digest_hex)
            return {
                "ok": True,
                "tsa_provider": "digicert.com",
                "pki_status": "granted",
                "gen_time_utc": "2026-12-08T01:00:00Z",
                "serial_number_hex": "deadbeef01",
                "tsr_base64": "MIIBFAKE_TSR_BASE64==",
                "tsr_sha256": "b" * 64,
                "digest_verified": True,
                "cms_signature_verified": True,
            }

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "gql_cache.sqlite3"
            ctx = {"cache_db_path": str(db_path)}

            cold = mod.handle(
                {"graphql_sdl": _SAMPLE_GRAPHQL_SDL, "extra_depth": 2, "include_tsr": True},
                ctx=ctx,
                tsa_invoker=fake_tsa,
            )
            self.assertTrue(cold["ok"], cold)
            self.assertEqual(cold["spec_kind"], "graphql")
            self.assertEqual(cold["states_count"], 4)  # UNCREATED, CREATED, UPDATED, DELETED
            self.assertIn("MUTATION_CREATE_ORDER", cold["alphabet"])
            self.assertIn("QUERY_ORDER", cold["alphabet"])
            self.assertFalse(cold["cache_hit"])
            self.assertEqual(cold["archive_cache_discount_pct"], 0)
            self.assertEqual(cold["paid_micros"], 15000)
            self.assertEqual(cold["rfc3161_tsr"], "MIIBFAKE_TSR_BASE64==")
            self.assertEqual(cold["used_cards"], ["multi_tsa_rfc3161_failover_molecule"])
            self.assertEqual(len(tsa_calls), 1)
            self.assertEqual(
                cold["http_harness"]["symbol_to_request"]["MUTATION_CREATE_ORDER"]["body_example"]["variables"]["input"]["status"],
                "OPEN",
            )

            # Warm 7d ArchiveCache hit -> 10% repeat pricing ($0.0015), 0 extra TSA calls
            warm = mod.handle(
                {"graphql_sdl": _SAMPLE_GRAPHQL_SDL, "extra_depth": 2, "include_tsr": True},
                ctx=ctx,
                tsa_invoker=fake_tsa,
            )
            self.assertTrue(warm["ok"], warm)
            self.assertTrue(warm["cache_hit"])
            self.assertEqual(warm["archive_cache_discount_pct"], 90)
            self.assertEqual(warm["paid_micros"], 1500)
            self.assertEqual(warm["harness_sha256"], cold["harness_sha256"])
            self.assertEqual(warm["rfc3161_tsr"], cold["rfc3161_tsr"])
            self.assertEqual(len(tsa_calls), 1)

            # Expire 7d TTL manually -> recomputes fresh cold hit
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("UPDATE mealy_testbench_cache SET cached_at_epoch = ?", (time.time() - 8 * 86_400,))
                conn.commit()
            finally:
                conn.close()

            refreshed = mod.handle(
                {"graphql_sdl": _SAMPLE_GRAPHQL_SDL, "extra_depth": 2, "include_tsr": True},
                ctx=ctx,
                tsa_invoker=fake_tsa,
            )
            self.assertTrue(refreshed["ok"])
            self.assertFalse(refreshed["cache_hit"])
            self.assertEqual(refreshed["paid_micros"], 15000)
            self.assertEqual(len(tsa_calls), 2)

            # Explicit include_tsr=True fail-closed when TSA fails
            tsa_fail = mod.handle(
                {"graphql_sdl": _SAMPLE_GRAPHQL_SDL, "extra_depth": 1, "include_tsr": True, "bypass_cache": True},
                ctx=ctx,
                tsa_invoker=lambda _d, _t: {"ok": False, "error": "ALL_TSA_DOWN"},
            )
            self.assertFalse(tsa_fail["ok"])
            self.assertEqual(tsa_fail["paid_micros"], 0)

    def test_html_swagger_fallback_via_web_fetch_sibling(self) -> None:
        mod = _load_handler()

        def fake_tx(url: str, _hdrs: dict[str, str], _t: float):
            if url == "https://docs.example.com/swagger":
                return 200, {"content-type": "text/html"}, "<html><body>Docs Shell</body></html>"
            if url == "https://docs.example.com/openapi.json":
                return 200, {"content-type": "application/json"}, json.dumps(_SAMPLE_OPENAPI_CRUD)
            return 404, {}, ""

        def fake_web_fetch(_url: str, _t: float):
            return {
                "ok": True,
                "links_sample": [{"url": "https://docs.example.com/openapi.json"}],
                "markdown": "[OpenAPI JSON](https://docs.example.com/openapi.json)",
            }

        with tempfile.TemporaryDirectory() as td:
            res = mod.handle(
                {"openapi_url": "https://docs.example.com/swagger", "include_tsr": False},
                ctx={"cache_db_path": str(Path(td) / "html_fb.sqlite3")},
                transport=fake_tx,
                dns_resolver=_public_dns,
                web_fetch_invoker=fake_web_fetch,
            )
            self.assertTrue(res["ok"], res)
            self.assertIn("us_zero_ram_web_markdown_fetch_live", res["used_cards"])
            self.assertEqual(res["states_count"], 5)

    def test_permission_error_resilience(self) -> None:
        mod = _load_handler()

        class DeniedPath:
            def __truediv__(self, _other: str):
                return self

            def is_dir(self) -> bool:
                raise PermissionError(13, "denied")

        orig = mod.DEFAULT_RACKNERD_STATE_DIR
        try:
            mod.DEFAULT_RACKNERD_STATE_DIR = DeniedPath()
            resolved = mod._resolve_cache_db_path(None)
            self.assertTrue(str(resolved).endswith("pd006_mealy_archive_cache.sqlite3"))
        finally:
            mod.DEFAULT_RACKNERD_STATE_DIR = orig


if __name__ == "__main__":
    unittest.main()
