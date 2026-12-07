"""Isolated unit tests for PD-007 SQLite-WAL <-> Postgres Topological Migration Molecule.

Runs cleanly under `python3 -W error::ResourceWarning test_card.py` with zero external
network dependencies (all RFC 3161 DER tests use valid ASN.1 DER TimeStampResp builders).
"""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any, Dict, Tuple


def _load_handler():
    path = Path(__file__).resolve().parent / "handler.py"
    spec = importlib.util.spec_from_file_location("card_handler_pd007", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_synthetic_der_tsr(
    mod: Any,
    digest_hex: str,
    *,
    pki_status: int = 0,
    serial_bytes: bytes = b"\x12\x34\x56\x78",
    gen_time: bytes = b"20261207174500Z",
) -> bytes:
    """Build a structurally valid RFC 3161 ASN.1 DER TimeStampResp for deterministic offline tests."""
    status_info = mod._der_tlv(0x30, mod._der_tlv(0x02, bytes([pki_status])))
    if pki_status not in (0, 1):
        return mod._der_tlv(0x30, status_info)

    alg_id = mod._der_tlv(0x30, mod._SHA256_OID_DER + b"\x05\x00")
    msg_imprint = mod._der_tlv(0x30, alg_id + mod._der_tlv(0x04, bytes.fromhex(digest_hex)))
    policy_oid = mod._der_tlv(0x06, bytes.fromhex("2a864886f70d0109100101"))
    tst_info = mod._der_tlv(
        0x30,
        b"\x02\x01\x01"
        + policy_oid
        + msg_imprint
        + mod._der_integer_from_bytes(serial_bytes)
        + mod._der_tlv(0x18, gen_time),
    )
    encap = mod._der_tlv(
        0x30,
        mod._TSTINFO_OID_DER + mod._der_tlv(0xA0, mod._der_tlv(0x04, tst_info)),
    )
    signed_data = mod._der_tlv(0x30, b"\x02\x01\x03" + mod._der_tlv(0x31, b"") + encap)
    signed_data_oid = mod._der_tlv(0x06, bytes.fromhex("2a864886f70d010702"))
    content_info = mod._der_tlv(0x30, signed_data_oid + mod._der_tlv(0xA0, signed_data))
    return mod._der_tlv(0x30, status_info + content_info)


def _make_tsa_stub(mod: Any, *, tamper_digest: bool = False, pki_status: int = 0):
    def _post(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
        _ = (url, timeout)
        # Extract 32-byte digest from TSQ DER
        _, outer_val, _ = mod._der_read_tlv(tsq, 0)
        children = mod._der_iter_children(outer_val)
        imprint_parts = mod._der_iter_children(children[1][1])
        digest_hex = imprint_parts[1][1].hex()
        if tamper_digest:
            digest_hex = ("0" if digest_hex[0] != "0" else "1") + digest_hex[1:]
        tsr = _build_synthetic_der_tsr(mod, digest_hex, pki_status=pki_status)
        return 200, tsr

    return _post


def _sample_diamond_schema_and_rows() -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Multi-level diamond relational graph deliberately passed in reverse/scrambled order."""
    schema_dag = {
        "line_items": {
            "columns": [
                {"name": "id", "type": "INTEGER", "primary_key": True},
                {"name": "invoice_id", "type": "INTEGER", "nullable": False},
                {"name": "sku", "type": "TEXT", "nullable": False},
                {"name": "unit_price", "type": "NUMERIC(12,2)", "nullable": False},
                {"name": "note", "type": "TEXT", "nullable": True},
            ],
            "foreign_keys": [
                {"column": "invoice_id", "ref_table": "invoices", "ref_column": "id", "on_delete": "CASCADE"}
            ],
        },
        "invoices": {
            "columns": {
                "id": "INTEGER PRIMARY KEY",
                "org_id": "INTEGER NOT NULL",
                "owner_user_id": "INTEGER NOT NULL",
                "total_cents": "INTEGER NOT NULL",
                "paid": "BOOLEAN NOT NULL",
                "metadata": "JSON",
                "memo": "TEXT",
            },
            "foreign_keys": [
                {"column": "org_id", "ref_table": "orgs", "ref_column": "id"},
                {"column": "owner_user_id", "ref_table": "users", "ref_column": "id"},
            ],
        },
        "users": {
            "columns": {
                "id": "INTEGER PRIMARY KEY",
                "org_id": {"type": "INTEGER", "nullable": False, "references": "orgs(id)", "on_delete": "RESTRICT"},
                "email": "TEXT NOT NULL UNIQUE",
                "display_name": "TEXT",
                "avatar_bytes": "BLOB",
            }
        },
        "orgs": {
            "columns": [
                {"name": "id", "type": "INTEGER", "primary_key": True},
                {"name": "name", "type": "TEXT", "nullable": False},
                {"name": "plan", "type": "TEXT", "nullable": False, "default": "pro"},
                {"name": "credit_balance", "type": "INTEGER", "nullable": False},
            ]
        },
    }
    source_rows = {
        "line_items": [
            {"id": 101, "invoice_id": 10, "sku": "SKU-1", "unit_price": "199.95", "note": "=CMD|' /C calc'!A0"},
            {"id": 102, "invoice_id": 10, "sku": "SKU-2", "unit_price": "0.05", "note": "  \t+HYPERLINK(\"http://evil\",\"click\")"},
            {"id": 103, "invoice_id": 11, "sku": "SKU-3", "unit_price": "42.50", "note": "'=already_prefixed_literal"},
            {"id": 104, "invoice_id": 11, "sku": "SKU-4", "unit_price": "-10.25", "note": ""},
            {"id": 105, "invoice_id": 11, "sku": "SKU-5", "unit_price": "0.00", "note": None},
        ],
        "invoices": [
            {
                "id": 10,
                "org_id": 1,
                "owner_user_id": 100,
                "total_cents": 20000,
                "paid": True,
                "metadata": {"region": "us-east", "tags": ["escape", "saas"]},
                "memo": "@SUM(1+1)*cmd|' /C calc'!A0",
            },
            {
                "id": 11,
                "org_id": 2,
                "owner_user_id": 200,
                "total_cents": 3225,
                "paid": False,
                "metadata": None,
                "memo": "\r-2+3+cmd|' /C calc'!A0",
            },
        ],
        "users": [
            {
                "id": 100,
                "org_id": 1,
                "email": "alice@acme.io",
                "display_name": "\tAlice, \"The Boss\"\nLine2",
                "avatar_bytes": "base64:" + base64.b64encode(b"\x89PNG\r\n\x1a\n").decode("ascii"),
            },
            {
                "id": 200,
                "org_id": 2,
                "email": "bob@beta.io",
                "display_name": "-Bob",
                "avatar_bytes": None,
            },
        ],
        "orgs": [
            {"id": 1, "name": "Acme Corp", "credit_balance": -50},
            {"id": 2, "name": "+Beta Holdings (中文)", "plan": "enterprise", "credit_balance": 1500},
        ],
    }
    return schema_dag, source_rows


class TestPD007SqlitePostgresMigrationMolecule(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_handler()
        self.tmpdir = tempfile.TemporaryDirectory(prefix="test_pd007_")
        self.cache_db = Path(self.tmpdir.name) / "cache.sqlite3"
        self.tsa_ok = _make_tsa_stub(self.mod)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_01_full_diamond_dag_wal_roundtrip_and_formula_neutralization(self) -> None:
        schema_dag, source_rows = _sample_diamond_schema_and_rows()
        res = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": source_rows, "format": "both"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["topological_order"], ["orgs", "users", "invoices", "line_items"])
        self.assertEqual(res["migrated_rows_count"], 11)
        self.assertTrue(res["zero_loss_verified"])
        self.assertEqual(res["roundtrip_sha256"], res["source_canonical_sha256"])
        self.assertEqual(len(res["roundtrip_sha256"]), 64)

        # Verify SQLite WAL + FK enforcement proof
        cp = res["conservation_proof"]
        self.assertEqual(cp["sqlite_wal_journal_mode"], "wal")
        self.assertEqual(cp["sqlite_foreign_keys_enforced"], 1)
        self.assertEqual(cp["sqlite_fk_check_violations"], 0)
        self.assertEqual(cp["sqlite_integrity_check"], "ok")
        self.assertTrue(cp["row_count_conserved"])
        self.assertTrue(cp["table_digests_conserved"])
        self.assertTrue(cp["numeric_column_exact_sums_conserved"])
        self.assertTrue(cp["pg_copy_roundtrip_verified"])
        self.assertTrue(cp["csv_formula_roundtrip_lossless"])

        # Exact Fraction sum conservation on NUMERIC(12,2): 199.95 + 0.05 + 42.50 - 10.25 + 0.00 = 232.25 = 929/4
        self.assertEqual(res["table_digests"]["line_items"]["numeric_column_sums"]["unit_price"], "929/4|non_null=5")
        # Exact negative integer sum: -50 + 1500 = 1450
        self.assertEqual(res["table_digests"]["orgs"]["numeric_column_sums"]["credit_balance"], "1450|non_null=2")

        # Formula triggers neutralized:
        # 1. orgs[1].name = "+Beta Holdings (中文)" -> leading_plus
        # 2. users[0].display_name = "\tAlice..." -> leading_tab
        # 3. users[1].display_name = "-Bob" -> leading_minus
        # 4. invoices[0].memo = "@SUM..." -> leading_at
        # 5. invoices[1].memo = "\r-2+3..." -> leading_cr
        # 6. line_items[0].note = "=CMD..." -> leading_equals
        # 7. line_items[1].note = "  \t+HYPERLINK..." -> leading_ws_plus
        # 8. line_items[3].unit_price = "-10.25" (NUMERIC text string!) -> leading_minus in spreadsheet CSV!
        # Note: line_items[2].note = "'=already_prefixed_literal" starts with ' so NOT double-triggered,
        #       yet round-trip MUST preserve "'=already_prefixed_literal" untouched!
        self.assertEqual(res["formula_triggers_neutralized"], 8)
        self.assertIn("\"'=CMD|' /C calc'!A0\"", res["exported_artifacts"]["csv"]["line_items"])
        self.assertIn("\"'=already_prefixed_literal\"", res["exported_artifacts"]["csv"]["line_items"])
        # Confirm JSON roundtrip preserved exact source values including default plan="pro", "" vs None, and '=literal
        orgs_json = res["exported_artifacts"]["json"]["orgs"]
        self.assertEqual(orgs_json[0]["plan"], "pro")
        li_json = res["exported_artifacts"]["json"]["line_items"]
        self.assertEqual(li_json[0]["note"], "=CMD|' /C calc'!A0")
        self.assertEqual(li_json[2]["note"], "'=already_prefixed_literal")
        self.assertEqual(li_json[3]["note"], "")
        self.assertIsNone(li_json[4]["note"])

        # Postgres DDL & COPY checks
        pg = res["pg_ddl_and_copy_sql"]
        self.assertEqual(len(pg["ddl_statements"]), 4)
        self.assertIn('CREATE TABLE "orgs"', pg["ddl_statements"][0])
        self.assertIn('FOREIGN KEY ("org_id") REFERENCES "orgs" ("id") ON DELETE RESTRICT', pg["ddl_statements"][1])
        self.assertIn('COPY "line_items"', pg["copy_statements"][3])
        self.assertIn("VALUES ($1, $2, $3, $4, $5);", pg["parameterized_insert_templates"]["line_items"])
        # Postgres COPY keeps raw un-neutralized DB string while spreadsheet CSV neutralizes it
        self.assertIn('"=CMD|\' /C calc\'!A0"', pg["copy_blocks"]["line_items"])

        # RFC 3161 TSR verification
        tsr = res["rfc3161_tsr"]
        self.assertTrue(tsr["ok"])
        self.assertTrue(tsr["digest_verified"])
        self.assertEqual(tsr["digest_sha256"], res["roundtrip_sha256"])
        self.assertEqual(tsr["serial_number_hex"], "12345678")
        self.assertEqual(tsr["gen_time_utc"], "2026-12-07T17:45:00Z")
        self.assertTrue(tsr.get("tsr_base64"))

        # Billing live 100%
        self.assertEqual(res["billing"]["paid_micros"], 15000)
        self.assertFalse(res["archive_cache"]["cache_hit"])

    def test_02_archive_cache_100_to_10_pct_and_force_live(self) -> None:
        schema_dag, source_rows = _sample_diamond_schema_and_rows()
        tsa_calls = [0]

        def _counting_tsa(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
            tsa_calls[0] += 1
            return self.tsa_ok(url, tsq, timeout)

        r1 = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": source_rows, "format": "both"},
            tsa_post_fn=_counting_tsa,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["billing"]["paid_micros"], 15000)
        self.assertEqual(tsa_calls[0], 1)

        # Second identical call hits SQLite WAL ArchiveCache at 10% ($0.0015 / 1500 micros)
        r2 = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": source_rows, "format": "both"},
            tsa_post_fn=_counting_tsa,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["archive_cache"]["cache_hit"])
        self.assertEqual(r2["archive_cache"]["discount_pct"], 90)
        self.assertEqual(r2["billing"]["paid_micros"], 1500)
        self.assertEqual(r2["roundtrip_sha256"], r1["roundtrip_sha256"])
        self.assertEqual(r2["rfc3161_tsr"]["tsr_sha256"], r1["rfc3161_tsr"]["tsr_sha256"])
        self.assertEqual(tsa_calls[0], 1)  # TSA was NOT re-hit on cache hit

        # force_live=True bypasses ArchiveCache and charges 100%
        r3 = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": source_rows, "format": "both", "force_live": True},
            tsa_post_fn=_counting_tsa,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r3["ok"])
        self.assertFalse(r3["archive_cache"]["cache_hit"])
        self.assertEqual(r3["billing"]["paid_micros"], 15000)
        self.assertEqual(tsa_calls[0], 2)

    def test_03_json_only_and_csv_only_formats(self) -> None:
        schema_dag = {
            "parents": {"columns": {"id": "INTEGER PRIMARY KEY", "label": "TEXT"}},
            "children": {
                "columns": {"id": "INTEGER PRIMARY KEY", "parent_id": "INTEGER", "val": "TEXT"},
                "foreign_keys": [{"column": "parent_id", "ref_table": "parents", "ref_column": "id"}],
            },
        }
        rows = {
            "parents": [{"id": 1, "label": "root"}],
            "children": [{"id": 2, "parent_id": 1, "val": "=1+1"}],
        }
        rj = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows, "format": "json"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(rj["ok"])
        self.assertIn("json", rj["exported_artifacts"])
        self.assertNotIn("csv", rj["exported_artifacts"])
        self.assertTrue(rj["zero_loss_verified"])

        rc = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows, "format": "csv"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(rc["ok"])
        self.assertIn("csv", rc["exported_artifacts"])
        self.assertNotIn("json", rc["exported_artifacts"])
        self.assertEqual(rc["formula_triggers_neutralized"], 1)
        self.assertTrue(rc["zero_loss_verified"])
        self.assertEqual(rj["roundtrip_sha256"], rc["roundtrip_sha256"])

    def test_04_tarjan_scc_cycle_detection_fail_closed_zero_charge(self) -> None:
        # 3-table FK cycle: a -> b -> c -> a
        cyclic_schema = {
            "a": {
                "columns": {"id": "INTEGER PRIMARY KEY", "c_id": "INTEGER"},
                "foreign_keys": [{"column": "c_id", "ref_table": "c", "ref_column": "id"}],
            },
            "b": {
                "columns": {"id": "INTEGER PRIMARY KEY", "a_id": "INTEGER"},
                "foreign_keys": [{"column": "a_id", "ref_table": "a", "ref_column": "id"}],
            },
            "c": {
                "columns": {"id": "INTEGER PRIMARY KEY", "b_id": "INTEGER"},
                "foreign_keys": [{"column": "b_id", "ref_table": "b", "ref_column": "id"}],
            },
        }
        res = self.mod.handle(
            {"schema_dag": cyclic_schema, "source_rows": {"a": [], "b": [], "c": []}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "FK_CYCLE_DETECTED")
        self.assertEqual(res["billing"]["paid_micros"], 0)
        self.assertEqual(res["cycle_sccs"], [["a", "b", "c"]])
        self.assertGreaterEqual(len(res["cycle_witness_path"]), 4)

    def test_05_self_fk_strict_reject_vs_hierarchical_tree_mode(self) -> None:
        tree_schema = {
            "categories": {
                "columns": {"id": "INTEGER PRIMARY KEY", "parent_id": "INTEGER", "title": "TEXT"},
                "foreign_keys": [{"column": "parent_id", "ref_table": "categories", "ref_column": "id"}],
            }
        }
        # Child id=1 references parent id=10 (deliberately inverted order!)
        tree_rows = {
            "categories": [
                {"id": 1, "parent_id": 10, "title": "Child"},
                {"id": 10, "parent_id": None, "title": "Root"},
                {"id": 2, "parent_id": 1, "title": "Grandchild"},
            ]
        }
        # Default strict DAG rejects self-cycle fail-closed $0
        r_strict = self.mod.handle(
            {"schema_dag": tree_schema, "source_rows": tree_rows},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_strict["ok"])
        self.assertEqual(r_strict["error"], "FK_SELF_CYCLE_DETECTED")
        self.assertEqual(r_strict["billing"]["paid_micros"], 0)

        # allow_self_fk=True succeeds with row-level topological sort
        r_tree = self.mod.handle(
            {"schema_dag": tree_schema, "source_rows": tree_rows, "allow_self_fk": True},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r_tree["ok"], r_tree)
        self.assertTrue(r_tree["zero_loss_verified"])
        self.assertEqual(r_tree["migrated_rows_count"], 3)

        # Row-level cycle under allow_self_fk=True fails closed $0
        row_cycle = {
            "categories": [
                {"id": 1, "parent_id": 2, "title": "A"},
                {"id": 2, "parent_id": 1, "title": "B"},
            ]
        }
        r_rcyc = self.mod.handle(
            {"schema_dag": tree_schema, "source_rows": row_cycle, "allow_self_fk": True},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_rcyc["ok"])
        self.assertEqual(r_rcyc["error"], "ROW_FK_CYCLE_DETECTED")
        self.assertEqual(r_rcyc["billing"]["paid_micros"], 0)

    def test_06_orphan_fk_schema_and_orphan_data_row_fail_closed_zero(self) -> None:
        # Schema-level orphan FK table
        orphan_schema = {
            "users": {
                "columns": {"id": "INTEGER PRIMARY KEY", "org_id": "INTEGER"},
                "foreign_keys": [{"column": "org_id", "ref_table": "ghost_orgs", "ref_column": "id"}],
            }
        }
        r1 = self.mod.handle(
            {"schema_dag": orphan_schema, "source_rows": {"users": []}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["error"], "ORPHAN_FK_TABLE")
        self.assertEqual(r1["billing"]["paid_micros"], 0)

        # Schema-level orphan FK column
        orphan_col_schema = {
            "orgs": {"columns": {"id": "INTEGER PRIMARY KEY"}},
            "users": {
                "columns": {"id": "INTEGER PRIMARY KEY", "org_id": "INTEGER"},
                "foreign_keys": [{"column": "org_id", "ref_table": "orgs", "ref_column": "missing_pk"}],
            },
        }
        r2 = self.mod.handle(
            {"schema_dag": orphan_col_schema, "source_rows": {"orgs": [], "users": []}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"], "ORPHAN_FK_COLUMN")
        self.assertEqual(r2["billing"]["paid_micros"], 0)

        # Runtime SQLite-WAL orphan child row (org_id=999 does not exist in orgs)
        valid_schema = {
            "orgs": {"columns": {"id": "INTEGER PRIMARY KEY", "name": "TEXT"}},
            "users": {
                "columns": {"id": "INTEGER PRIMARY KEY", "org_id": "INTEGER NOT NULL"},
                "foreign_keys": [{"column": "org_id", "ref_table": "orgs", "ref_column": "id"}],
            },
        }
        r3 = self.mod.handle(
            {
                "schema_dag": valid_schema,
                "source_rows": {
                    "orgs": [{"id": 1, "name": "Acme"}],
                    "users": [{"id": 10, "org_id": 999}],
                },
            },
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["error"], "SQLITE_FK_OR_CONSTRAINT_VIOLATION")
        self.assertEqual(r3["billing"]["paid_micros"], 0)

    def test_07_sql_identifier_and_type_injection_defenses(self) -> None:
        # Table name injection
        r1 = self.mod.handle(
            {"schema_dag": {"users; DROP TABLE orgs--": {"columns": {"id": "INTEGER PRIMARY KEY"}}}, "source_rows": {}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["error"], "INVALID_SQL_IDENTIFIER")
        self.assertEqual(r1["billing"]["paid_micros"], 0)

        # Column name injection
        r2 = self.mod.handle(
            {"schema_dag": {"users": {"columns": {'id" OR 1=1--': "INTEGER"}}}, "source_rows": {}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"], "INVALID_SQL_IDENTIFIER")
        self.assertEqual(r2["billing"]["paid_micros"], 0)

        # Type injection
        r3 = self.mod.handle(
            {"schema_dag": {"users": {"columns": {"id": "INTEGER); DROP TABLE users; --"}}}, "source_rows": {}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["error"], "INVALID_COLUMN_TYPE")
        self.assertEqual(r3["billing"]["paid_micros"], 0)

        # Empty schema
        r4 = self.mod.handle(
            {"schema_dag": {}, "source_rows": {}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r4["ok"])
        self.assertEqual(r4["error"], "EMPTY_OR_INVALID_SCHEMA_DAG")
        self.assertEqual(r4["billing"]["paid_micros"], 0)

    def test_08_shorthand_adjacency_and_composite_fk(self) -> None:
        # Shorthand adjacency list {"tables": {"orgs": [], "projects": ["orgs"]}}
        r_adj = self.mod.handle(
            {
                "schema_dag": {"tables": {"projects": ["orgs"], "orgs": []}},
                "source_rows": {
                    "orgs": [{"id": 1, "title": "Core"}],
                    "projects": [{"id": 9, "org_id": 1, "code": "P-9"}],
                },
            },
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r_adj["ok"], r_adj)
        self.assertEqual(r_adj["topological_order"], ["orgs", "projects"])
        self.assertTrue(r_adj["zero_loss_verified"])

        # Composite PK & Composite FK
        comp_schema = {
            "tenants": {
                "columns": {"region": "TEXT", "tenant_id": "INTEGER", "name": "TEXT"},
                "primary_key": ["region", "tenant_id"],
            },
            "events": {
                "columns": {"id": "INTEGER PRIMARY KEY", "region": "TEXT", "tenant_id": "INTEGER", "msg": "TEXT"},
                "foreign_keys": [
                    {
                        "columns": ["region", "tenant_id"],
                        "ref_table": "tenants",
                        "ref_columns": ["region", "tenant_id"],
                    }
                ],
            },
        }
        r_comp = self.mod.handle(
            {
                "schema_dag": comp_schema,
                "source_rows": {
                    "tenants": [{"region": "us", "tenant_id": 7, "name": "Seven"}],
                    "events": [{"id": 1, "region": "us", "tenant_id": 7, "msg": "ok"}],
                },
            },
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r_comp["ok"], r_comp)
        self.assertEqual(r_comp["topological_order"], ["tenants", "events"])
        self.assertIn('PRIMARY KEY ("region", "tenant_id")', r_comp["pg_ddl_and_copy_sql"]["ddl_statements"][0])
        self.assertTrue(r_comp["zero_loss_verified"])

    def test_09_rfc3161_tampered_digest_and_rejected_status_fail_closed(self) -> None:
        schema_dag = {"t": {"columns": {"id": "INTEGER PRIMARY KEY", "v": "TEXT"}}}
        rows = {"t": [{"id": 1, "v": "hello"}]}

        # Tampered digest in TSR must fail closed ($0)
        r_tamper = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows},
            tsa_post_fn=_make_tsa_stub(self.mod, tamper_digest=True),
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_tamper["ok"])
        self.assertEqual(r_tamper["error"], "RFC3161_TSA_FAILED")
        self.assertEqual(r_tamper["billing"]["paid_micros"], 0)

        # PKIStatus=2 (rejection) must fail closed ($0)
        r_rej = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows},
            tsa_post_fn=_make_tsa_stub(self.mod, pki_status=2),
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_rej["ok"])
        self.assertEqual(r_rej["error"], "RFC3161_TSA_FAILED")
        self.assertEqual(r_rej["billing"]["paid_micros"], 0)

    def test_10_all_formula_trigger_variants_roundtrip_bijection(self) -> None:
        cases = [
            "=SUM(A1:A9)",
            "+1+2",
            "-cmd|'/C calc'!A0",
            "@HYPERLINK(\"https://x.io\")",
            "\tleading_tab",
            "\rleading_cr",
            "   =spaces_then_eq",
            "\u00a0+nbsp_then_plus",
            "\ufeff@bom_then_at",
            "'already_single_quoted",
            "'=already_quoted_formula",
            "normal text, with \"quotes\" and\nnewline",
            "",
            None,
        ]
        schema_dag = {"cells": {"columns": {"id": "INTEGER PRIMARY KEY", "payload": "TEXT"}}}
        rows = {"cells": [{"id": idx + 1, "payload": val} for idx, val in enumerate(cases)]}
        res = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows, "format": "both"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["formula_triggers_neutralized"], 9)
        self.assertTrue(res["zero_loss_verified"])
        decoded = [r["payload"] for r in res["exported_artifacts"]["json"]["cells"]]
        self.assertEqual(decoded, cases)

    def test_11_multi_tsa_failover_and_fail_closed_never_cached(self) -> None:
        schema_dag = {"items": {"columns": {"id": "INTEGER PRIMARY KEY", "name": "TEXT"}}}
        rows = {"items": [{"id": 1, "name": "alpha"}]}

        # First call fails all TSA providers -> must NOT be cached
        def _all_fail(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
            _ = (url, tsq, timeout)
            return 503, b"Service Unavailable"

        r_fail = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows},
            tsa_post_fn=_all_fail,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_fail["ok"])
        self.assertEqual(r_fail["error"], "RFC3161_TSA_FAILED")
        self.assertEqual(r_fail["billing"]["paid_micros"], 0)

        # Second call: 1st provider HTTP 503, 2nd tampered TSR, 3rd (freetsa.org) valid -> PASS!
        call_idx = [0]

        def _failover_third(url: str, tsq: bytes, timeout: float) -> Tuple[int, bytes]:
            idx = call_idx[0]
            call_idx[0] += 1
            if idx == 0:
                return 503, b"down"
            if idx == 1:
                return _make_tsa_stub(self.mod, tamper_digest=True)(url, tsq, timeout)
            return self.tsa_ok(url, tsq, timeout)

        r_ok = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": rows},
            tsa_post_fn=_failover_third,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r_ok["ok"], r_ok)
        self.assertEqual(r_ok["rfc3161_tsr"]["tsa_provider"], "freetsa.org")
        self.assertEqual(len(r_ok["rfc3161_tsr"]["failover_attempts"]), 3)
        self.assertEqual(r_ok["billing"]["paid_micros"], 15000)

    def test_12_bobby_tables_data_injection_safe_and_constraint_failures(self) -> None:
        schema_dag = {
            "orgs": {"columns": {"id": "INTEGER PRIMARY KEY", "name": "TEXT NOT NULL"}},
            "users": {
                "columns": {"id": "INTEGER PRIMARY KEY", "org_id": "INTEGER NOT NULL", "bio": "TEXT"},
                "foreign_keys": [{"column": "org_id", "ref_table": "orgs", "ref_column": "id"}],
            },
        }
        bobby = "Robert'); DROP TABLE orgs; --"
        r_safe = self.mod.handle(
            {
                "schema_dag": schema_dag,
                "source_rows": {
                    "orgs": [{"id": 1, "name": bobby}],
                    "users": [{"id": 1, "org_id": 1, "bio": '"; DELETE FROM users; --'}],
                },
            },
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(r_safe["ok"], r_safe)
        self.assertEqual(r_safe["exported_artifacts"]["json"]["orgs"][0]["name"], bobby)
        self.assertEqual(r_safe["exported_artifacts"]["json"]["users"][0]["bio"], '"; DELETE FROM users; --')
        self.assertTrue(r_safe["zero_loss_verified"])

        # Invalid on_delete injection -> fail closed $0
        bad_action_schema = {
            "orgs": {"columns": {"id": "INTEGER PRIMARY KEY"}},
            "users": {
                "columns": {"id": "INTEGER PRIMARY KEY", "org_id": "INTEGER"},
                "foreign_keys": [
                    {"column": "org_id", "ref_table": "orgs", "ref_column": "id", "on_delete": "CASCADE; DROP TABLE orgs"}
                ],
            },
        }
        r_act = self.mod.handle(
            {"schema_dag": bad_action_schema, "source_rows": {}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_act["ok"])
        self.assertEqual(r_act["error"], "INVALID_FK_ACTION")
        self.assertEqual(r_act["billing"]["paid_micros"], 0)

        # Duplicate PK -> fail closed $0
        r_dup = self.mod.handle(
            {
                "schema_dag": schema_dag,
                "source_rows": {"orgs": [{"id": 1, "name": "A"}, {"id": 1, "name": "B"}], "users": []},
            },
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_dup["ok"])
        self.assertEqual(r_dup["error"], "SQLITE_FK_OR_CONSTRAINT_VIOLATION")
        self.assertEqual(r_dup["billing"]["paid_micros"], 0)

        # Unknown table, unknown column, invalid format, non-dict input -> all fail closed $0
        r_unk_tbl = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": {"evil_tbl": []}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_unk_tbl["ok"])
        self.assertEqual(r_unk_tbl["error"], "UNKNOWN_SOURCE_TABLE")

        r_unk_col = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": {"orgs": [{"id": 1, "name": "A", "ghost": 1}]}},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_unk_col["ok"])
        self.assertEqual(r_unk_col["error"], "UNKNOWN_SOURCE_COLUMN")

        r_fmt = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": {}, "format": "xml"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertFalse(r_fmt["ok"])
        self.assertEqual(r_fmt["error"], "INVALID_EXPORT_FORMAT")

        r_nondict = self.mod.handle(["bad"], tsa_post_fn=self.tsa_ok, cache_db_path=self.cache_db)  # type: ignore[arg-type]
        self.assertFalse(r_nondict["ok"])
        self.assertEqual(r_nondict["error"], "INVALID_INPUT_MUST_BE_JSON_OBJECT")

    def test_13_deterministic_scale_500_rows_and_negative_float_conservation(self) -> None:
        schema_dag = {
            "accounts": {"columns": {"id": "INTEGER PRIMARY KEY", "code": "TEXT UNIQUE", "rate": "REAL"}},
            "entries": {
                "columns": {"id": "INTEGER PRIMARY KEY", "account_id": "INTEGER NOT NULL", "delta": "NUMERIC(14,4)", "note": "TEXT"},
                "foreign_keys": [{"column": "account_id", "ref_table": "accounts", "ref_column": "id"}],
            },
        }
        accounts = [{"id": i, "code": f"ACC-{i:03d}", "rate": (-0.0 if i == 1 else round(i * 0.125, 3))} for i in range(1, 21)]
        entries = [
            {
                "id": j,
                "account_id": (j % 20) + 1,
                "delta": f"{'-' if j % 3 == 0 else ''}{j}.2500",
                "note": f"=ROW({j})" if j % 10 == 0 else f"tx-{j}",
            }
            for j in range(1, 481)
        ]
        res = self.mod.handle(
            {"schema_dag": schema_dag, "source_rows": {"entries": entries, "accounts": accounts}, "format": "both"},
            tsa_post_fn=self.tsa_ok,
            cache_db_path=self.cache_db,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["topological_order"], ["accounts", "entries"])
        self.assertEqual(res["migrated_rows_count"], 500)
        self.assertTrue(res["zero_loss_verified"])
        self.assertTrue(res["conservation_proof"]["numeric_column_exact_sums_conserved"])
        # 48 formula notes (=ROW) + 160 negative NUMERIC strings (-j.2500) = 208 formula triggers neutralized in spreadsheet CSV
        self.assertEqual(res["formula_triggers_neutralized"], 208)


if __name__ == "__main__":
    unittest.main()
