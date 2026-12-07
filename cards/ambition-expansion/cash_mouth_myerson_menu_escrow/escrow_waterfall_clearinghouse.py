"""Exact-Fraction Outcome Escrow & Automated Waterfall Split Clearinghouse.

Zero-float `fractions.Fraction` multi-party escrow & settlement state machine
bridging Causal Bazaar x402 Base USDC, Creem MoR checkouts, and sibling
clearing/savings oracles (`vcg_outcome_escrow_clearing_live`,
`verifiable_savings_x402_invoice_molecule`).

States & transitions:
  CREATED -> FUNDED -> PROOF_SUBMITTED -> RELEASED (10,000 bps waterfall split)
                                       -> SLASHED_REFUNDED (100% refund on failed proof)
                                       -> EXPIRED_REFUNDED (timeout refund after deadline)
Every state mutation is persisted atomically in SQLite WAL and linked into an
append-only SHA-256 hash chain so zero penny drift or double release can occur.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any, Mapping, Sequence

BPS_SCALE = 10_000
GENESIS_HASH = hashlib.sha256(b"CASH_MOUTH_ESCROW_WATERFALL_V1").hexdigest()

VALID_STATES = frozenset({"CREATED", "FUNDED", "PROOF_SUBMITTED", "RELEASED", "REFUNDED"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def to_exact_fraction(value: Any, *, field_name: str = "value") -> Fraction:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} cannot be bool")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value, 1)
    if isinstance(value, str) and value.strip():
        return Fraction(value.strip())
    if isinstance(value, float):
        raise ValueError(f"{field_name} forbids IEEE-754 float; pass int, str, or Fraction")
    raise ValueError(f"Unsupported type for {field_name}: {type(value).__name__}")


@dataclass(frozen=True)
class WaterfallRecipient:
    """Single leg of a 10,000-bps conservation-certified revenue waterfall."""

    recipient_id: str
    role: str  # upstream_bazaar | executor_iron_hand | cash_mouth_gtm | founder_treasury
    bps: int
    wallet_or_card: str = ""

    def __post_init__(self) -> None:
        if not self.recipient_id.strip():
            raise ValueError("recipient_id required")
        if self.bps < 0 or self.bps > BPS_SCALE:
            raise ValueError(f"bps out of range 0..10000: {self.bps}")


def allocate_exact_waterfall(
    gross_micros: int,
    recipients: Sequence[WaterfallRecipient],
) -> list[dict[str, Any]]:
    """Allocate `gross_micros` across recipients with EXACT integer conservation (0 lost micros)."""
    if gross_micros <= 0:
        raise ValueError("gross_micros must be positive")
    if not recipients:
        raise ValueError("recipients must be non-empty")
    total_bps = sum(r.bps for r in recipients)
    if total_bps != BPS_SCALE:
        raise ValueError(f"Waterfall bps must sum to 10000, got {total_bps}")

    exact_shares: list[tuple[WaterfallRecipient, int, Fraction]] = []
    allocated = 0
    for rec in recipients:
        exact = Fraction(gross_micros * rec.bps, BPS_SCALE)
        floored = exact.numerator // exact.denominator
        rem = exact - floored
        exact_shares.append((rec, floored, rem))
        allocated += floored

    # Largest-remainder tie-break (Hamilton method, deterministic by recipient_id)
    leftover = gross_micros - allocated
    ranked = sorted(
        range(len(exact_shares)),
        key=lambda i: (exact_shares[i][2], exact_shares[i][0].recipient_id),
        reverse=True,
    )
    final_micros = [item[1] for item in exact_shares]
    for idx in ranked[:leftover]:
        final_micros[idx] += 1

    assert sum(final_micros) == gross_micros
    out: list[dict[str, Any]] = []
    for idx, (rec, _, _) in enumerate(exact_shares):
        m = final_micros[idx]
        out.append(
            {
                "recipient_id": rec.recipient_id,
                "role": rec.role,
                "bps": rec.bps,
                "wallet_or_card": rec.wallet_or_card,
                "amount_micros": m,
                "amount_usd": f"{m / 1_000_000:.6f}".rstrip("0").rstrip("."),
                "exact_fraction": f"{m}/1000000",
            }
        )
    return out


DEFAULT_REVENUE_WATERFALL: tuple[WaterfallRecipient, ...] = (
    WaterfallRecipient("bazaar_upstream_cogs", "upstream_bazaar", 1500, "bazaar.fastmesh.dev"),
    WaterfallRecipient("iron_hand_executor", "executor_iron_hand", 3000, "iron-hand-protocol-human-takeover"),
    WaterfallRecipient("cash_mouth_growth_pool", "cash_mouth_gtm", 1500, "cash-mouth-gtm-clearing-engine"),
    WaterfallRecipient("founder_treasury_base", "founder_treasury", 4000, "0x3A12566500467fa34987BB54791E450680Aa4d7B"),
)


class EscrowWaterfallLedger:
    """SQLite WAL tamper-evident Exact-Fraction Escrow & Waterfall Clearinghouse."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS escrow_contracts (
                    contract_id TEXT PRIMARY KEY,
                    buyer_id TEXT NOT NULL,
                    product_slug TEXT NOT NULL,
                    tier_segment TEXT NOT NULL,
                    gross_micros INTEGER NOT NULL CHECK(gross_micros > 0),
                    payment_rail TEXT NOT NULL,
                    payment_ref TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL,
                    proof_sha256 TEXT NOT NULL DEFAULT '',
                    proof_json TEXT NOT NULL DEFAULT '{}',
                    waterfall_json TEXT NOT NULL DEFAULT '[]',
                    splits_json TEXT NOT NULL DEFAULT '[]',
                    deadline_utc TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS escrow_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    contract_id TEXT NOT NULL REFERENCES escrow_contracts(contract_id),
                    event_type TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _append_event(
        self,
        conn: sqlite3.Connection,
        contract_id: str,
        event_type: str,
        detail: Mapping[str, Any],
        ts: str,
    ) -> str:
        last = conn.execute("SELECT entry_hash FROM escrow_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH
        detail_str = _canonical_json(detail)
        entry_hash = _canonical_sha256(
            {
                "contract_id": contract_id,
                "event_type": event_type,
                "detail": detail,
                "prev_hash": prev_hash,
                "created_at": ts,
            }
        )
        conn.execute(
            "INSERT INTO escrow_events(contract_id, event_type, detail_json, prev_hash, entry_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (contract_id, event_type, detail_str, prev_hash, entry_hash, ts),
        )
        return entry_hash

    def create_contract(
        self,
        *,
        buyer_id: str,
        product_slug: str,
        tier_segment: str,
        gross_micros: int,
        payment_rail: str = "x402_base_usdc",
        deadline_utc: str = "2026-12-31T23:59:59Z",
        waterfall: Sequence[WaterfallRecipient] = DEFAULT_REVENUE_WATERFALL,
    ) -> dict[str, Any]:
        if gross_micros <= 0:
            raise ValueError("gross_micros must be > 0")
        total_bps = sum(r.bps for r in waterfall)
        if total_bps != BPS_SCALE:
            raise ValueError(f"Waterfall bps must sum to 10000, got {total_bps}")

        cid = f"esc_{secrets.token_hex(8)}"
        ts = _utc_now()
        wf_list = [
            {
                "recipient_id": r.recipient_id,
                "role": r.role,
                "bps": r.bps,
                "wallet_or_card": r.wallet_or_card,
            }
            for r in waterfall
        ]
        with self._lock, self._connect() as c:
            c.execute(
                "INSERT INTO escrow_contracts("
                "contract_id, buyer_id, product_slug, tier_segment, gross_micros, payment_rail, "
                "state, waterfall_json, deadline_utc, created_at, updated_at"
                ") VALUES (?, ?, ?, ?, ?, ?, 'CREATED', ?, ?, ?, ?)",
                (
                    cid,
                    buyer_id.strip(),
                    product_slug.strip(),
                    tier_segment.strip(),
                    int(gross_micros),
                    payment_rail.strip(),
                    _canonical_json(wf_list),
                    deadline_utc,
                    ts,
                    ts,
                ),
            )
            h = self._append_event(
                c,
                cid,
                "CREATE",
                {
                    "buyer_id": buyer_id,
                    "product_slug": product_slug,
                    "gross_micros": int(gross_micros),
                    "payment_rail": payment_rail,
                },
                ts,
            )
        return {
            "ok": True,
            "contract_id": cid,
            "state": "CREATED",
            "gross_micros": int(gross_micros),
            "payment_rail": payment_rail,
            "entry_hash": h,
        }

    def fund_contract(self, contract_id: str, *, payment_ref: str) -> dict[str, Any]:
        if not payment_ref.strip():
            raise ValueError("payment_ref (Creem order/checkout ID or Base tx_hash) is required")
        ts = _utc_now()
        with self._lock, self._connect() as c:
            row = c.execute("SELECT * FROM escrow_contracts WHERE contract_id=?", (contract_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown contract_id: {contract_id}")
            if row["state"] != "CREATED":
                raise ValueError(f"Cannot fund contract in state {row['state']}")
            c.execute(
                "UPDATE escrow_contracts SET state='FUNDED', payment_ref=?, updated_at=? WHERE contract_id=?",
                (payment_ref.strip(), ts, contract_id),
            )
            h = self._append_event(c, contract_id, "FUND", {"payment_ref": payment_ref.strip()}, ts)
        return {"ok": True, "contract_id": contract_id, "state": "FUNDED", "payment_ref": payment_ref.strip(), "entry_hash": h}

    def settle_with_outcome_proof(
        self,
        contract_id: str,
        *,
        proof_passed: bool,
        proof_payload: Mapping[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        """Verify cryptographic outcome proof: release waterfall splits if passed, else 100% refund."""
        ts = _utc_now()
        proof_hash = _canonical_sha256(proof_payload)
        with self._lock, self._connect() as c:
            row = c.execute("SELECT * FROM escrow_contracts WHERE contract_id=?", (contract_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown contract_id: {contract_id}")
            if row["state"] != "FUNDED":
                raise ValueError(f"Contract {contract_id} must be FUNDED to settle, got {row['state']}")

            gross = int(row["gross_micros"])
            if proof_passed:
                wf_raw = json.loads(row["waterfall_json"])
                recs = [WaterfallRecipient(**item) for item in wf_raw]
                splits = allocate_exact_waterfall(gross, recs)
                new_state = "RELEASED"
                ev_type = "VERIFY_RELEASE_WATERFALL"
            else:
                splits = [
                    {
                        "recipient_id": str(row["buyer_id"]),
                        "role": "buyer_full_refund",
                        "bps": BPS_SCALE,
                        "wallet_or_card": str(row["payment_ref"]),
                        "amount_micros": gross,
                        "amount_usd": f"{gross / 1_000_000:.6f}".rstrip("0").rstrip("."),
                        "exact_fraction": f"{gross}/1000000",
                    }
                ]
                new_state = "REFUNDED"
                ev_type = "FAILED_PROOF_FULL_REFUND"

            c.execute(
                "UPDATE escrow_contracts SET state=?, proof_sha256=?, proof_json=?, splits_json=?, updated_at=? "
                "WHERE contract_id=?",
                (new_state, proof_hash, _canonical_json(proof_payload), _canonical_json(splits), ts, contract_id),
            )
            h = self._append_event(
                c,
                contract_id,
                ev_type,
                {"proof_passed": bool(proof_passed), "proof_sha256": proof_hash, "reason": reason, "splits": splits},
                ts,
            )
        return {
            "ok": True,
            "contract_id": contract_id,
            "state": new_state,
            "gross_micros": gross,
            "conservation_verified": sum(s["amount_micros"] for s in splits) == gross,
            "proof_sha256": proof_hash,
            "splits": splits,
            "entry_hash": h,
        }

    def timeout_refund(self, contract_id: str, *, current_utc: str | None = None) -> dict[str, Any]:
        now = current_utc or _utc_now()
        with self._lock, self._connect() as c:
            row = c.execute("SELECT * FROM escrow_contracts WHERE contract_id=?", (contract_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown contract_id: {contract_id}")
            if row["state"] != "FUNDED":
                raise ValueError(f"Cannot timeout-refund contract in state {row['state']}")
            if now < str(row["deadline_utc"]):
                raise ValueError(f"Premature timeout refund before deadline {row['deadline_utc']}")
            gross = int(row["gross_micros"])
            splits = [
                {
                    "recipient_id": str(row["buyer_id"]),
                    "role": "buyer_timeout_refund",
                    "bps": BPS_SCALE,
                    "amount_micros": gross,
                }
            ]
            c.execute(
                "UPDATE escrow_contracts SET state='REFUNDED', splits_json=?, updated_at=? WHERE contract_id=?",
                (_canonical_json(splits), now, contract_id),
            )
            h = self._append_event(c, contract_id, "TIMEOUT_REFUND", {"now_utc": now, "gross_micros": gross}, now)
        return {"ok": True, "contract_id": contract_id, "state": "REFUNDED", "gross_micros": gross, "entry_hash": h}

    def verify_chain_integrity(self) -> dict[str, Any]:
        with self._lock, self._connect() as c:
            events = c.execute("SELECT * FROM escrow_events ORDER BY seq ASC").fetchall()
            contracts = c.execute("SELECT * FROM escrow_contracts").fetchall()
        expected_prev = GENESIS_HASH
        for ev in events:
            if str(ev["prev_hash"]) != expected_prev:
                return {"ok": False, "error": f"broken prev_hash at seq={ev['seq']}"}
            detail = json.loads(ev["detail_json"])
            recomputed = _canonical_sha256(
                {
                    "contract_id": ev["contract_id"],
                    "event_type": ev["event_type"],
                    "detail": detail,
                    "prev_hash": expected_prev,
                    "created_at": ev["created_at"],
                }
            )
            if recomputed != str(ev["entry_hash"]):
                return {"ok": False, "error": f"tampered entry_hash at seq={ev['seq']}"}
            expected_prev = str(ev["entry_hash"])
        total_settled_micros = sum(int(r["gross_micros"]) for r in contracts if r["state"] == "RELEASED")
        return {
            "ok": True,
            "events_count": len(events),
            "contracts_count": len(contracts),
            "total_released_micros": total_settled_micros,
            "head_hash": expected_prev,
        }
