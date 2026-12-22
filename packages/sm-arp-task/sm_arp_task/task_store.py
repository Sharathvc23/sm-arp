"""Atomic receipt storage with task-level conflict detection."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from sm_arp.bounded_json import snapshot
from sm_arp.identity import Signer
from sm_arp.receipts import chain_link
from sm_arp.store import AppendRefused, ReceiptLog

from .task_acceptance import ExchangeResult, issue_decision, payload, verify_exchange


class TaskLog(ReceiptLog):
    def record(self, bundle: dict[str, Any], **options: Any) -> ExchangeResult:
        b = snapshot(bundle, allow_floats=True)
        result = verify_exchange(b, **options)
        if not result.ok or result.state == "untrusted":
            raise AppendRefused("malformed", result.reason)
        with self._write() as c:
            self._record(c, b)
        return result

    def _record(self, c: sqlite3.Connection, b: dict[str, Any]) -> None:
        records = [b["agreement"], *b["deliveries"], *b["decisions"], *b["disputes"]]
        c.execute(
            "CREATE TABLE IF NOT EXISTS task_claims ("
            "claim TEXT PRIMARY KEY, receipt_hash TEXT NOT NULL, "
            "issuer_did TEXT NOT NULL, receipt_id TEXT NOT NULL)"
        )
        for r in records:
            p = payload(r)
            kind = p["kind"]
            if kind == "agreement":
                claim = [kind, p["requester_did"], p["task_id"]]
            elif kind == "delivery":
                claim = [kind, p["agreement"], p["revision"]]
            elif kind == "decision":
                claim = [kind, p["agreement"], p["delivery"]]
            else:
                claim = [kind, chain_link(r)]
            key, h = json.dumps(claim, separators=(",", ":")), chain_link(r)
            held = c.execute(
                "SELECT receipt_hash FROM task_claims WHERE claim = ?", (key,)
            ).fetchone()
            if held is not None and held[0] != h:
                raise AppendRefused("rewrite", "task claim already has a different receipt")
            self._append(c, r)
            c.execute(
                "INSERT OR IGNORE INTO task_claims VALUES (?, ?, ?, ?)",
                (key, h, r["issuer_did"], r["receipt_id"]),
            )

    def decision_for(self, agreement: str, delivery: str) -> dict[str, Any] | None:
        key = json.dumps(["decision", agreement, delivery], separators=(",", ":"))
        with self._conn() as c:
            if not c.execute("SELECT 1 FROM sqlite_master WHERE name = 'task_claims'").fetchone():
                return None
            row = c.execute(
                "SELECT r.receipt_json FROM task_claims t JOIN receipts r "
                "ON r.issuer_did = t.issuer_did AND r.receipt_id = t.receipt_id "
                "WHERE t.claim = ?",
                (key,),
            ).fetchone()
        return json.loads(row[0]) if row is not None else None

    def decide(
        self,
        issuer: Signer,
        bundle: dict[str, Any],
        *,
        delivery: str,
        decision: str,
        results: list[dict[str, Any]],
        accepted_artifacts: list[str],
        verification: dict[str, Any],
        **issuance: Any,
    ) -> dict[str, Any]:
        """Create or return the same decision under one SQLite write transaction."""
        b = snapshot(bundle, allow_floats=True)
        selected = next((r for r in b["deliveries"] if chain_link(r) == delivery), None)
        if selected is None:
            raise ValueError("delivery_not_found")
        agreement = chain_link(b["agreement"])
        if verification.get("expected_agreement") != agreement or (
            verification.get("expected_delivery") != delivery
        ):
            raise ValueError("decision_requires_held_pins")
        candidate = issue_decision(
            issuer,
            b["agreement"],
            selected,
            decision=decision,
            results=results,
            accepted_artifacts=accepted_artifacts,
            **issuance,
        )
        with self._write() as c:
            held = self.decision_for(agreement, delivery)
            if held is not None:
                if payload(held) != payload(candidate) or held["issuer_did"] != issuer.did:
                    raise AppendRefused("rewrite", "decision retry changes the existing claim")
                candidate = held
            for existing in b["decisions"]:
                if payload(existing)["delivery"] == delivery and (
                    chain_link(existing) != chain_link(candidate)
                ):
                    raise AppendRefused("rewrite", "bundle already carries a different decision")
            b["decisions"] = [r for r in b["decisions"] if payload(r)["delivery"] != delivery]
            b["decisions"].append(candidate)
            verdict = verify_exchange(b, **verification)
            if not verdict.ok or verdict.state == "untrusted":
                raise AppendRefused("malformed", verdict.reason)
            self._record(c, b)
        return candidate
