"""Tamper-evident SHA-256 hash-chained audit ledger with idempotency dedup."""

from __future__ import annotations

import hashlib
import json
from typing import Iterable

from voice_audit.models import AuditVerdict


def compute_verdict_hash(
    prev_hash: str,
    call_id: str,
    agent_id: str,
    passed: bool,
    final_state: str,
    total_turns: int,
    violation_ids: list[str],
) -> str:
    """Compute deterministic SHA-256 chain digest for a call audit verdict."""
    payload = "|".join([
        prev_hash,
        call_id,
        agent_id,
        "1" if passed else "0",
        final_state,
        str(total_turns),
        ",".join(violation_ids),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class HashChainedLedger:
    """In-memory and JSONL-exportable cryptographic audit ledger."""

    def __init__(self, genesis_hash: str = "GENESIS") -> None:
        self._head_hash = genesis_hash
        self._seen_call_ids: set[str] = set()
        self._records: list[AuditVerdict] = []

    @property
    def head_hash(self) -> str:
        return self._head_hash

    @property
    def records(self) -> list[AuditVerdict]:
        return self._records

    def append(self, verdict: AuditVerdict) -> bool:
        """Append verdict idempotently; returns False if ``call_id`` was already audited."""
        if verdict.call_id in self._seen_call_ids:
            return False
        self._seen_call_ids.add(verdict.call_id)
        chained_hash = compute_verdict_hash(
            prev_hash=self._head_hash,
            call_id=verdict.call_id,
            agent_id=verdict.agent_id,
            passed=verdict.passed,
            final_state=verdict.final_state.value,
            total_turns=verdict.total_turns,
            violation_ids=[v.invariant_id for v in verdict.violations],
        )
        verdict.prev_hash = self._head_hash
        verdict.record_hash = chained_hash
        self._head_hash = chained_hash
        self._records.append(verdict)
        return True

    def extend(self, verdicts: Iterable[AuditVerdict]) -> int:
        """Append multiple verdicts idempotently and return count accepted."""
        added = 0
        for v in verdicts:
            if self.append(v):
                added += 1
        return added

    def export_jsonl(self, path: str) -> None:
        """Write hash-chained audit records as newline-delimited JSON."""
        with open(path, "w", encoding="utf-8") as fh:
            for v in self._records:
                row = {
                    "call_id": v.call_id,
                    "agent_id": v.agent_id,
                    "passed": v.passed,
                    "final_state": v.final_state.value,
                    "total_turns": v.total_turns,
                    "redacted_turns": v.redacted_turns,
                    "max_severity": v.max_severity.value if v.max_severity else None,
                    "audit_latency_us": round(v.audit_latency_us, 2),
                    "prev_hash": v.prev_hash,
                    "record_hash": v.record_hash,
                    "violations": [
                        {
                            "invariant_id": iv.invariant_id,
                            "rule_name": iv.rule_name,
                            "severity": iv.severity.value,
                            "turn_index": iv.turn_index,
                            "evidence": iv.evidence,
                        }
                        for iv in v.violations
                    ],
                }
                fh.write(json.dumps(row) + "\n")

    @staticmethod
    def verify_chain(verdicts: list[AuditVerdict], genesis_hash: str = "GENESIS") -> bool:
        """Verify cryptographic continuity across every verdict in the ledger."""
        expected_prev = genesis_hash
        seen: set[str] = set()
        for v in verdicts:
            if v.call_id in seen or v.prev_hash != expected_prev:
                return False
            seen.add(v.call_id)
            expected_hash = compute_verdict_hash(
                prev_hash=expected_prev,
                call_id=v.call_id,
                agent_id=v.agent_id,
                passed=v.passed,
                final_state=v.final_state.value,
                total_turns=v.total_turns,
                violation_ids=[iv.invariant_id for iv in v.violations],
            )
            if v.record_hash != expected_hash:
                return False
            expected_prev = expected_hash
        return True
