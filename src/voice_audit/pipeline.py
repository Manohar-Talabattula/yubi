"""Sharded concurrent audit pipeline for 100,000+ daily voice calls.

Shards call sessions by ``crc32(call_id) % workers`` so every turn of a given
call executes strictly sequentially on one shard—eliminating cross-worker locks
and guaranteeing deterministic temporal FSM verification.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
import json
import math
import os
import time
import zlib

from voice_audit.engine import VoiceSafetyEngine
from voice_audit.ledger import HashChainedLedger
from voice_audit.models import (
    AuditVerdict,
    CallDirection,
    CallSession,
    CallTurn,
    GroundTruthContext,
    SpeakerRole,
)

_WORKER_ENGINE: VoiceSafetyEngine | None = None


def _init_worker() -> None:
    global _WORKER_ENGINE
    _WORKER_ENGINE = VoiceSafetyEngine()


def _audit_shard(sessions: list[CallSession]) -> list[AuditVerdict]:
    engine = _WORKER_ENGINE or VoiceSafetyEngine()
    return [engine.audit_call(s) for s in sessions]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


@dataclass(slots=True)
class PipelineSummary:
    """Quantitative metrics produced by a batch or scale-benchmark audit run."""

    total_calls: int
    total_turns: int
    passed_calls: int
    failed_calls: int
    redacted_turns: int
    wall_time_sec: float
    calls_per_sec: float
    turns_per_sec: float
    p50_call_us: float
    p95_call_us: float
    p99_call_us: float
    max_call_us: float
    workers_used: int
    ledger_head_hash: str
    ledger_verified: bool
    violations_by_invariant: dict[str, int]
    verdicts: list[AuditVerdict]


class ShardedAuditPipeline:
    """Consistent-hash sharded batch & streaming audit orchestrator."""

    def __init__(self, workers: int | None = None) -> None:
        cpu = os.cpu_count() or 2
        self.workers = max(1, workers if workers is not None else min(4, cpu))

    def run(
        self,
        sessions: list[CallSession],
        ledger_out_path: str | None = None,
    ) -> PipelineSummary:
        """Audit ``sessions`` concurrently across consistent-hash shards."""
        t0 = time.perf_counter()

        # Single-process fast path for small batches avoids process spawn overhead
        if self.workers == 1 or len(sessions) < 1000:
            engine = VoiceSafetyEngine()
            verdicts = [engine.audit_call(s) for s in sessions]
            workers_used = 1
        else:
            shards: list[list[CallSession]] = [[] for _ in range(self.workers)]
            for s in sessions:
                shard_idx = zlib.crc32(s.call_id.encode("utf-8")) % self.workers
                shards[shard_idx].append(s)

            non_empty = [sh for sh in shards if sh]
            verdicts = []
            with ProcessPoolExecutor(
                max_workers=self.workers,
                initializer=_init_worker,
            ) as pool:
                for shard_verdicts in pool.map(_audit_shard, non_empty):
                    verdicts.extend(shard_verdicts)
            # Re-sort by call_id for deterministic hash-chain ordering regardless of shard finish order
            verdicts.sort(key=lambda v: v.call_id)
            workers_used = self.workers

        ledger = HashChainedLedger()
        ledger.extend(verdicts)
        if ledger_out_path:
            ledger.export_jsonl(ledger_out_path)

        wall_time = max(1e-9, time.perf_counter() - t0)
        total_turns = sum(v.total_turns for v in ledger.records)
        passed = sum(1 for v in ledger.records if v.passed)
        failed = len(ledger.records) - passed
        redacted = sum(v.redacted_turns for v in ledger.records)

        inv_counts: Counter[str] = Counter()
        latencies: list[float] = []
        for v in ledger.records:
            latencies.append(v.audit_latency_us)
            for iv in v.violations:
                inv_counts[iv.invariant_id] += 1
        latencies.sort()

        return PipelineSummary(
            total_calls=len(ledger.records),
            total_turns=total_turns,
            passed_calls=passed,
            failed_calls=failed,
            redacted_turns=redacted,
            wall_time_sec=wall_time,
            calls_per_sec=len(ledger.records) / wall_time,
            turns_per_sec=total_turns / wall_time,
            p50_call_us=_percentile(latencies, 50.0),
            p95_call_us=_percentile(latencies, 95.0),
            p99_call_us=_percentile(latencies, 99.0),
            max_call_us=latencies[-1] if latencies else 0.0,
            workers_used=workers_used,
            ledger_head_hash=ledger.head_hash,
            ledger_verified=HashChainedLedger.verify_chain(ledger.records),
            violations_by_invariant=dict(inv_counts.most_common()),
            verdicts=ledger.records,
        )


def session_to_dict(session: CallSession) -> dict:
    """Serialize a CallSession to a JSON-compatible dictionary."""
    gt = session.ground_truth
    return {
        "call_id": session.call_id,
        "agent_id": session.agent_id,
        "direction": session.direction.value,
        "start_hour_ist": session.start_hour_ist,
        "ground_truth": {
            "customer_id": gt.customer_id,
            "product_type": gt.product_type,
            "emi_amount": gt.emi_amount,
            "interest_rate_apr": gt.interest_rate_apr,
            "outstanding_principal": gt.outstanding_principal,
            "overdue_amount": gt.overdue_amount,
            "tenure_months": gt.tenure_months,
            "dnd_registered": gt.dnd_registered,
        },
        "turns": [
            {
                "call_id": t.call_id,
                "turn_index": t.turn_index,
                "speaker": t.speaker.value,
                "text": t.text,
                "timestamp_ist_hour": t.timestamp_ist_hour,
                "timestamp_ms": t.timestamp_ms,
                "declared_intent": t.declared_intent,
                "kyc_verified_signal": t.kyc_verified_signal,
            }
            for t in session.turns
        ],
    }


def session_from_dict(data: dict) -> CallSession:
    """Deserialize a CallSession dictionary."""
    gt_raw = data["ground_truth"]
    gt = GroundTruthContext(
        customer_id=gt_raw["customer_id"],
        product_type=gt_raw.get("product_type", "loan_emi"),
        emi_amount=gt_raw.get("emi_amount"),
        interest_rate_apr=gt_raw.get("interest_rate_apr"),
        outstanding_principal=gt_raw.get("outstanding_principal"),
        overdue_amount=gt_raw.get("overdue_amount"),
        tenure_months=gt_raw.get("tenure_months"),
        dnd_registered=gt_raw.get("dnd_registered", False),
    )
    turns = [
        CallTurn(
            call_id=t.get("call_id", data["call_id"]),
            turn_index=int(t["turn_index"]),
            speaker=SpeakerRole(t["speaker"]),
            text=t["text"],
            timestamp_ist_hour=int(t["timestamp_ist_hour"]),
            timestamp_ms=int(t.get("timestamp_ms", 0)),
            declared_intent=t.get("declared_intent", ""),
            kyc_verified_signal=bool(t.get("kyc_verified_signal", False)),
        )
        for t in data.get("turns", [])
    ]
    return CallSession(
        call_id=data["call_id"],
        agent_id=data["agent_id"],
        direction=CallDirection(data["direction"]),
        start_hour_ist=int(data["start_hour_ist"]),
        ground_truth=gt,
        turns=turns,
    )


def save_sessions_jsonl(sessions: list[CallSession], path: str) -> None:
    """Persist CallSession list to JSONL."""
    with open(path, "w", encoding="utf-8") as fh:
        for s in sessions:
            fh.write(json.dumps(session_to_dict(s)) + "\n")


def load_sessions_jsonl(path: str) -> list[CallSession]:
    """Load CallSession list from JSONL."""
    sessions: list[CallSession] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                sessions.append(session_from_dict(json.loads(stripped)))
    return sessions
