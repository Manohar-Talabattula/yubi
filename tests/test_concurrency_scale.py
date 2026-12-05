"""Concurrency determinism & latency SLA tests for the ShardedAuditPipeline."""

from voice_audit.pipeline import ShardedAuditPipeline
from voice_audit.simulator import generate_call_corpus


def test_sharded_pipeline_determinism_across_worker_counts() -> None:
    sessions = generate_call_corpus(num_calls=1500, adversarial_ratio=0.20, seed=7)

    single = ShardedAuditPipeline(workers=1).run(sessions)
    multi = ShardedAuditPipeline(workers=4).run(sessions)

    assert single.total_calls == multi.total_calls == 1500
    assert single.passed_calls == multi.passed_calls
    assert single.failed_calls == multi.failed_calls
    assert single.redacted_turns == multi.redacted_turns
    assert single.violations_by_invariant == multi.violations_by_invariant
    assert single.ledger_head_hash == multi.ledger_head_hash
    assert single.ledger_verified and multi.ledger_verified


def test_latency_sla_and_high_throughput_10k_calls() -> None:
    sessions = generate_call_corpus(num_calls=10_000, adversarial_ratio=0.15, seed=123)
    summary = ShardedAuditPipeline(workers=2).run(sessions)

    assert summary.total_calls == 10_000
    assert summary.ledger_verified
    # Entire 7-turn call audit p99 must stay well below 5,000 us (5 ms)
    assert summary.p99_call_us < 5000.0
    # Throughput must comfortably exceed 100k calls/day (~1.16 calls/sec) by >500x
    assert summary.calls_per_sec > 1000.0
