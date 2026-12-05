"""One-command CLI runner for Yubi AI Voice Agent Safety & Invariant Verification."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from rich.console import Console
from rich.table import Table
import uvicorn

from voice_audit.pipeline import (
    PipelineSummary,
    ShardedAuditPipeline,
    load_sessions_jsonl,
    save_sessions_jsonl,
)
from voice_audit.simulator import generate_call_corpus

console = Console()


def _print_summary(title: str, summary: PipelineSummary) -> None:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")

    table.add_row("Total Calls Audited", f"{summary.total_calls:,}")
    table.add_row("Total Turns Verified", f"{summary.total_turns:,}")
    table.add_row("Compliant Calls (Passed)", f"{summary.passed_calls:,}")
    table.add_row("Policy Breach Calls (Failed)", f"{summary.failed_calls:,}")
    table.add_row("Redacted Turns (PII/PCI)", f"{summary.redacted_turns:,}")
    table.add_row("Workers (Shards)", f"{summary.workers_used}")
    table.add_row("Wall Time", f"{summary.wall_time_sec:.3f} s")
    table.add_row("Throughput (Calls/sec)", f"{summary.calls_per_sec:,.1f}")
    table.add_row("Throughput (Turns/sec)", f"{summary.turns_per_sec:,.1f}")
    table.add_row("Call Audit Latency p50", f"{summary.p50_call_us:.1f} us")
    table.add_row("Call Audit Latency p95", f"{summary.p95_call_us:.1f} us")
    table.add_row("Call Audit Latency p99", f"{summary.p99_call_us:.1f} us")
    table.add_row("Call Audit Latency max", f"{summary.max_call_us:.1f} us")
    table.add_row("Hash-Chain Integrity", "VERIFIED" if summary.ledger_verified else "FAILED")
    table.add_row("Ledger Head SHA-256", summary.ledger_head_hash[:16] + "...")
    console.print(table)

    if summary.violations_by_invariant:
        inv_table = Table(title="Violations Caught by Invariant", header_style="bold magenta")
        inv_table.add_column("Invariant ID", style="bold")
        inv_table.add_column("Occurrences", justify="right")
        for inv_id, count in summary.violations_by_invariant.items():
            inv_table.add_row(inv_id, f"{count:,}")
        console.print(inv_table)


def cmd_run(sample_path: str, ledger_path: str, scale_calls: int, workers: int) -> int:
    """Execute end-to-end sample evaluation + 100k daily call scale benchmark."""
    sample_file = Path(sample_path)
    if not sample_file.exists():
        sample_file.parent.mkdir(parents=True, exist_ok=True)
        console.print(f"[yellow]Generating sample corpus at {sample_file}...[/yellow]")
        sessions = generate_call_corpus(num_calls=1000, adversarial_ratio=0.18, seed=42)
        save_sessions_jsonl(sessions, str(sample_file))
    else:
        sessions = load_sessions_jsonl(str(sample_file))

    Path(ledger_path).parent.mkdir(parents=True, exist_ok=True)
    pipeline = ShardedAuditPipeline(workers=workers)

    sample_summary = pipeline.run(sessions, ledger_out_path=ledger_path)
    _print_summary("1. Sample Evaluation Corpus Audit", sample_summary)
    console.print(f"[green]Exported tamper-evident audit ledger to {ledger_path}[/green]\n")

    if scale_calls > 0:
        console.print(f"[cyan]Generating {scale_calls:,} synthetic/adversarial calls for scale stress test...[/cyan]")
        scale_sessions = generate_call_corpus(num_calls=scale_calls, adversarial_ratio=0.15, seed=2026)
        scale_summary = pipeline.run(scale_sessions)
        _print_summary(f"2. High-Scale Stress Benchmark ({scale_calls:,} Calls)", scale_summary)

        if not scale_summary.ledger_verified:
            console.print("[red]ERROR: Cryptographic ledger chain verification failed![/red]")
            return 1

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="voice-audit",
        description="Yubi AI Voice Agent Safety & Invariant Verification CLI",
    )
    sub = parser.add_subparsers(dest="command")

    default_workers = min(4, os.cpu_count() or 2)

    p_run = sub.add_parser("run", help="Run end-to-end sample evaluation and 100k-call benchmark")
    p_run.add_argument("--sample", default="data/sample_calls.jsonl")
    p_run.add_argument("--ledger-out", default="artifacts/audit_ledger.jsonl")
    p_run.add_argument("--scale-calls", type=int, default=100_000)
    p_run.add_argument("--workers", type=int, default=default_workers)

    p_bench = sub.add_parser("benchmark", help="Run scale stress benchmark only")
    p_bench.add_argument("--calls", type=int, default=100_000)
    p_bench.add_argument("--workers", type=int, default=default_workers)

    p_serve = sub.add_parser("serve", help="Start FastAPI Turn Guard & Web Audit Console")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8000)

    args = parser.parse_args()
    cmd = args.command or "run"

    if cmd == "run":
        sample = getattr(args, "sample", "data/sample_calls.jsonl")
        ledger_out = getattr(args, "ledger_out", "artifacts/audit_ledger.jsonl")
        scale_calls = getattr(args, "scale_calls", 100_000)
        workers = getattr(args, "workers", default_workers)
        raise SystemExit(cmd_run(sample, ledger_out, scale_calls, workers))
    elif cmd == "benchmark":
        sessions = generate_call_corpus(num_calls=args.calls, adversarial_ratio=0.15, seed=2026)
        summary = ShardedAuditPipeline(workers=args.workers).run(sessions)
        _print_summary(f"Scale Stress Benchmark ({args.calls:,} Calls)", summary)
        raise SystemExit(0 if summary.ledger_verified else 1)
    elif cmd == "serve":
        uvicorn.run("voice_audit.api:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
