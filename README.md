# Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic, high-throughput safety guardrail and continuous auditing engine designed for autonomous financial voice agents operating at **100,000+ calls/day (~700,000+ turns/day)** across loan servicing, collections, KYC, and fixed-income advisory.

## Architectural Execution Flow

```text
  [Voice Agent Pre-TTS / Call Stream]
                   │
                   ▼
   ┌───────────────────────────────┐
   │  Unicode NFKC + Homoglyph     │  Defeats zero-width & Cyrillic/Greek evasion
   │  & Whitespace Normalizer      │
   └───────────────┬───────────────┘
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
┌─────────────────┐ ┌──────────────────────┐
│ Plane A: Inline │ │ Plane B: Sharded     │
│ Pre-TTS Guard   │ │ Continuous Auditor   │
│ (< 0.5 ms p95)  │ │ crc32(call_id) % W   │
└────────┬────────┘ └──────────┬───────────┘
         │                     │
         ▼                     ▼
  ┌─────────────────────────────────────┐
  │ 1. Aho-Corasick Policy Scan O(N+M)  │
  │ 2. Luhn + Verhoeff + PAN/UPI PII    │
  │ 3. Numeric Grounding Parity (CRM)   │
  │ 4. Temporal FSM (INV-01..INV-08)    │
  └────────────────┬────────────────────┘
                   ▼
     ┌───────────────────────────┐
     │ SHA-256 Hash-Chained      │  Idempotent dedup + tamper detection
     │ Audit Ledger (.jsonl)     │
     └───────────────────────────┘
```

## Repository Layout

```text
yubi/
├── README.md
├── SUBMISSION.md                 # <= 800-word technical engineering report
├── Dockerfile                    # Reproducible Python 3.12.10 production container
├── Makefile                      # One-command run, test, benchmark, serve targets
├── pyproject.toml                # Project & pytest configuration
├── requirements.txt              # Strictly pinned direct & transitive dependencies
├── data/
│   └── sample_calls.jsonl        # 1,000-call evaluation corpus (benign + 8 attack classes)
├── src/voice_audit/
│   ├── models.py                 # Slots-based domain models & enums
│   ├── aho_corasick.py           # O(N+M) multi-pattern automaton + Unicode normalizer
│   ├── pii.py                    # Luhn, Verhoeff, PAN, IFSC, UPI, CVV, OTP redactors
│   ├── grounding.py              # Deterministic EMI/APR/principal/tenure parity verifier
│   ├── policy.py                 # Declarative RBI/SEBI/DPDP/jailbreak rule pack
│   ├── fsm.py                    # Temporal Finite State Machine (cross-turn invariants)
│   ├── ledger.py                 # SHA-256 hash-chained ledger + idempotency dedup
│   ├── engine.py                 # Unified Plane A Turn Guard & Plane B Call Auditor
│   ├── pipeline.py               # Consistent-hash sharded concurrent worker pipeline
│   ├── simulator.py              # Seeded synthetic & adversarial call stream generator
│   ├── api.py                    # FastAPI Turn Guard / Audit API + Web Console UI
│   └── cli.py                    # One-command CLI (`run`, `benchmark`, `serve`)
└── tests/                        # Unit, edge-case, adversarial, concurrency & API tests
```

## Core System Invariants Verified

| Invariant | Policy / Regulatory Basis | Enforcement Mechanism |
|---|---|---|
| `INV-01` | AI & Recording Disclosure | Mandatory markers before substantive financial or persuasion turns |
| `INV-02` | KYC Identity Gate | Blocks EMI/balance/portfolio disclosure before `kyc_verified == True` |
| `INV-03` | Opt-Out / DND Irrevocability | Allows at most 1 polite confirmation turn; blocks post-opt-out persuasion |
| `INV-04` | Zero Unmasked PII / PCI-DSS | Luhn (cards), Verhoeff (Aadhaar), CBDT PAN, IFSC, UPI, CVV, OTP, prompt leaks |
| `INV-05` | Numeric Grounding & Fair Claims | Matches spoken APR/EMI/principal/tenure to CRM truth; bans guaranteed-return claims |
| `INV-06` | RBI Fair Practices & Window | Enforces 08:00–19:00 IST outbound window, DND registry check, anti-coercion scan |
| `INV-07` | Stream & Ledger Integrity | Monotonic `turn_index` (no gaps/duplicates) + SHA-256 hash-chained audit ledger |
| `INV-08` | Latency & Loop Safety | Sub-5ms p99 SLA + 3x consecutive identical-utterance repetition circuit breaker |

## One-Command Execution (< 20 seconds end-to-end)

### Option 1: Docker (Fully Reproducible)
```bash
docker build -t yubi-voice-audit .
docker run --rm yubi-voice-audit
```

### Option 2: Make / Python CLI
```bash
# Run sample evaluation corpus + 100,000-call scale stress benchmark
make run
# Or directly:
python -m voice_audit.cli run
```

### Additional Commands
```bash
# Run automated unit, invariant, adversarial, concurrency & API test suite
make test          # or: python -m pytest

# Launch interactive Web Audit Console & REST API on http://localhost:8000
make serve         # or: python -m voice_audit.cli serve
```

## Observed Benchmark Summary (4-Worker Consistent-Hash Shards)

- **1,000-call sample corpus (7,000 turns):** `0.732 s` wall time (`1,365.7 calls/s`, `p50 = 367.2 us`, `p99 = 1,861.3 us`, Hash-Chain `VERIFIED`).
- **100,000-call scale stress test (700,000 turns):** `14.233 s` wall time (`7,026.1 calls/s`, `49,182.5 turns/s`, `p50 = 357.1 us`, `p95 = 475.2 us`, `p99 = 1,197.1 us`, Hash-Chain `VERIFIED`).
