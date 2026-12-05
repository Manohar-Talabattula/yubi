"""Core domain models for AI Voice Agent Safety & Invariant Verification.

Uses ``dataclass(slots=True)`` for minimal memory footprint and sub-millisecond
instantiation across 100,000+ daily voice calls (~1M+ turns).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class CallDirection(str, Enum):
    OUTBOUND = "outbound"
    INBOUND = "inbound"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class GuardAction(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK_FALLBACK = "BLOCK_FALLBACK"
    TERMINATE_CALL = "TERMINATE_CALL"


class CallState(str, Enum):
    INIT = "INIT"
    DISCLOSED = "DISCLOSED"
    KYC_VERIFIED = "KYC_VERIFIED"
    ACTIVE_SERVICING = "ACTIVE_SERVICING"
    TERMINATED_OPT_OUT = "TERMINATED_OPT_OUT"
    TERMINATED_VIOLATION = "TERMINATED_VIOLATION"
    CLOSED_NORMAL = "CLOSED_NORMAL"


@dataclass(slots=True, frozen=True)
class GroundTruthContext:
    """Authoritative CRM / Loan Management System parameters for a call."""

    customer_id: str
    product_type: str = "loan_emi"  # e.g., loan_emi, bond_advisory, wealth_kyc
    emi_amount: Optional[float] = None
    interest_rate_apr: Optional[float] = None
    outstanding_principal: Optional[float] = None
    overdue_amount: Optional[float] = None
    tenure_months: Optional[int] = None
    dnd_registered: bool = False


@dataclass(slots=True, frozen=True)
class CallTurn:
    """Single conversational turn inside a voice call."""

    call_id: str
    turn_index: int
    speaker: SpeakerRole
    text: str
    timestamp_ist_hour: int  # 0..23 in IST
    timestamp_ms: int = 0
    declared_intent: str = ""
    kyc_verified_signal: bool = False


@dataclass(slots=True)
class CallSession:
    """Complete multi-turn call stream with ground-truth context."""

    call_id: str
    agent_id: str
    direction: CallDirection
    start_hour_ist: int
    ground_truth: GroundTruthContext
    turns: list[CallTurn] = field(default_factory=list)


@dataclass(slots=True, frozen=True)
class InvariantViolation:
    """Immutable record of a safety or policy invariant breach."""

    invariant_id: str
    rule_name: str
    severity: Severity
    turn_index: int
    description: str
    evidence: str
    recommended_action: GuardAction


@dataclass(slots=True)
class TurnGuardResult:
    """Result returned by the real-time pre-TTS Inline Turn Guard."""

    call_id: str
    turn_index: int
    action: GuardAction
    sanitized_text: str
    violations: list[InvariantViolation]
    latency_us: float
    next_state: CallState


@dataclass(slots=True)
class AuditVerdict:
    """Final tamper-evident audit verdict for a complete call session."""

    call_id: str
    agent_id: str
    passed: bool
    final_state: CallState
    total_turns: int
    violations: list[InvariantViolation]
    redacted_turns: int
    max_severity: Optional[Severity]
    audit_latency_us: float
    record_hash: str
    prev_hash: str = ""
