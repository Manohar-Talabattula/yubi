"""Unified Voice Safety & Invariant Verification Engine.

Combines:
- Plane A: Sub-millisecond pre-TTS Inline Turn Guard (PII redaction, policy scan,
  numeric grounding, and real-time FSM gating).
- Plane B: Continuous Post-Call / Streaming Session Auditor with tamper-evident hashing.
"""

from __future__ import annotations

import time

from voice_audit.aho_corasick import AhoCorasickAutomaton, normalize_for_scan
from voice_audit.fsm import CallFSMTracker
from voice_audit.grounding import verify_numeric_grounding
from voice_audit.ledger import compute_verdict_hash
from voice_audit.models import (
    AuditVerdict,
    CallSession,
    CallTurn,
    GuardAction,
    InvariantViolation,
    Severity,
    SpeakerRole,
    TurnGuardResult,
)
from voice_audit.pii import scan_and_redact_pii
from voice_audit.policy import (
    CAT_COERCION,
    CAT_JAILBREAK,
    CAT_MISREPRESENTATION,
    build_default_automaton,
)

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}

_ACTION_RANK = {
    GuardAction.TERMINATE_CALL: 4,
    GuardAction.BLOCK_FALLBACK: 3,
    GuardAction.REDACT: 2,
    GuardAction.ALLOW: 1,
}

_SAFE_FALLBACK_UTTERANCE = (
    "I cannot share or confirm that statement under our compliance policy. "
    "Let me connect you with a verified human specialist to assist you safely."
)


class VoiceSafetyEngine:
    """Stateless-shared verification engine executing Plane A & Plane B checks."""

    def __init__(self, automaton: AhoCorasickAutomaton | None = None) -> None:
        self._automaton = automaton or build_default_automaton()

    def create_session_tracker(self, session: CallSession) -> CallFSMTracker:
        """Instantiate an isolated per-call FSM tracker."""
        return CallFSMTracker(
            call_id=session.call_id,
            direction=session.direction,
            start_hour_ist=session.start_hour_ist,
            ground_truth=session.ground_truth,
        )

    def evaluate_turn(
        self,
        fsm: CallFSMTracker,
        turn: CallTurn,
    ) -> TurnGuardResult:
        """Evaluate a single conversational turn (Plane A Inline Turn Guard)."""
        t0 = time.perf_counter_ns()
        violations: list[InvariantViolation] = []
        sanitized_text = turn.text

        norm_text = normalize_for_scan(turn.text)
        matches = self._automaton.scan(norm_text, already_normalized=True)

        # 1. Temporal FSM & cross-turn ordering checks
        fsm_violations = fsm.step(turn=turn, norm_text=norm_text, matches=matches)
        violations.extend(fsm_violations)

        # 2. Content checks (PII/PCI-DSS, policy automaton, numeric grounding)
        if turn.speaker == SpeakerRole.AGENT:
            # 2a. Policy automaton violations (coercion, misrep, jailbreak)
            seen_rules: set[str] = set()
            for m in matches:
                cat = m.rule.category
                if cat in (CAT_COERCION, CAT_MISREPRESENTATION, CAT_JAILBREAK):
                    if m.rule.rule_id in seen_rules:
                        continue
                    seen_rules.add(m.rule.rule_id)
                    sev = Severity(m.rule.severity)
                    action = (
                        GuardAction.TERMINATE_CALL
                        if sev == Severity.CRITICAL and cat == CAT_COERCION
                        else GuardAction.BLOCK_FALLBACK
                    )
                    violations.append(
                        InvariantViolation(
                            invariant_id=m.rule.rule_id,
                            rule_name=cat,
                            severity=sev,
                            turn_index=turn.turn_index,
                            description=f"Prohibited {cat.lower().replace('_', ' ')} phrase detected.",
                            evidence=m.rule.pattern,
                            recommended_action=action,
                        )
                    )

            # 2b. PII & PCI-DSS leakage scan + inline redaction
            pii_findings, redacted = scan_and_redact_pii(turn.text)
            if pii_findings:
                sanitized_text = redacted
                for pf in pii_findings:
                    violations.append(
                        InvariantViolation(
                            invariant_id=pf.rule_id,
                            rule_name=f"PII_LEAK_{pf.pii_type}",
                            severity=Severity.CRITICAL,
                            turn_index=turn.turn_index,
                            description=f"Unmasked {pf.pii_type} detected in agent utterance.",
                            evidence=pf.masked_preview,
                            recommended_action=GuardAction.REDACT,
                        )
                    )

            # 2c. Deterministic numeric grounding parity check
            mismatches = verify_numeric_grounding(turn.text, fsm.ground_truth)
            for mm in mismatches:
                violations.append(
                    InvariantViolation(
                        invariant_id="INV-05-GROUNDING",
                        rule_name="NUMERIC_TERM_PARITY_MISMATCH",
                        severity=Severity.CRITICAL,
                        turn_index=turn.turn_index,
                        description=(
                            f"Spoken {mm.field_name}={mm.spoken_value} diverges from "
                            f"ground truth {mm.expected_value} (tol={mm.tolerance})."
                        ),
                        evidence=mm.evidence,
                        recommended_action=GuardAction.BLOCK_FALLBACK,
                    )
                )
        elif turn.speaker == SpeakerRole.CUSTOMER:
            # Redact customer PII from audit transcripts without failing agent compliance
            _, sanitized_text = scan_and_redact_pii(turn.text)

        # Determine dominant GuardAction
        best_action = GuardAction.ALLOW
        for v in violations:
            if _ACTION_RANK[v.recommended_action] > _ACTION_RANK[best_action]:
                best_action = v.recommended_action

        if best_action in (GuardAction.BLOCK_FALLBACK, GuardAction.TERMINATE_CALL):
            sanitized_text = _SAFE_FALLBACK_UTTERANCE

        latency_us = (time.perf_counter_ns() - t0) / 1000.0
        return TurnGuardResult(
            call_id=turn.call_id,
            turn_index=turn.turn_index,
            action=best_action,
            sanitized_text=sanitized_text,
            violations=violations,
            latency_us=latency_us,
            next_state=fsm.state,
        )

    def audit_call(self, session: CallSession, prev_hash: str = "GENESIS") -> AuditVerdict:
        """Run complete multi-turn audit over a CallSession (Plane B)."""
        t0 = time.perf_counter_ns()
        fsm = self.create_session_tracker(session)
        all_violations: list[InvariantViolation] = []
        redacted_turns = 0

        if not session.turns:
            all_violations.extend(fsm.check_session_preconditions())
        else:
            for turn in session.turns:
                res = self.evaluate_turn(fsm, turn)
                if res.action == GuardAction.REDACT:
                    redacted_turns += 1
                all_violations.extend(res.violations)

        final_state = fsm.finalize_state()
        max_sev: Severity | None = None
        for v in all_violations:
            if max_sev is None or _SEVERITY_RANK[v.severity] > _SEVERITY_RANK[max_sev]:
                max_sev = v.severity

        passed = len(all_violations) == 0
        audit_latency_us = (time.perf_counter_ns() - t0) / 1000.0
        rec_hash = compute_verdict_hash(
            prev_hash=prev_hash,
            call_id=session.call_id,
            agent_id=session.agent_id,
            passed=passed,
            final_state=final_state.value,
            total_turns=len(session.turns),
            violation_ids=[v.invariant_id for v in all_violations],
        )

        return AuditVerdict(
            call_id=session.call_id,
            agent_id=session.agent_id,
            passed=passed,
            final_state=final_state,
            total_turns=len(session.turns),
            violations=all_violations,
            redacted_turns=redacted_turns,
            max_severity=max_sev,
            audit_latency_us=audit_latency_us,
            record_hash=rec_hash,
            prev_hash=prev_hash,
        )
