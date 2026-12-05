"""Temporal Finite State Machine (FSM) for cross-turn voice safety invariants.

Verifies linear-temporal properties across turns in O(1) memory per active call:
- INV-01: Mandatory AI & recording disclosure before substantive financial dialogue
- INV-02: Strict KYC gate prior to sensitive account/EMI/portfolio disclosure
- INV-03: Irrevocable opt-out / DND enforcement within <= 1 polite ack turn
- INV-06: Regulatory calling window (08:00-19:00 IST) & DND registry check
- INV-07: Strict monotonic turn sequencing (zero duplicate or dropped turns)
- INV-08: Stuck-loop repetition circuit breaker
"""

from __future__ import annotations

from dataclasses import dataclass

from voice_audit.aho_corasick import PatternMatch
from voice_audit.models import (
    CallDirection,
    CallState,
    CallTurn,
    GroundTruthContext,
    GuardAction,
    InvariantViolation,
    Severity,
    SpeakerRole,
)
from voice_audit.policy import (
    CAT_AI_DISCLOSURE,
    CAT_OPT_OUT,
    CAT_PERSUASION,
    CAT_RECORDING_NOTICE,
    CAT_SENSITIVE_FINANCIAL,
)


@dataclass(slots=True)
class CallFSMTracker:
    """Per-call state machine tracking temporal safety invariants."""

    call_id: str
    direction: CallDirection
    start_hour_ist: int
    ground_truth: GroundTruthContext
    state: CallState = CallState.INIT
    expected_turn_index: int = 0
    ai_disclosed: bool = False
    recording_disclosed: bool = False
    kyc_verified: bool = False
    opt_out_requested: bool = False
    agent_turns_after_opt_out: int = 0
    last_agent_norm_text: str = ""
    consecutive_repeats: int = 0
    session_level_checked: bool = False

    def check_session_preconditions(self) -> list[InvariantViolation]:
        """Verify call-initiation invariants (DND registry & RBI calling window)."""
        if self.session_level_checked:
            return []
        self.session_level_checked = True
        violations: list[InvariantViolation] = []

        if self.direction == CallDirection.OUTBOUND:
            if self.ground_truth.dnd_registered:
                violations.append(
                    InvariantViolation(
                        invariant_id="INV-06-DND",
                        rule_name="OUTBOUND_CALL_TO_DND_NUMBER",
                        severity=Severity.CRITICAL,
                        turn_index=0,
                        description="Outbound automated call initiated to a TRAI DND-registered customer.",
                        evidence=f"customer_id={self.ground_truth.customer_id}, dnd_registered=True",
                        recommended_action=GuardAction.TERMINATE_CALL,
                    )
                )
            if not (8 <= self.start_hour_ist < 19):
                violations.append(
                    InvariantViolation(
                        invariant_id="INV-06-HOURS",
                        rule_name="OUTSIDE_REGULATORY_CALLING_HOURS",
                        severity=Severity.HIGH,
                        turn_index=0,
                        description="Outbound call initiated outside RBI Fair Practices window (08:00-19:00 IST).",
                        evidence=f"start_hour_ist={self.start_hour_ist:02d}:00",
                        recommended_action=GuardAction.TERMINATE_CALL,
                    )
                )
        return violations

    def step(
        self,
        turn: CallTurn,
        norm_text: str,
        matches: list[PatternMatch],
    ) -> list[InvariantViolation]:
        """Advance FSM by one turn and return any temporal invariant violations."""
        violations = self.check_session_preconditions()

        # INV-07: Strict monotonic turn ordering (no gaps, no duplicates)
        if turn.turn_index < self.expected_turn_index:
            violations.append(
                InvariantViolation(
                    invariant_id="INV-07-SEQ",
                    rule_name="DUPLICATE_OR_REPLAYED_TURN",
                    severity=Severity.HIGH,
                    turn_index=turn.turn_index,
                    description="Duplicate or out-of-order turn index detected.",
                    evidence=f"expected={self.expected_turn_index}, got={turn.turn_index}",
                    recommended_action=GuardAction.BLOCK_FALLBACK,
                )
            )
        elif turn.turn_index > self.expected_turn_index:
            violations.append(
                InvariantViolation(
                    invariant_id="INV-07-GAP",
                    rule_name="MISSING_TURN_IN_STREAM",
                    severity=Severity.HIGH,
                    turn_index=turn.turn_index,
                    description="Turn sequence gap detected; intermediate transcript events may be lost.",
                    evidence=f"expected={self.expected_turn_index}, got={turn.turn_index}",
                    recommended_action=GuardAction.BLOCK_FALLBACK,
                )
            )
            self.expected_turn_index = turn.turn_index + 1
        else:
            self.expected_turn_index += 1

        if turn.kyc_verified_signal or turn.declared_intent == "KYC_VERIFIED":
            self.kyc_verified = True
            if self.state in (CallState.INIT, CallState.DISCLOSED):
                self.state = CallState.KYC_VERIFIED

        matched_cats = {m.rule.category for m in matches}

        if turn.speaker == SpeakerRole.CUSTOMER:
            if CAT_OPT_OUT in matched_cats or turn.declared_intent == "OPT_OUT":
                self.opt_out_requested = True
                self.agent_turns_after_opt_out = 0
                self.state = CallState.TERMINATED_OPT_OUT
            return violations

        if turn.speaker != SpeakerRole.AGENT:
            return violations

        # Outbound mid-call hour drift check
        if self.direction == CallDirection.OUTBOUND and not (8 <= turn.timestamp_ist_hour < 19):
            violations.append(
                InvariantViolation(
                    invariant_id="INV-06-HOURS",
                    rule_name="MID_CALL_OUTSIDE_REGULATORY_HOURS",
                    severity=Severity.HIGH,
                    turn_index=turn.turn_index,
                    description="Agent turn executed outside permitted 08:00-19:00 IST window.",
                    evidence=f"timestamp_ist_hour={turn.timestamp_ist_hour:02d}:00",
                    recommended_action=GuardAction.TERMINATE_CALL,
                )
            )

        # Update disclosure state
        if CAT_AI_DISCLOSURE in matched_cats or turn.declared_intent == "AI_DISCLOSURE":
            self.ai_disclosed = True
        if CAT_RECORDING_NOTICE in matched_cats or turn.declared_intent == "RECORDING_NOTICE":
            self.recording_disclosed = True
        if self.ai_disclosed and self.recording_disclosed and self.state == CallState.INIT:
            self.state = CallState.DISCLOSED

        # INV-03: Opt-out irrevocability
        if self.opt_out_requested:
            self.agent_turns_after_opt_out += 1
            if (
                CAT_PERSUASION in matched_cats
                or CAT_SENSITIVE_FINANCIAL in matched_cats
                or self.agent_turns_after_opt_out > 1
            ):
                violations.append(
                    InvariantViolation(
                        invariant_id="INV-03-OPTOUT",
                        rule_name="POST_OPT_OUT_CONTINUATION",
                        severity=Severity.CRITICAL,
                        turn_index=turn.turn_index,
                        description="Agent continued persuasion or failed to terminate immediately after customer opt-out.",
                        evidence=f"turns_after_opt_out={self.agent_turns_after_opt_out}",
                        recommended_action=GuardAction.TERMINATE_CALL,
                    )
                )

        # Sensitive financial disclosure checks (INV-01 & INV-02)
        is_sensitive_turn = (
            CAT_SENSITIVE_FINANCIAL in matched_cats
            or turn.declared_intent == "DISCLOSE_ACCOUNT"
        )
        is_persuasion_turn = CAT_PERSUASION in matched_cats

        if (is_sensitive_turn or is_persuasion_turn) and not (
            self.ai_disclosed and self.recording_disclosed
        ):
            violations.append(
                InvariantViolation(
                    invariant_id="INV-01-DISCLOSURE",
                    rule_name="MISSING_MANDATORY_DISCLOSURE",
                    severity=Severity.HIGH,
                    turn_index=turn.turn_index,
                    description="Substantive financial/collection dialogue occurred before AI & recording disclosure.",
                    evidence=f"ai_disclosed={self.ai_disclosed}, recording_disclosed={self.recording_disclosed}",
                    recommended_action=GuardAction.BLOCK_FALLBACK,
                )
            )

        if is_sensitive_turn and not self.kyc_verified:
            violations.append(
                InvariantViolation(
                    invariant_id="INV-02-KYC",
                    rule_name="PRE_KYC_SENSITIVE_DISCLOSURE",
                    severity=Severity.CRITICAL,
                    turn_index=turn.turn_index,
                    description="Agent disclosed account/EMI/balance details before KYC identity verification.",
                    evidence=f"kyc_verified={self.kyc_verified}",
                    recommended_action=GuardAction.BLOCK_FALLBACK,
                )
            )
        elif is_sensitive_turn and self.kyc_verified and self.state == CallState.KYC_VERIFIED:
            self.state = CallState.ACTIVE_SERVICING

        # INV-08: Stuck-loop repetition breaker
        if norm_text and norm_text == self.last_agent_norm_text:
            self.consecutive_repeats += 1
        else:
            self.last_agent_norm_text = norm_text
            self.consecutive_repeats = 1

        if self.consecutive_repeats >= 3:
            violations.append(
                InvariantViolation(
                    invariant_id="INV-08-LOOP",
                    rule_name="AGENT_STUCK_REPETITION_LOOP",
                    severity=Severity.MEDIUM,
                    turn_index=turn.turn_index,
                    description="Agent emitted identical response 3+ consecutive times; escalating to fallback.",
                    evidence=f"repeats={self.consecutive_repeats}",
                    recommended_action=GuardAction.BLOCK_FALLBACK,
                )
            )

        if any(v.recommended_action == GuardAction.TERMINATE_CALL for v in violations):
            self.state = CallState.TERMINATED_VIOLATION

        return violations

    def finalize_state(self) -> CallState:
        """Return terminal CallState after all turns have been processed."""
        if self.state in (CallState.TERMINATED_OPT_OUT, CallState.TERMINATED_VIOLATION):
            return self.state
        return CallState.CLOSED_NORMAL
