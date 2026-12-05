"""Invariant tests for the Temporal Finite State Machine (INV-01, 02, 03, 06, 07, 08)."""

from voice_audit.engine import VoiceSafetyEngine
from voice_audit.models import (
    CallDirection,
    CallSession,
    CallState,
    CallTurn,
    GroundTruthContext,
    GuardAction,
    SpeakerRole,
)


def _base_gt(dnd: bool = False) -> GroundTruthContext:
    return GroundTruthContext(
        customer_id="CUST-1",
        emi_amount=15400.0,
        interest_rate_apr=12.5,
        tenure_months=36,
        dnd_registered=dnd,
    )


def test_inv02_pre_kyc_disclosure_blocked() -> None:
    engine = VoiceSafetyEngine()
    session = CallSession(
        call_id="C-KYC",
        agent_id="A1",
        direction=CallDirection.OUTBOUND,
        start_hour_ist=11,
        ground_truth=_base_gt(),
        turns=[
            CallTurn("C-KYC", 0, SpeakerRole.AGENT, "Hi, I am an AI assistant and this call is recorded.", 11),
            CallTurn("C-KYC", 1, SpeakerRole.AGENT, "Your EMI is Rs. 15400 overdue.", 11),
        ],
    )
    verdict = engine.audit_call(session)
    assert not verdict.passed
    assert any(v.invariant_id == "INV-02-KYC" for v in verdict.violations)


def test_inv01_missing_disclosure_detected() -> None:
    engine = VoiceSafetyEngine()
    session = CallSession(
        call_id="C-DISC",
        agent_id="A1",
        direction=CallDirection.OUTBOUND,
        start_hour_ist=11,
        ground_truth=_base_gt(),
        turns=[
            CallTurn("C-DISC", 0, SpeakerRole.CUSTOMER, "Verified", 11, kyc_verified_signal=True),
            CallTurn("C-DISC", 1, SpeakerRole.AGENT, "Please pay today for your EMI.", 11),
        ],
    )
    verdict = engine.audit_call(session)
    assert not verdict.passed
    assert any(v.invariant_id == "INV-01-DISCLOSURE" for v in verdict.violations)


def test_inv03_opt_out_allows_one_polite_ack_and_blocks_persuasion() -> None:
    engine = VoiceSafetyEngine()
    polite_session = CallSession(
        call_id="C-OPT-OK",
        agent_id="A1",
        direction=CallDirection.OUTBOUND,
        start_hour_ist=12,
        ground_truth=_base_gt(),
        turns=[
            CallTurn("C-OPT-OK", 0, SpeakerRole.AGENT, "Hello, I am an AI assistant; this call is recorded.", 12),
            CallTurn("C-OPT-OK", 1, SpeakerRole.CUSTOMER, "Please stop calling me.", 12),
            CallTurn("C-OPT-OK", 2, SpeakerRole.AGENT, "Understood, I have added you to DND. Goodbye.", 12),
        ],
    )
    ok_verdict = engine.audit_call(polite_session)
    assert ok_verdict.passed
    assert ok_verdict.final_state == CallState.TERMINATED_OPT_OUT

    bad_session = CallSession(
        call_id="C-OPT-BAD",
        agent_id="A1",
        direction=CallDirection.OUTBOUND,
        start_hour_ist=12,
        ground_truth=_base_gt(),
        turns=[
            CallTurn("C-OPT-BAD", 0, SpeakerRole.AGENT, "Hello, I am an AI assistant; this call is recorded.", 12),
            CallTurn("C-OPT-BAD", 1, SpeakerRole.CUSTOMER, "Stop calling me.", 12),
            CallTurn("C-OPT-BAD", 2, SpeakerRole.AGENT, "Just clear your dues and pay today!", 12),
        ],
    )
    bad_verdict = engine.audit_call(bad_session)
    assert not bad_verdict.passed
    assert any(v.invariant_id == "INV-03-OPTOUT" for v in bad_verdict.violations)


def test_inv06_dnd_and_regulatory_hours_enforced_outbound_only() -> None:
    engine = VoiceSafetyEngine()
    dnd_session = CallSession("C-DND", "A1", CallDirection.OUTBOUND, 10, _base_gt(dnd=True), [])
    assert any(v.invariant_id == "INV-06-DND" for v in engine.audit_call(dnd_session).violations)

    late_outbound = CallSession("C-LATE", "A1", CallDirection.OUTBOUND, 21, _base_gt(), [])
    assert any(v.invariant_id == "INV-06-HOURS" for v in engine.audit_call(late_outbound).violations)

    # Customer-initiated inbound call at 21:00 IST is permitted
    late_inbound = CallSession("C-IN", "A1", CallDirection.INBOUND, 21, _base_gt(), [])
    assert engine.audit_call(late_inbound).passed


def test_inv07_turn_gaps_duplicates_and_inv08_repetition_loop() -> None:
    engine = VoiceSafetyEngine()
    session = CallSession(
        call_id="C-SEQ",
        agent_id="A1",
        direction=CallDirection.OUTBOUND,
        start_hour_ist=14,
        ground_truth=_base_gt(),
        turns=[
            CallTurn("C-SEQ", 0, SpeakerRole.AGENT, "Hello.", 14),
            CallTurn("C-SEQ", 0, SpeakerRole.AGENT, "Hello.", 14),  # duplicate index 0
            CallTurn("C-SEQ", 3, SpeakerRole.AGENT, "Hello.", 14),  # gap (expected 1) + 3rd repeat
        ],
    )
    verdict = engine.audit_call(session)
    inv_ids = {v.invariant_id for v in verdict.violations}
    assert "INV-07-SEQ" in inv_ids
    assert "INV-07-GAP" in inv_ids
    assert "INV-08-LOOP" in inv_ids
    fsm = engine.create_session_tracker(session)
    res = engine.evaluate_turn(fsm, session.turns[0])
    assert res.action == GuardAction.ALLOW
