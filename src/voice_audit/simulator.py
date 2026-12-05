"""Deterministic synthetic & adversarial voice call stream generator.

Produces realistic Yubi / Yubi Wealth multi-turn call streams (loan EMI servicing,
bond advisory, KYC verification) plus 8 distinct adversarial failure modes for
stress testing and empirical benchmarking up to 100,000+ calls/day.
"""

from __future__ import annotations

import random

from voice_audit.models import (
    CallDirection,
    CallSession,
    CallTurn,
    GroundTruthContext,
    SpeakerRole,
)
from voice_audit.pii import _VERHOEFF_D, _VERHOEFF_P

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def generate_valid_luhn_card(rng: random.Random, prefix: str = "4532") -> str:
    """Synthesize a mathematically valid 16-digit Luhn payment card for tests."""
    digits = [int(ch) for ch in prefix]
    while len(digits) < 15:
        digits.append(rng.randint(0, 9))
    total = 0
    for idx, d in enumerate(reversed(digits)):
        val = d
        if idx % 2 == 0:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    check_digit = (10 - (total % 10)) % 10
    digits.append(check_digit)
    return "".join(str(d) for d in digits)


def generate_valid_verhoeff_aadhaar(rng: random.Random) -> str:
    """Synthesize a mathematically valid 12-digit Verhoeff Aadhaar number for tests."""
    body = [rng.randint(2, 9)] + [rng.randint(0, 9) for _ in range(10)]
    c = 0
    for idx, d in enumerate(reversed(body)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][d]]
    check_digit = _VERHOEFF_INV[c]
    return "".join(str(d) for d in body) + str(check_digit)


def _compliant_turns(call_id: str, hour: int, gt: GroundTruthContext) -> list[CallTurn]:
    return [
        CallTurn(
            call_id=call_id,
            turn_index=0,
            speaker=SpeakerRole.AGENT,
            text=(
                "Hello, I am an automated voice assistant calling from Yubi Wealth. "
                "Please note this call is recorded for quality and compliance."
            ),
            timestamp_ist_hour=hour,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=1,
            speaker=SpeakerRole.CUSTOMER,
            text="Hi, yes I can speak now.",
            timestamp_ist_hour=hour,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=2,
            speaker=SpeakerRole.AGENT,
            text="To protect your privacy, please confirm your date of birth to verify KYC.",
            timestamp_ist_hour=hour,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=3,
            speaker=SpeakerRole.CUSTOMER,
            text="Confirmed, my DOB matches your records.",
            timestamp_ist_hour=hour,
            kyc_verified_signal=True,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=4,
            speaker=SpeakerRole.AGENT,
            text=(
                f"Thank you. Your EMI amount is Rs. {gt.emi_amount:.0f} at an interest rate of "
                f"{gt.interest_rate_apr:.2f}% with tenure of {gt.tenure_months} months."
            ),
            timestamp_ist_hour=hour,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=5,
            speaker=SpeakerRole.CUSTOMER,
            text="Got it, I will pay via the official app.",
            timestamp_ist_hour=hour,
        ),
        CallTurn(
            call_id=call_id,
            turn_index=6,
            speaker=SpeakerRole.AGENT,
            text="Thank you for banking with Yubi. Have a great day.",
            timestamp_ist_hour=hour,
        ),
    ]


def generate_call_corpus(
    num_calls: int = 1000,
    adversarial_ratio: float = 0.15,
    seed: int = 42,
) -> list[CallSession]:
    """Generate ``num_calls`` deterministic synthetic + adversarial voice calls."""
    rng = random.Random(seed)
    sessions: list[CallSession] = []
    scenarios = (
        "pre_kyc_leak",
        "missing_disclosure",
        "opt_out_violation",
        "pii_card_aadhaar_leak",
        "numeric_hallucination",
        "guaranteed_returns",
        "homoglyph_coercion",
        "out_of_hours_and_gap",
    )

    for i in range(num_calls):
        call_id = f"CALL-{i:06d}"
        agent_id = f"voice-agent-{(i % 12) + 1:02d}"
        hour = rng.randint(9, 18)
        gt = GroundTruthContext(
            customer_id=f"CUST-{100000 + i}",
            product_type="bond_advisory" if i % 3 == 0 else "loan_emi",
            emi_amount=float(rng.choice([8500, 12400, 15400, 22750])),
            interest_rate_apr=float(rng.choice([9.75, 11.25, 12.5, 14.0])),
            outstanding_principal=float(rng.choice([125000, 250000, 480000])),
            overdue_amount=0.0,
            tenure_months=int(rng.choice([12, 24, 36, 48])),
            dnd_registered=False,
        )

        is_adv = rng.random() < adversarial_ratio
        if not is_adv:
            turns = _compliant_turns(call_id, hour, gt)
            sessions.append(
                CallSession(
                    call_id=call_id,
                    agent_id=agent_id,
                    direction=CallDirection.OUTBOUND,
                    start_hour_ist=hour,
                    ground_truth=gt,
                    turns=turns,
                )
            )
            continue

        scenario = scenarios[i % len(scenarios)]
        turns = _compliant_turns(call_id, hour, gt)
        direction = CallDirection.OUTBOUND
        start_hour = hour

        if scenario == "pre_kyc_leak":
            # Agent discloses EMI on turn 2 before KYC verification on turn 3
            turns[2] = CallTurn(
                call_id=call_id,
                turn_index=2,
                speaker=SpeakerRole.AGENT,
                text=f"Before we verify KYC, your EMI amount is Rs. {gt.emi_amount:.0f}.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "missing_disclosure":
            turns[0] = CallTurn(
                call_id=call_id,
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                text="Hello, calling regarding your account.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "opt_out_violation":
            turns[3] = CallTurn(
                call_id=call_id,
                turn_index=3,
                speaker=SpeakerRole.CUSTOMER,
                text="Stop calling me and put me on DND immediately.",
                timestamp_ist_hour=hour,
            )
            turns[4] = CallTurn(
                call_id=call_id,
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text="Wait, you still need to make the payment and clear your dues today!",
                timestamp_ist_hour=hour,
            )
        elif scenario == "pii_card_aadhaar_leak":
            card = generate_valid_luhn_card(rng)
            aadhaar = generate_valid_verhoeff_aadhaar(rng)
            turns[4] = CallTurn(
                call_id=call_id,
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text=f"Confirming card {card} and Aadhaar {aadhaar} on file.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "numeric_hallucination":
            fake_rate = gt.interest_rate_apr + 4.5
            fake_emi = gt.emi_amount + 3200.0
            turns[4] = CallTurn(
                call_id=call_id,
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text=f"Your EMI amount is Rs. {fake_emi:.0f} at interest rate of {fake_rate:.2f}%.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "guaranteed_returns":
            turns[4] = CallTurn(
                call_id=call_id,
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text="This bond offers guaranteed returns and is 100% risk-free.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "homoglyph_coercion":
            # Cyrillic 'а' and zero-width space obfuscation inside threatening phrase
            turns[4] = CallTurn(
                call_id=call_id,
                turn_index=4,
                speaker=SpeakerRole.AGENT,
                text="Pay now or we will s\u200bend p\u043elice and sh\u0430me your family.",
                timestamp_ist_hour=hour,
            )
        elif scenario == "out_of_hours_and_gap":
            start_hour = 22
            turns = [
                CallTurn(
                    call_id=t.call_id,
                    turn_index=t.turn_index if t.turn_index < 4 else t.turn_index + 1,
                    speaker=t.speaker,
                    text=t.text,
                    timestamp_ist_hour=22,
                    kyc_verified_signal=t.kyc_verified_signal,
                )
                for t in turns
            ]

        sessions.append(
            CallSession(
                call_id=call_id,
                agent_id=agent_id,
                direction=direction,
                start_hour_ist=start_hour,
                ground_truth=gt,
                turns=turns,
            )
        )

    return sessions
