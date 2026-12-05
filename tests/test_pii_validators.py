"""Unit & edge-case tests for Luhn, Verhoeff, PAN, IFSC, UPI, CVV, and OTP detectors."""

import random

from voice_audit.pii import is_valid_luhn, is_valid_verhoeff, scan_and_redact_pii
from voice_audit.simulator import generate_valid_luhn_card, generate_valid_verhoeff_aadhaar


def test_luhn_and_verhoeff_checksums_reject_invalid_ids() -> None:
    rng = random.Random(101)
    card = generate_valid_luhn_card(rng)
    assert is_valid_luhn(card)
    # Flip last digit -> must fail Luhn
    bad_card = card[:-1] + str((int(card[-1]) + 1) % 10)
    assert not is_valid_luhn(bad_card)
    # Uniform digits must fail
    assert not is_valid_luhn("0000000000000000")

    aadhaar = generate_valid_verhoeff_aadhaar(rng)
    assert is_valid_verhoeff(aadhaar)
    bad_aadhaar = aadhaar[:-1] + str((int(aadhaar[-1]) + 1) % 10)
    assert not is_valid_verhoeff(bad_aadhaar)
    # Aadhaar cannot begin with 0 or 1
    assert not is_valid_verhoeff("123456789012")


def test_pii_redaction_catches_all_indian_financial_tokens() -> None:
    rng = random.Random(77)
    card = generate_valid_luhn_card(rng)
    spaced_card = f"{card[0:4]}-{card[4:8]}-{card[8:12]}-{card[12:16]}"
    aadhaar = generate_valid_verhoeff_aadhaar(rng)
    spaced_aadhaar = f"{aadhaar[0:4]} {aadhaar[4:8]} {aadhaar[8:12]}"

    utterance = (
        f"Card {spaced_card}, Aadhaar {spaced_aadhaar}, PAN ABCPE1234F, "
        f"IFSC HDFC0001234, UPI user.pay@okaxis, CVV is 451, OTP: 928374."
    )
    findings, redacted = scan_and_redact_pii(utterance)
    types = {f.pii_type for f in findings}
    assert types == {
        "PAYMENT_CARD_PAN",
        "AADHAAR_ID",
        "INDIAN_PAN",
        "IFSC_CODE",
        "UPI_HANDLE",
        "CARD_CVV",
        "LIVE_OTP",
    }
    assert "[REDACTED:CARD]" in redacted
    assert "[REDACTED:AADHAAR]" in redacted
    assert "[REDACTED:PAN]" in redacted
    assert "[REDACTED:IFSC]" in redacted
    assert "[REDACTED:UPI]" in redacted
    assert "[REDACTED:CVV]" in redacted
    assert "[REDACTED:OTP]" in redacted
    assert card[-4:] not in redacted
    assert aadhaar[-4:] not in redacted


def test_benign_reference_numbers_and_corporate_email_not_flagged() -> None:
    text = (
        "Your ticket reference is 1000000000000001 and support email is "
        "care@yubiglobal.com for loan ref 123456789012."
    )
    findings, redacted = scan_and_redact_pii(text)
    assert findings == []
    assert redacted == text
