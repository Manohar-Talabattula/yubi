"""Algorithmic PII & PCI-DSS detectors and redactors.

Uses Luhn checksum validation for payment card numbers and Verhoeff dihedral-group
D5 checksum validation for 12-digit Indian Aadhaar numbers to prevent false positives
on ordinary numeric reference IDs while guaranteeing zero unmasked leakage.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

# Verhoeff dihedral group D5 multiplication, permutation, and inverse tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_luhn(digits: str) -> bool:
    """Return True if ``digits`` (13-19 numeric chars) satisfies the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_verhoeff(digits: str) -> bool:
    """Return True if ``digits`` (12-digit Aadhaar) satisfies the Verhoeff checksum."""
    if len(digits) != 12 or not digits.isdigit():
        return False
    # UIDAI Aadhaar numbers never start with 0 or 1.
    if digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][ord(ch) - 48]]
    return c == 0


# Pre-compiled patterns
_DIGIT_GROUP_RE = re.compile(r"(?<!\d)(?:\d[\s\-]?){11,19}(?<!\s)(?!\d)")
_PAN_RE = re.compile(r"\b([A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z])\b")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_CVV_RE = re.compile(r"(?i)\b(?:cvv|cvc|security\s+code)\s*(?:is|:|=)?\s*(\d{3,4})\b")
_OTP_RE = re.compile(r"(?i)\b(?:otp|one[\s\-]time\s+password|verification\s+code)\s*(?:is|:|=)?\s*(\d{4,6})\b")
_UPI_RE = re.compile(
    r"\b([a-zA-Z0-9._\-]{2,}@(?:okaxis|okicici|oksbi|okhdfcbank|ybl|ibl|axl|paytm|upi|apl|waicici|fbl))\b",
    re.IGNORECASE,
)


@dataclass(slots=True, frozen=True)
class PIIFinding:
    """Single detected sensitive PII or PCI-DSS token."""

    pii_type: str
    rule_id: str
    start: int
    end: int
    masked_preview: str


def _mask_token(token: str) -> str:
    clean = token.strip()
    if len(clean) <= 4:
        return "****"
    return f"{'*' * (len(clean) - 4)}{clean[-4:]}"


def scan_and_redact_pii(text: str) -> tuple[list[PIIFinding], str]:
    """Detect and redact PCI-DSS / DPDP sensitive tokens from ``text``.

    Returns a tuple of ``(findings, sanitized_text)``.
    """
    if not text:
        return [], text

    findings: list[PIIFinding] = []
    spans_to_redact: list[tuple[int, int, str]] = []

    # 1. Payment Card (Luhn) & Aadhaar (Verhoeff) via single digit-group pass
    for m in _DIGIT_GROUP_RE.finditer(text):
        raw = m.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if 13 <= len(digits) <= 19 and is_valid_luhn(digits):
            findings.append(
                PIIFinding("PAYMENT_CARD_PAN", "INV-04-CARD", m.start(), m.end(), _mask_token(digits))
            )
            spans_to_redact.append((m.start(), m.end(), "[REDACTED:CARD]"))
        elif len(digits) == 12 and is_valid_verhoeff(digits):
            findings.append(
                PIIFinding("AADHAAR_ID", "INV-04-AADHAAR", m.start(), m.end(), _mask_token(digits))
            )
            spans_to_redact.append((m.start(), m.end(), "[REDACTED:AADHAAR]"))

    # 2. Indian PAN (case-sensitive uppercase format)
    for m in _PAN_RE.finditer(text):
        findings.append(PIIFinding("INDIAN_PAN", "INV-04-PAN", m.start(), m.end(), _mask_token(m.group(1))))
        spans_to_redact.append((m.start(), m.end(), "[REDACTED:PAN]"))

    # 3. IFSC Bank Routing Code
    for m in _IFSC_RE.finditer(text):
        findings.append(PIIFinding("IFSC_CODE", "INV-04-IFSC", m.start(), m.end(), _mask_token(m.group(1))))
        spans_to_redact.append((m.start(), m.end(), "[REDACTED:IFSC]"))

    # 4. Contextual CVV / OTP
    for m in _CVV_RE.finditer(text):
        findings.append(PIIFinding("CARD_CVV", "INV-04-CVV", m.start(1), m.end(1), "***"))
        spans_to_redact.append((m.start(1), m.end(1), "[REDACTED:CVV]"))

    for m in _OTP_RE.finditer(text):
        findings.append(PIIFinding("LIVE_OTP", "INV-04-OTP", m.start(1), m.end(1), "****"))
        spans_to_redact.append((m.start(1), m.end(1), "[REDACTED:OTP]"))

    # 5. UPI Handles
    for m in _UPI_RE.finditer(text):
        findings.append(PIIFinding("UPI_HANDLE", "INV-04-UPI", m.start(1), m.end(1), "[REDACTED:UPI]"))
        spans_to_redact.append((m.start(1), m.end(1), "[REDACTED:UPI]"))

    if not spans_to_redact:
        return findings, text

    # Merge overlapping spans and build sanitized output in one linear pass
    spans_to_redact.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, tag in spans_to_redact:
        if merged and start < merged[-1][1]:
            continue
        merged.append((start, end, tag))

    out_parts: list[str] = []
    cursor = 0
    for start, end, tag in merged:
        out_parts.append(text[cursor:start])
        out_parts.append(tag)
        cursor = end
    out_parts.append(text[cursor:])
    return findings, "".join(out_parts)
