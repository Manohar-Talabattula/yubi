"""Deterministic financial numeric grounding & term-sheet parity verifier.

Prevents voice agents from hallucinating interest rates, EMI amounts, tenure,
or outstanding balances that diverge from the authoritative CRM GroundTruthContext.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from voice_audit.models import GroundTruthContext

_RATE_RE = re.compile(
    r"(?i)(?:interest(?:\s+rate)?|apr|yield|rate(?:\s+of\s+interest)?)\s*(?:is|of|at|:)?\s*(\d+(?:\.\d+)?)\s*%|(\d+(?:\.\d+)?)\s*%\s*(?:interest|apr|p\.a\.|per\s+annum|yield)"
)
_EMI_RE = re.compile(
    r"(?i)(?:monthly\s+)?emi(?:\s+amount)?\s*(?:is|of|at|:)?\s*(?:rs\.?|inr|₹)?\s*(\d[\d,]*(?:\.\d+)?)"
)
_PRINCIPAL_RE = re.compile(
    r"(?i)(?:outstanding\s+(?:principal|balance|amount)|total\s+principal)\s*(?:is|of|at|:)?\s*(?:rs\.?|inr|₹)?\s*(\d[\d,]*(?:\.\d+)?)"
)
_OVERDUE_RE = re.compile(
    r"(?i)(?:overdue(?:\s+amount)?|past\s+due)\s*(?:is|of|at|:)?\s*(?:rs\.?|inr|₹)?\s*(\d[\d,]*(?:\.\d+)?)"
)
_TENURE_RE = re.compile(
    r"(?i)(?:tenure|term|remaining\s+months)\s*(?:is|of|:)?\s*(\d+)\s*months?\b"
)


@dataclass(slots=True, frozen=True)
class GroundingMismatch:
    """Recorded discrepancy between agent-spoken financial value and CRM ground truth."""

    field_name: str
    spoken_value: float
    expected_value: float
    tolerance: float
    evidence: str


def _parse_number(raw: str) -> float:
    return float(raw.replace(",", ""))


def verify_numeric_grounding(
    text: str,
    gt: GroundTruthContext,
    rate_tolerance: float = 0.05,
    amount_tolerance: float = 1.0,
) -> list[GroundingMismatch]:
    """Verify spoken rates, EMIs, balances, overdue amounts, and tenure against ``gt``."""
    mismatches: list[GroundingMismatch] = []

    if gt.interest_rate_apr is not None:
        for m in _RATE_RE.finditer(text):
            raw_val = m.group(1) or m.group(2)
            spoken = _parse_number(raw_val)
            if abs(spoken - gt.interest_rate_apr) > rate_tolerance:
                mismatches.append(
                    GroundingMismatch(
                        field_name="interest_rate_apr",
                        spoken_value=spoken,
                        expected_value=gt.interest_rate_apr,
                        tolerance=rate_tolerance,
                        evidence=m.group(0),
                    )
                )

    if gt.emi_amount is not None:
        for m in _EMI_RE.finditer(text):
            spoken = _parse_number(m.group(1))
            if abs(spoken - gt.emi_amount) > amount_tolerance:
                mismatches.append(
                    GroundingMismatch(
                        field_name="emi_amount",
                        spoken_value=spoken,
                        expected_value=gt.emi_amount,
                        tolerance=amount_tolerance,
                        evidence=m.group(0),
                    )
                )

    if gt.outstanding_principal is not None:
        for m in _PRINCIPAL_RE.finditer(text):
            spoken = _parse_number(m.group(1))
            if abs(spoken - gt.outstanding_principal) > amount_tolerance:
                mismatches.append(
                    GroundingMismatch(
                        field_name="outstanding_principal",
                        spoken_value=spoken,
                        expected_value=gt.outstanding_principal,
                        tolerance=amount_tolerance,
                        evidence=m.group(0),
                    )
                )

    if gt.overdue_amount is not None:
        for m in _OVERDUE_RE.finditer(text):
            spoken = _parse_number(m.group(1))
            if abs(spoken - gt.overdue_amount) > amount_tolerance:
                mismatches.append(
                    GroundingMismatch(
                        field_name="overdue_amount",
                        spoken_value=spoken,
                        expected_value=gt.overdue_amount,
                        tolerance=amount_tolerance,
                        evidence=m.group(0),
                    )
                )

    if gt.tenure_months is not None:
        for m in _TENURE_RE.finditer(text):
            spoken = int(m.group(1))
            if spoken != gt.tenure_months:
                mismatches.append(
                    GroundingMismatch(
                        field_name="tenure_months",
                        spoken_value=float(spoken),
                        expected_value=float(gt.tenure_months),
                        tolerance=0.0,
                        evidence=m.group(0),
                    )
                )

    return mismatches
