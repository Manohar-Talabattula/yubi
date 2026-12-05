"""Unit tests for deterministic numeric grounding & term-sheet parity."""

from voice_audit.grounding import verify_numeric_grounding
from voice_audit.models import GroundTruthContext


def test_exact_numeric_parity_passes() -> None:
    gt = GroundTruthContext(
        customer_id="C1",
        emi_amount=15400.0,
        interest_rate_apr=12.5,
        outstanding_principal=250000.0,
        overdue_amount=5000.0,
        tenure_months=36,
    )
    text = (
        "Your EMI amount is Rs. 15,400 at interest rate of 12.50% with "
        "outstanding principal of ₹2,50,000, overdue amount of 5000, and tenure of 36 months."
    )
    assert verify_numeric_grounding(text, gt) == []


def test_hallucinated_rate_emi_or_tenure_flagged() -> None:
    gt = GroundTruthContext(
        customer_id="C1",
        emi_amount=15400.0,
        interest_rate_apr=12.5,
        tenure_months=36,
    )
    text = "Your EMI amount is ₹16,900 at 14.75% interest rate for tenure of 48 months."
    mismatches = verify_numeric_grounding(text, gt)
    fields = {m.field_name for m in mismatches}
    assert fields == {"emi_amount", "interest_rate_apr", "tenure_months"}
