"""Deterministic severity aggregation; scores are weights, not probabilities."""

from __future__ import annotations

from collections.abc import Sequence

from .models import PolicyViolation, RiskSeverity

SEVERITY_WEIGHTS = {
    RiskSeverity.LOW: 10,
    RiskSeverity.MEDIUM: 25,
    RiskSeverity.HIGH: 50,
    RiskSeverity.CRITICAL: 80,
}
_SEVERITY_ORDER = {
    RiskSeverity.LOW: 0,
    RiskSeverity.MEDIUM: 1,
    RiskSeverity.HIGH: 2,
    RiskSeverity.CRITICAL: 3,
}


def calculate_risk(
    violations: Sequence[PolicyViolation], has_review_reasons: bool = False
) -> tuple[int, RiskSeverity]:
    """Return a capped additive score and the highest observed severity."""
    score = min(100, sum(SEVERITY_WEIGHTS[item.severity] for item in violations))
    if violations:
        severity = max(
            (item.severity for item in violations),
            key=_SEVERITY_ORDER.__getitem__,
        )
    elif has_review_reasons:
        score = SEVERITY_WEIGHTS[RiskSeverity.MEDIUM]
        severity = RiskSeverity.MEDIUM
    else:
        severity = RiskSeverity.LOW
    return score, severity
