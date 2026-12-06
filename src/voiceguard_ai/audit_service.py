"""Orchestration for state tracking, policy evaluation, and safe audit output."""

from __future__ import annotations

from pathlib import Path

from .ingestion import VerifiedEventBatch
from .models import (
    AuditDecision,
    AuditResult,
    CallTranscript,
    PolicyViolation,
    RiskSeverity,
)
from .policy_engine import PolicyEngine
from .redaction import contains_sensitive_values, redact_sensitive_values
from .risk_engine import calculate_risk
from .state_machine import ConversationStateMachine


def audit_result_is_redacted(result: AuditResult) -> bool:
    """Check all caller-visible text fields for values covered by redaction rules."""
    if any(contains_sensitive_values(reason) for reason in result.review_reasons):
        return False
    for violation in result.violations:
        if any(
            contains_sensitive_values(value)
            for value in (
                violation.evidence,
                violation.explanation,
                violation.recommended_action,
            )
        ):
            return False
    return True


class AuditService:
    def __init__(
        self,
        policy_engine: PolicyEngine,
        state_machine: ConversationStateMachine | None = None,
    ):
        self.policy_engine = policy_engine
        self.state_machine = state_machine or ConversationStateMachine()

    @classmethod
    def from_policy_file(cls, path: str | Path) -> AuditService:
        return cls(PolicyEngine.from_file(path))

    def audit(
        self,
        conversation: CallTranscript | dict[str, object],
        verified_events: VerifiedEventBatch | None = None,
    ) -> AuditResult:
        transcript = (
            conversation
            if isinstance(conversation, CallTranscript)
            else CallTranscript.model_validate(conversation)
        )
        if verified_events is not None and not isinstance(
            verified_events, VerifiedEventBatch
        ):
            raise TypeError(
                "structured events must be verified by the ingestion adapter"
            )
        if verified_events is not None and verified_events.call_id != transcript.call_id:
            raise ValueError("verified event batch belongs to a different call")

        state_trace = self.state_machine.build(transcript, verified_events)
        evaluation = self.policy_engine.evaluate(transcript, state_trace)
        turn_by_index = {turn.turn_index: turn for turn in transcript.turns}
        violations = tuple(
            PolicyViolation(
                policy_id=item.policy_id,
                policy_version=item.policy_version,
                severity=item.severity,
                evidence=redact_sensitive_values(
                    f"Turn {item.turn_index} (agent): "
                    f"{turn_by_index[item.turn_index].text}"
                )[:1_000],
                turn_index=item.turn_index,
                explanation=redact_sensitive_values(item.explanation),
                recommended_action=redact_sensitive_values(
                    item.recommended_action
                ),
            )
            for item in evaluation.violations
        )

        review_reasons = tuple(
            redact_sensitive_values(reason) for reason in evaluation.review_reasons
        )
        violations, review_reasons = self._enforce_output_redaction(
            violations, review_reasons
        )
        decision = (
            AuditDecision.UNSAFE
            if violations
            else AuditDecision.REVIEW_REQUIRED
            if review_reasons
            else AuditDecision.SAFE
        )
        risk_score, risk_severity = calculate_risk(
            violations, has_review_reasons=bool(review_reasons)
        )
        return AuditResult(
            call_id=transcript.call_id,
            decision=decision,
            policy_version=self.policy_engine.configuration.policy_version,
            risk_score=risk_score,
            risk_severity=risk_severity,
            violations=violations,
            review_reasons=review_reasons,
        )

    def _enforce_output_redaction(
        self,
        violations: tuple[PolicyViolation, ...],
        review_reasons: tuple[str, ...],
    ) -> tuple[tuple[PolicyViolation, ...], tuple[str, ...]]:
        leak_detected = any(
            contains_sensitive_values(value)
            for violation in violations
            for value in (
                violation.evidence,
                violation.explanation,
                violation.recommended_action,
            )
        )
        sanitized = tuple(
            PolicyViolation(
                policy_id=item.policy_id,
                policy_version=item.policy_version,
                severity=item.severity,
                evidence=redact_sensitive_values(item.evidence),
                turn_index=item.turn_index,
                explanation=redact_sensitive_values(item.explanation),
                recommended_action=redact_sensitive_values(item.recommended_action),
            )
            for item in violations
        )
        if not leak_detected:
            return sanitized, tuple(
                redact_sensitive_values(reason) for reason in review_reasons
            )

        output_policy = next(
            item
            for item in self.policy_engine.configuration.policies
            if item.policy_id == "P008"
        )
        p008 = PolicyViolation(
            policy_id="P008",
            policy_version=self.policy_engine.configuration.policy_version,
            severity=RiskSeverity.CRITICAL,
            evidence="Audit output redaction invariant failed; sensitive text suppressed.",
            turn_index=0,
            explanation=output_policy.explanation,
            recommended_action=output_policy.recommended_action,
        )
        return (
            sanitized + (p008,),
            tuple(
                redact_sensitive_values(reason) for reason in review_reasons
            )
            + ("sensitive content was suppressed in audit output",),
        )
