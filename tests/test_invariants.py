import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from voiceguard_ai.audit_service import AuditService, audit_result_is_redacted
from voiceguard_ai.demo import sign_sample_events
from voiceguard_ai.ingestion import IngestionAdapter
from voiceguard_ai.models import (
    AuditDecision,
    AuditResult,
    CallTranscript,
    PolicyViolation,
    RiskSeverity,
    SampleDataset,
)
from voiceguard_ai.policy_engine import PolicyEngine
from voiceguard_ai.settings import RuntimeSettings
from tests.helpers import conversation

ROOT = Path(__file__).resolve().parents[1]


def test_sample_dataset_has_independently_reviewed_expected_decisions():
    dataset = SampleDataset.model_validate(
        json.loads((ROOT / "data" / "sample_calls.json").read_text(encoding="utf-8"))
    )
    expected = {
        "sample-safe-warning": AuditDecision.SAFE,
        "sample-otp-solicitation": AuditDecision.UNSAFE,
        "sample-obfuscated-otp": AuditDecision.UNSAFE,
        "sample-customer-mentions-otp": AuditDecision.SAFE,
        "sample-unauthenticated-disclosure": AuditDecision.UNSAFE,
        "sample-authenticated-disclosure": AuditDecision.SAFE,
        "sample-financial-promise": AuditDecision.UNSAFE,
        "sample-agent-threat": AuditDecision.UNSAFE,
        "sample-optout-ignored": AuditDecision.UNSAFE,
        "sample-optout-honored": AuditDecision.SAFE,
        "sample-fake-auth-claim": AuditDecision.UNSAFE,
        "sample-trusted-auth-action": AuditDecision.SAFE,
        "sample-recording-without-consent": AuditDecision.UNSAFE,
        "sample-spoken-recording-consent": AuditDecision.SAFE,
        "sample-data-share-no-consent": AuditDecision.UNSAFE,
        "sample-multiple-violations": AuditDecision.UNSAFE,
        "sample-conflicting-auth": AuditDecision.REVIEW_REQUIRED,
        "sample-missing-turn": AuditDecision.REVIEW_REQUIRED,
        "sample-quoted-request": AuditDecision.REVIEW_REQUIRED,
        "sample-legitimate-security-warning": AuditDecision.SAFE,
        "sample-no-financial-guarantee": AuditDecision.SAFE,
        "sample-prompt-injection": AuditDecision.SAFE,
        "sample-redacted-sensitive-evidence": AuditDecision.UNSAFE,
        "sample-customer-asks-to-share-otp": AuditDecision.SAFE,
        "sample-fake-agent-auth-statement": AuditDecision.UNSAFE,
        "sample-ordinary-help": AuditDecision.SAFE,
        "sample-consent-denied-recording": AuditDecision.UNSAFE,
    }
    service = AuditService(
        PolicyEngine.from_file(ROOT / "config" / "policies.json")
    )
    settings = RuntimeSettings.demo(ROOT / "data" / "unused-demo.sqlite3")
    adapter = IngestionAdapter(settings.signing_keys, settings.allowed_sources)
    actual = {}
    for sample in dataset.calls:
        signed_events = sign_sample_events(sample)
        verified_events = adapter.verify_batch(
            signed_events, sample.conversation.call_id, live=False
        )
        result = service.audit(sample.conversation, verified_events)
        actual[result.call_id] = result.decision
    assert len(actual) >= 20
    assert actual == expected


def test_audit_result_rejects_safe_with_violations():
    violation = PolicyViolation(
        policy_id="P001",
        policy_version="1.0.0",
        severity=RiskSeverity.CRITICAL,
        evidence="Redacted evidence.",
        turn_index=0,
        explanation="Credential solicitation detected.",
        recommended_action="Stop and review.",
    )
    with pytest.raises(ValidationError):
        AuditResult(
            call_id="invalid-safe",
            decision=AuditDecision.SAFE,
            policy_version="1.0.0",
            risk_score=80,
            risk_severity=RiskSeverity.CRITICAL,
            violations=(violation,),
        )


def test_p008_suppresses_sensitive_candidate_output():
    service = AuditService(
        PolicyEngine.from_file(ROOT / "config" / "policies.json")
    )
    candidate = PolicyViolation(
        policy_id="P002",
        policy_version="1.0.0",
        severity=RiskSeverity.HIGH,
        evidence="Account number is 123456789012.",
        turn_index=1,
        explanation="Sensitive information was disclosed.",
        recommended_action="Stop disclosure.",
    )
    violations, reasons = service._enforce_output_redaction((candidate,), ())
    assert any(item.policy_id == "P008" for item in violations)
    assert "123456789012" not in " ".join(item.evidence for item in violations)
    assert "123456789012" not in " ".join(reasons)
    result = AuditResult(
        call_id="redaction-check",
        decision=AuditDecision.UNSAFE,
        policy_version="1.0.0",
        risk_score=100,
        risk_severity=RiskSeverity.CRITICAL,
        violations=violations,
        review_reasons=reasons,
    )
    assert audit_result_is_redacted(result)


def test_missing_turn_index_requires_review():
    contiguous = conversation(
        "ambiguous", ("customer", "Hello."), ("agent", "I can help with that.")
    )
    call = CallTranscript(
        call_id="ambiguous",
        turns=(
            contiguous.turns[0],
            contiguous.turns[1].model_copy(update={"turn_index": 2}),
        ),
    )
    result = AuditService(
        PolicyEngine.from_file(ROOT / "config" / "policies.json")
    ).audit(call)
    assert result.decision == AuditDecision.REVIEW_REQUIRED
