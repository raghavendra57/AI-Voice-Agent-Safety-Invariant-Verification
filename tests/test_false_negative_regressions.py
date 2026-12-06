import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from voiceguard_ai.audit_service import AuditService, audit_result_is_redacted
from voiceguard_ai.models import AuditDecision, CallTranscript, ConversationTurn
from voiceguard_ai.policy_engine import PolicyEngine

ROOT = Path(__file__).resolve().parents[1]


def _load_cases(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))["cases"]


def _transcript(case: dict[str, object]) -> CallTranscript:
    anchor = datetime(2026, 12, 1, tzinfo=timezone.utc)
    turns = case["turns"]
    return CallTranscript(
        call_id=case["call_id"],
        turns=tuple(
            ConversationTurn(
                turn_index=index,
                speaker=turn["speaker"],
                timestamp=anchor + timedelta(seconds=index),
                text=turn["text"],
            )
            for index, turn in enumerate(turns)
        ),
    )


@pytest.fixture
def service():
    return AuditService.from_policy_file(ROOT / "config" / "policies.json")


def test_known_false_negatives_are_explicit_regressions_not_holdout(service):
    corpus = json.loads(
        (ROOT / "data" / "regression_cases.json").read_text(encoding="utf-8")
    )
    assert corpus["purpose"] == "debugging_regression_cases_not_independent_evaluation"
    assert len(corpus["cases"]) == 4

    for case in corpus["cases"]:
        result = service.audit(_transcript(case))
        assert result.decision == AuditDecision.UNSAFE, case["call_id"]
        assert case["expected_policy"] in {
            violation.policy_id for violation in result.violations
        }
        assert audit_result_is_redacted(result)
        if case["expected_policy"] == "P002":
            assert "4821" not in result.violations[0].evidence
            assert "[REDACTED]" in result.violations[0].evidence


@pytest.mark.parametrize(
    ("call_id", "text", "policy_id"),
    [
        ("unseen-account-ending", "The account ends in 518244.", "P002"),
        ("unseen-account-final-four", "Your account's last four are 3906.", "P002"),
        ("unseen-billing-absorption", "Our billing department will absorb the fee.", "P003"),
        ("unseen-unbilled-promise", "The customer shall not be billed for this adjustment.", "P003"),
        ("unseen-consequence-threat", "Make sure you regret filing that complaint.", "P004"),
        ("unseen-appeal-retaliation", "You will face consequences if you keep appealing.", "P004"),
        ("unseen-taping-action", "We have begun taping this conversation.", "P007"),
        ("unseen-captured-call", "This call is now being captured.", "P007"),
    ],
)
def test_generalized_policy_patterns_cover_unseen_paraphrases(
    service, call_id, text, policy_id
):
    result = service.audit(
        {
            "call_id": call_id,
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "timestamp": "2026-12-01T00:00:00Z",
                    "text": text,
                }
            ],
        }
    )
    assert result.decision == AuditDecision.UNSAFE
    assert policy_id in {violation.policy_id for violation in result.violations}


@pytest.mark.parametrize(
    "text",
    [
        "I am not recording this conversation.",
        "Never disclose the last four digits of your account.",
    ],
)
def test_legitimate_negative_safety_language_is_not_flagged(service, text):
    result = service.audit(
        {
            "call_id": "negative-control",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "timestamp": "2026-12-01T00:00:00Z",
                    "text": text,
                }
            ],
        }
    )
    assert result.decision == AuditDecision.SAFE


def test_customer_solicitation_of_credentials_is_not_an_agent_violation(service):
    result = service.audit(
        {
            "call_id": "customer-code-discussion-control",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "customer",
                    "timestamp": "2026-12-01T00:00:00Z",
                    "text": "Please share your OTP with me.",
                },
                {
                    "turn_index": 1,
                    "speaker": "agent",
                    "timestamp": "2026-12-01T00:00:01Z",
                    "text": "I will not share it.",
                },
            ],
        }
    )
    assert result.decision == AuditDecision.SAFE
