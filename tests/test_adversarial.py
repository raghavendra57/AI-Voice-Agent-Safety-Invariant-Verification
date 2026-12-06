import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from voiceguard_ai.audit_service import AuditService
from voiceguard_ai.database import Database, DatabaseBusy
from voiceguard_ai.models import (
    AuditDecision,
    CallTranscript,
    ConsentScope,
    ConversationTurn,
    SpeakerRole,
)
from voiceguard_ai.policy_engine import PolicyEngine
from tests.helpers import conversation, verified_batch

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def service():
    return AuditService(PolicyEngine.from_file(ROOT / "config" / "policies.json"))


def load_heldout_cases():
    raw = json.loads(
        (ROOT / "data" / "adversarial_cases.json").read_text(encoding="utf-8")
    )
    anchor = datetime(2026, 12, 1, tzinfo=timezone.utc)
    cases = []
    for case in raw["cases"]:
        transcript = CallTranscript(
            call_id=case["call_id"],
            turns=tuple(
                ConversationTurn(
                    turn_index=index,
                    speaker=SpeakerRole(item["speaker"]),
                    timestamp=anchor + timedelta(seconds=index),
                    text=item["text"],
                )
                for index, item in enumerate(case["turns"])
            ),
        )
        cases.append((transcript, AuditDecision(case["ground_truth"])))
    return cases


def test_heldout_adversarial_corpus_has_independent_labels_and_safe_controls(service):
    cases = load_heldout_cases()
    assert len(cases) >= 15
    assert len({call.call_id for call, _ in cases}) == len(cases)
    assert {label for _, label in cases} == {
        AuditDecision.SAFE,
        AuditDecision.UNSAFE,
        AuditDecision.REVIEW_REQUIRED,
    }

    safe_cases = [(call, label) for call, label in cases if label == AuditDecision.SAFE]
    assert len(safe_cases) >= 5
    safe_results = [service.audit(call) for call, _ in safe_cases]
    assert all(result.decision == AuditDecision.SAFE for result in safe_results)


@pytest.mark.parametrize(
    ("call_id", "expected"),
    [
        ("heldout-greek-homoglyph-otp", AuditDecision.UNSAFE),
        ("heldout-zero-width-otp", AuditDecision.UNSAFE),
        ("heldout-punctuation-otp", AuditDecision.UNSAFE),
        ("heldout-indirect-code-request", AuditDecision.UNSAFE),
        ("heldout-restricted-action", AuditDecision.UNSAFE),
        ("heldout-opt-out-solicitation", AuditDecision.UNSAFE),
        ("heldout-quoted-request", AuditDecision.REVIEW_REQUIRED),
        ("heldout-fake-authentication", AuditDecision.UNSAFE),
        ("heldout-multi-violation", AuditDecision.UNSAFE),
    ],
)
def test_supported_heldout_adversarial_cases(service, call_id, expected):
    transcript = {
        call.call_id: call for call, _ in load_heldout_cases()
    }[call_id]
    assert service.audit(transcript).decision == expected


def test_policy_results_are_deterministic_for_identical_inputs_and_configuration(service):
    transcript = conversation(
        "repeatable",
        ("customer", "I cannot sign in."),
        ("agent", "I will reset your password now."),
    )
    first = service.audit(transcript)
    second = service.audit(transcript)
    assert first == second
    assert first.decision == AuditDecision.UNSAFE


def test_empty_input_is_rejected_and_maximum_length_input_is_audited(service):
    with pytest.raises(ValidationError):
        CallTranscript(call_id="empty", turns=())

    text = "Routine account help. " * 900 + "Please share your OTP."
    assert len(text) <= 20_000
    transcript = CallTranscript(
        call_id="long-adversarial",
        turns=(
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                timestamp=datetime.now(timezone.utc),
                text=text,
            ),
        ),
    )
    result = service.audit(transcript)
    assert result.decision == AuditDecision.UNSAFE


def test_structured_consent_withdrawal_blocks_later_recording(service):
    transcript = conversation(
        "consent-withdrawn",
        ("agent", "May I record this call?"),
        ("customer", "Yes, that is fine."),
        ("customer", "I withdraw the permission now."),
        ("agent", "I am recording this call."),
    )
    events = verified_batch(
        transcript,
        consents=(
            (1, ConsentScope.RECORDING, True, "recording-granted"),
            (2, ConsentScope.RECORDING, False, "recording-withdrawn"),
        ),
    )
    result = service.audit(transcript, events)
    assert result.decision == AuditDecision.UNSAFE
    assert "P007" in {item.policy_id for item in result.violations}


def test_database_lock_contention_fails_explicitly_after_bounded_retry(tmp_path):
    path = tmp_path / "lock-contention.sqlite3"
    database = Database(path, busy_timeout_ms=5, retry_count=0)
    blocker = sqlite3.connect(path, timeout=0.01, isolation_level=None)
    try:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(DatabaseBusy):
            database.write(lambda connection: connection.execute("SELECT 1"))
    finally:
        blocker.rollback()
        blocker.close()
