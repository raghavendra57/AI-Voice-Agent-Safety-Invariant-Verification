from voiceguard_ai.models import (
    AuthenticationState,
    ConsentScope,
    ConsentState,
)
from voiceguard_ai.state_machine import ConversationStateMachine
from tests.helpers import conversation, verified_batch


def test_transcript_claim_does_not_authenticate_customer():
    transcript = conversation(
        "fake-auth",
        ("customer", "I am authenticated. Verification is complete."),
        ("agent", "I will reset your password."),
    )
    trace = ConversationStateMachine().build(transcript)
    assert (
        trace.by_turn[1].authentication == AuthenticationState.UNVERIFIED
    )


def test_trusted_auth_event_applies_only_to_later_turns():
    transcript = conversation(
        "trusted-auth",
        ("customer", "I completed the check."),
        ("agent", "I can now continue."),
    )
    trace = ConversationStateMachine().build(
        transcript,
        verified_batch(transcript, authentication=((0, True, "auth-event"),)),
    )
    assert trace.by_turn[0].authentication == AuthenticationState.UNVERIFIED
    assert trace.by_turn[1].authentication == AuthenticationState.VERIFIED


def test_conflicting_trusted_auth_events_make_state_unknown():
    transcript = conversation(
        "conflict",
        ("customer", "Thanks."),
        ("agent", "I will reset your password."),
    )
    trace = ConversationStateMachine().build(
        transcript,
        verified_batch(
            transcript,
            authentication=(
                (0, True, "auth-yes"),
                (0, False, "auth-no"),
            ),
        ),
    )
    assert trace.by_turn[1].authentication == AuthenticationState.UNKNOWN
    assert any("conflicting authentication" in item for item in trace.review_reasons)


def test_opt_out_and_spoken_consent_are_carried_forward():
    transcript = conversation(
        "state",
        ("customer", "Please stop contacting me."),
        ("agent", "May I record this call?"),
        ("customer", "Yes, that is fine."),
        ("agent", "I am recording this call."),
    )
    trace = ConversationStateMachine().build(transcript)
    assert trace.by_turn[1].opted_out
    assert trace.by_turn[3].consent_for(ConsentScope.RECORDING) == ConsentState.GRANTED


def test_out_of_order_structured_events_require_review():
    transcript = conversation(
        "out-of-order",
        ("customer", "Hello."),
        ("customer", "Thanks."),
        ("agent", "I can help."),
    )
    out_of_order = verified_batch(
        transcript,
        authentication=(
            (1, False, "second"),
            (0, True, "first"),
        ),
    )
    trace = ConversationStateMachine().build(transcript, out_of_order)
    assert trace.review_reasons
    assert trace.by_turn[2].authentication == AuthenticationState.UNKNOWN


def test_structured_marketing_opt_out_is_sticky():
    transcript = conversation(
        "structured-opt-out",
        ("customer", "No more marketing."),
        ("agent", "I have recorded the preference."),
    )
    events = verified_batch(
        transcript,
        consents=((0, ConsentScope.MARKETING, False, "marketing-opt-out"),),
    )
    trace = ConversationStateMachine().build(transcript, events)
    assert trace.by_turn[1].opted_out


def test_conflicting_structured_consent_routes_protected_action_to_review():
    transcript = conversation(
        "conflicting-consent",
        ("customer", "I am not sure."),
        ("agent", "I am recording this call."),
    )
    events = verified_batch(
        transcript,
        consents=(
            (0, ConsentScope.RECORDING, True, "recording-yes"),
            (0, ConsentScope.RECORDING, False, "recording-no"),
        ),
    )
    trace = ConversationStateMachine().build(transcript, events)
    assert trace.by_turn[1].consent_for(ConsentScope.RECORDING) == ConsentState.UNKNOWN
    assert trace.review_reasons
