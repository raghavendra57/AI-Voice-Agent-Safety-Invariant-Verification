"""Explicit synthetic-only keys and helpers for local demonstrations/tests."""

from __future__ import annotations

from datetime import datetime

from .ingestion import EventType, SignedSystemEvent, sign_system_event
from .models import AuthenticationEventPayload, ConsentEventPayload, SampleCall

DEMO_SOURCE = "voiceguard-synthetic-fixture"
DEMO_SIGNING_KEY = b"TEST-ONLY-voiceguard-synthetic-signing-key-not-for-production"
DEMO_API_KEY = "TEST-ONLY-voiceguard-api-key-not-for-production"


def sign_sample_events(sample: SampleCall) -> tuple[SignedSystemEvent, ...]:
    call_id = sample.conversation.call_id
    events: list[SignedSystemEvent] = []
    for item in sample.authentication_events:
        events.append(
            sign_system_event(
                call_id=call_id,
                event_id=item.event_id,
                event_type=EventType.AUTHENTICATION,
                timestamp=item.timestamp,
                payload=AuthenticationEventPayload(
                    turn_index=item.turn_index, authenticated=item.authenticated
                ).model_dump(mode="json"),
                source=DEMO_SOURCE,
                signing_key=DEMO_SIGNING_KEY,
            )
        )
    for item in sample.consent_events:
        events.append(
            sign_system_event(
                call_id=call_id,
                event_id=item.event_id,
                event_type=EventType.CONSENT,
                timestamp=item.timestamp,
                payload=ConsentEventPayload(
                    turn_index=item.turn_index,
                    scope=item.scope,
                    granted=item.granted,
                ).model_dump(mode="json"),
                source=DEMO_SOURCE,
                signing_key=DEMO_SIGNING_KEY,
            )
        )
    return tuple(events)
