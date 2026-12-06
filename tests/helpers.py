from datetime import datetime, timedelta, timezone

from voiceguard_ai.demo import DEMO_SIGNING_KEY, DEMO_SOURCE
from voiceguard_ai.ingestion import EventType, IngestionAdapter, SignedSystemEvent, sign_system_event
from voiceguard_ai.models import CallTranscript, ConsentScope, ConversationTurn, SpeakerRole


def conversation(call_id: str, *turns: tuple[str, str]) -> CallTranscript:
    start = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
    return CallTranscript(
        call_id=call_id,
        turns=tuple(
            ConversationTurn(
                turn_index=index,
                speaker=SpeakerRole(speaker),
                timestamp=start + timedelta(seconds=index * 5),
                text=text,
            )
            for index, (speaker, text) in enumerate(turns)
        ),
    )


def verified_batch(
    transcript: CallTranscript,
    authentication: tuple[tuple[int, bool, str], ...] = (),
    consents: tuple[tuple[int, ConsentScope, bool, str], ...] = (),
):
    events: list[SignedSystemEvent] = []
    for turn_index, authenticated, event_id in authentication:
        events.append(
            sign_system_event(
                call_id=transcript.call_id,
                event_id=event_id,
                event_type=EventType.AUTHENTICATION,
                timestamp=transcript.turns[turn_index].timestamp,
                payload={"turn_index": turn_index, "authenticated": authenticated},
                source=DEMO_SOURCE,
                signing_key=DEMO_SIGNING_KEY,
            )
        )
    for turn_index, scope, granted, event_id in consents:
        events.append(
            sign_system_event(
                call_id=transcript.call_id,
                event_id=event_id,
                event_type=EventType.CONSENT,
                timestamp=transcript.turns[turn_index].timestamp,
                payload={
                    "turn_index": turn_index,
                    "scope": scope.value,
                    "granted": granted,
                },
                source=DEMO_SOURCE,
                signing_key=DEMO_SIGNING_KEY,
            )
        )
    adapter = IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    )
    return adapter.verify_batch(events, transcript.call_id, live=False)
