from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from voiceguard_ai.demo import DEMO_SIGNING_KEY, DEMO_SOURCE
from voiceguard_ai.ingestion import (
    DuplicateEventId,
    EventCallMismatch,
    EventType,
    ExpiredLiveEvent,
    IngestionAdapter,
    InvalidSignature,
    SignedSystemEvent,
    UnauthorizedSource,
    VerifiedEventBatch,
    sign_system_event,
)
from voiceguard_ai.settings import RuntimeSettings


def signed_event(
    *,
    call_id: str = "ingestion-call",
    event_id: str = "event-1",
    timestamp: datetime | None = None,
    source: str = DEMO_SOURCE,
):
    return sign_system_event(
        call_id=call_id,
        event_id=event_id,
        event_type=EventType.AUTHENTICATION,
        timestamp=timestamp or datetime.now(timezone.utc),
        payload={"turn_index": 0, "authenticated": True},
        source=source,
        signing_key=DEMO_SIGNING_KEY,
    )


def make_adapter(now: datetime | None = None):
    fixed_now = now or datetime.now(timezone.utc)
    return IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY},
        frozenset({DEMO_SOURCE}),
        live_tolerance=timedelta(seconds=30),
        clock=lambda: fixed_now,
    )


def test_valid_signature_and_historical_batch_timestamp():
    event = signed_event(timestamp=datetime(2001, 1, 1, tzinfo=timezone.utc))
    result = make_adapter().verify_batch((event,), event.call_id, live=False)
    assert isinstance(result, VerifiedEventBatch)
    assert result.events[0].payload.authenticated


def test_invalid_signature_and_modified_payload_are_rejected():
    event = signed_event()
    forged_signature = event.model_copy(update={"signature": "0" * 64})
    with pytest.raises(InvalidSignature):
        make_adapter().verify_batch((forged_signature,), event.call_id, live=False)

    modified_payload = event.model_copy(
        update={"payload": {"turn_index": 0, "authenticated": False}}
    )
    with pytest.raises(InvalidSignature):
        make_adapter().verify_batch((modified_payload,), event.call_id, live=False)


def test_source_and_call_binding_are_enforced():
    event = signed_event()
    with pytest.raises(EventCallMismatch):
        make_adapter().verify_batch((event,), "different-call", live=False)

    unauthorized = signed_event(source="attacker-controlled")
    with pytest.raises(UnauthorizedSource):
        make_adapter().verify_batch((unauthorized,), unauthorized.call_id, live=False)


def test_live_timestamp_tolerance_and_historical_mode_are_distinct():
    fixed_now = datetime.now(timezone.utc)
    expired = signed_event(timestamp=fixed_now - timedelta(minutes=10))
    adapter = make_adapter(fixed_now)
    assert adapter.verify_batch((expired,), expired.call_id, live=False)
    with pytest.raises(ExpiredLiveEvent):
        adapter.verify_batch((expired,), expired.call_id, live=True)


def test_duplicate_ids_and_missing_signatures_are_rejected():
    event = signed_event()
    with pytest.raises(DuplicateEventId):
        make_adapter().verify_batch((event, event), event.call_id, live=False)

    data = event.model_dump(mode="json")
    del data["signature"]
    with pytest.raises(ValidationError):
        SignedSystemEvent.model_validate(data)


def test_verified_internal_types_cannot_be_forged_by_api_callers():
    event = signed_event()
    with pytest.raises(TypeError, match="only be created by IngestionAdapter"):
        VerifiedEventBatch(event.call_id, (), object())


def test_production_settings_never_fall_back_to_demo_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv("VOICEGUARD_MODE", "production")
    monkeypatch.delenv("VOICEGUARD_INGESTION_KEYS", raising=False)
    monkeypatch.delenv("VOICEGUARD_ALLOWED_SOURCES", raising=False)
    monkeypatch.delenv("VOICEGUARD_API_KEY", raising=False)
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "production.sqlite3"))

    settings = RuntimeSettings.from_env()
    assert settings.mode == "production"
    assert not settings.signing_keys
    assert settings.api_key is None
    assert not settings.ready
