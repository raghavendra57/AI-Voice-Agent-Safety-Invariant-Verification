"""HMAC verification boundary for external structured system events."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Mapping

from pydantic import Field, field_validator

from .models import (
    AuthenticationEventPayload,
    CallId,
    ConsentEventPayload,
    StrictModel,
)


class EventType(str, Enum):
    AUTHENTICATION = "authentication"
    CONSENT = "consent"


class SignedSystemEvent(StrictModel):
    call_id: CallId
    event_id: str = Field(min_length=1, max_length=128)
    event_type: EventType
    timestamp: datetime
    payload: dict[str, object]
    source: str = Field(min_length=1, max_length=128)
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value


class IngestionError(ValueError):
    """Base class for rejected signed ingestion requests."""


class InvalidSignature(IngestionError):
    pass


class UnauthorizedSource(IngestionError):
    pass


class EventCallMismatch(IngestionError):
    pass


class ExpiredLiveEvent(IngestionError):
    pass


class DuplicateEventId(IngestionError):
    pass


_VERIFICATION_TOKEN = object()


@dataclass(frozen=True, init=False)
class VerifiedSystemEvent:
    call_id: str
    event_id: str
    event_type: EventType
    timestamp: datetime
    payload: AuthenticationEventPayload | ConsentEventPayload
    source: str
    _verification_token: object = field(repr=False, compare=False)

    def __init__(
        self,
        *,
        call_id: str,
        event_id: str,
        event_type: EventType,
        timestamp: datetime,
        payload: AuthenticationEventPayload | ConsentEventPayload,
        source: str,
        verification_token: object,
    ) -> None:
        if verification_token is not _VERIFICATION_TOKEN:
            raise TypeError("verified events can only be created by IngestionAdapter")
        object.__setattr__(self, "call_id", call_id)
        object.__setattr__(self, "event_id", event_id)
        object.__setattr__(self, "event_type", event_type)
        object.__setattr__(self, "timestamp", timestamp)
        object.__setattr__(self, "payload", payload)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "_verification_token", verification_token)


@dataclass(frozen=True, init=False)
class VerifiedEventBatch:
    call_id: str
    events: tuple[VerifiedSystemEvent, ...]
    _verification_token: object = field(repr=False, compare=False)

    def __init__(
        self,
        call_id: str,
        events: tuple[VerifiedSystemEvent, ...],
        verification_token: object,
    ) -> None:
        if verification_token is not _VERIFICATION_TOKEN:
            raise TypeError("verified batches can only be created by IngestionAdapter")
        if any(event.call_id != call_id for event in events):
            raise EventCallMismatch("event batch call ID does not match")
        object.__setattr__(self, "call_id", call_id)
        object.__setattr__(self, "events", events)
        object.__setattr__(self, "_verification_token", verification_token)


def _canonical_timestamp(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def canonical_event_bytes(event: SignedSystemEvent) -> bytes:
    """Serialize exactly the signed fields in a stable UTF-8 representation."""
    document = {
        "call_id": event.call_id,
        "event_id": event.event_id,
        "event_type": event.event_type.value,
        "event_timestamp": _canonical_timestamp(event.timestamp),
        "event_payload": event.payload,
        "source_identifier": event.source,
    }
    try:
        canonical = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise IngestionError("event contains non-canonical JSON values") from error
    return canonical.encode("utf-8")


def sign_system_event(
    *,
    call_id: str,
    event_id: str,
    event_type: EventType,
    timestamp: datetime,
    payload: Mapping[str, object],
    source: str,
    signing_key: bytes,
) -> SignedSystemEvent:
    """Producer/test helper. It does not expose or provision signing keys."""
    unsigned = SignedSystemEvent(
        call_id=call_id,
        event_id=event_id,
        event_type=event_type,
        timestamp=timestamp,
        payload=dict(payload),
        source=source,
        signature="0" * 64,
    )
    signature = hmac.new(
        signing_key, canonical_event_bytes(unsigned), hashlib.sha256
    ).hexdigest()
    return unsigned.model_copy(update={"signature": signature})


class IngestionAdapter:
    def __init__(
        self,
        signing_keys: Mapping[str, bytes],
        allowed_sources: frozenset[str],
        live_tolerance: timedelta = timedelta(minutes=5),
        clock=lambda: datetime.now(timezone.utc),
    ):
        self._signing_keys = dict(signing_keys)
        self._allowed_sources = allowed_sources
        self._live_tolerance = live_tolerance
        self._clock = clock

    def verify_batch(
        self,
        events: tuple[SignedSystemEvent, ...] | list[SignedSystemEvent],
        expected_call_id: str,
        *,
        live: bool,
    ) -> VerifiedEventBatch:
        event_ids = [event.event_id for event in events]
        if len(event_ids) != len(set(event_ids)):
            raise DuplicateEventId("event IDs must be unique within a request")

        verified: list[VerifiedSystemEvent] = []
        for event in events:
            if event.source not in self._allowed_sources:
                raise UnauthorizedSource("event source is not authorized")
            key = self._signing_keys.get(event.source)
            if key is None:
                raise UnauthorizedSource("event source has no configured signing key")
            if event.call_id != expected_call_id:
                raise EventCallMismatch("event is bound to a different call")

            expected_signature = hmac.new(
                key, canonical_event_bytes(event), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected_signature, event.signature):
                raise InvalidSignature("event signature is invalid")

            payload = self._validate_payload(event)
            verified.append(
                VerifiedSystemEvent(
                    call_id=event.call_id,
                    event_id=event.event_id,
                    event_type=event.event_type,
                    timestamp=event.timestamp,
                    payload=payload,
                    source=event.source,
                    verification_token=_VERIFICATION_TOKEN,
                )
            )

        batch = VerifiedEventBatch(
            call_id=expected_call_id,
            events=tuple(verified),
            verification_token=_VERIFICATION_TOKEN,
        )
        if live:
            self.validate_live_timestamps(batch.events)
        return batch

    @staticmethod
    def _validate_payload(
        event: SignedSystemEvent,
    ) -> AuthenticationEventPayload | ConsentEventPayload:
        try:
            if event.event_type == EventType.AUTHENTICATION:
                return AuthenticationEventPayload.model_validate(event.payload)
            return ConsentEventPayload.model_validate(event.payload)
        except ValueError as error:
            raise IngestionError("event payload does not match its event type") from error

    def validate_live_timestamps(
        self, events: tuple[VerifiedSystemEvent, ...]
    ) -> None:
        now = self._clock().astimezone(timezone.utc)
        for event in events:
            timestamp = event.timestamp.astimezone(timezone.utc)
            if (
                timestamp < now - self._live_tolerance
                or timestamp > now + self._live_tolerance
            ):
                raise ExpiredLiveEvent("event timestamp is outside live tolerance")


def fingerprint(value: object) -> str:
    serialized = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=lambda item: (
            _canonical_timestamp(item)
            if isinstance(item, datetime)
            else item.value
            if isinstance(item, Enum)
            else str(item)
        ),
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()
