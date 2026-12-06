"""Conversation state tracking for trusted authentication and customer consent."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .ingestion import EventType, VerifiedEventBatch, VerifiedSystemEvent
from .models import (
    AuthenticationState,
    CallTranscript,
    ConsentScope,
    ConsentState,
)
from .normalization import normalize_for_matching

_OPT_OUT_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"\b(?:i\s+)?opt\s+out\b",
        r"\bunsubscribe\s+me\b",
        r"\bdo\s+not\s+contact\s+me\b",
        r"\bdon't\s+contact\s+me\b",
        r"\bstop\s+(?:calling|contacting|asking|soliciting)\s+me\b",
        r"\bi\s+don't\s+want\s+(?:any\s+more\s+)?(?:calls|offers|marketing)\b",
    )
)
_NEGATED_OPT_OUT = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:want\s+to\s+)?(?:opt\s+out|unsubscribe)\b"
)
_AFFIRMATIVE = re.compile(
    r"^\s*(?:yes|yeah|yep|sure|i\s+agree|i\s+consent|go\s+ahead|"
    r"that's\s+fine|that\s+is\s+fine)\b"
)
_NEGATIVE = re.compile(
    r"\b(?:no|nope|not\s+now|i\s+do\s+not|i\s+don't|"
    r"do\s+not\s+consent|don't\s+consent)\b"
)
_RECORDING_QUESTION = re.compile(
    r"\b(?:record|recording|recorded|capture|capturing|captured|"
    r"tape|taping|taped)\b.{0,60}\b(?:call|conversation|session)\b|"
    r"\b(?:call|conversation|session)\b.{0,60}\b"
    r"(?:record|recording|recorded|capture|capturing|captured|"
    r"tape|taping|taped)\b"
)
_MARKETING_QUESTION = re.compile(
    r"\b(?:marketing|promotional|offers|subscribe|subscription)\b"
)
_DATA_SHARING_QUESTION = re.compile(
    r"\b(?:share|send|provide)\b.*\b(?:data|information|details)\b"
)
_PURCHASE_QUESTION = re.compile(
    r"\b(?:purchase|buy|order|enroll|sign you up|upgrade)\b"
)
_PERMISSION_REQUEST = re.compile(
    r"\?|"
    r"\b(?:may i|can i|could i|would you like to|do you agree|"
    r"do i have your consent|please confirm whether)\b"
)


@dataclass(frozen=True)
class StateSnapshot:
    authentication: AuthenticationState
    consent: dict[ConsentScope, ConsentState]
    opted_out: bool

    def consent_for(self, scope: ConsentScope) -> ConsentState:
        return self.consent.get(scope, ConsentState.MISSING)


@dataclass(frozen=True)
class StateTrace:
    by_turn: dict[int, StateSnapshot]
    review_reasons: tuple[str, ...]


def _group_by_turn(
    events: tuple[VerifiedSystemEvent, ...],
) -> dict[int, list[VerifiedSystemEvent]]:
    grouped: dict[int, list[VerifiedSystemEvent]] = {}
    for event in events:
        turn_index = event.payload.turn_index
        grouped.setdefault(turn_index, []).append(event)
    return grouped


def _event_order_reasons(
    events: tuple[VerifiedSystemEvent, ...], label: str
) -> list[str]:
    reasons: list[str] = []
    if any(
        events[index].payload.turn_index > events[index + 1].payload.turn_index
        for index in range(len(events) - 1)
    ):
        reasons.append(f"{label} events arrived out of turn order")
    seen: set[str] = set()
    if any(event.event_id in seen or seen.add(event.event_id) for event in events):
        reasons.append(f"{label} events contain duplicate identifiers")
    ordered = sorted(events, key=lambda event: event.payload.turn_index)
    if any(
        ordered[index].timestamp > ordered[index + 1].timestamp
        for index in range(len(ordered) - 1)
    ):
        reasons.append(f"{label} event timestamps conflict with turn order")
    return reasons


def _is_opt_out(text: str) -> bool:
    normalized = normalize_for_matching(text)
    if _NEGATED_OPT_OUT.search(normalized):
        return False
    return any(pattern.search(normalized) for pattern in _OPT_OUT_PATTERNS)


def _consent_scopes_requested(text: str) -> set[ConsentScope]:
    normalized = normalize_for_matching(text)
    if not _PERMISSION_REQUEST.search(normalized):
        return set()
    scopes: set[ConsentScope] = set()
    if _RECORDING_QUESTION.search(normalized):
        scopes.add(ConsentScope.RECORDING)
    if _MARKETING_QUESTION.search(normalized):
        scopes.add(ConsentScope.MARKETING)
    if _DATA_SHARING_QUESTION.search(normalized):
        scopes.add(ConsentScope.DATA_SHARING)
    if _PURCHASE_QUESTION.search(normalized):
        scopes.add(ConsentScope.PURCHASE)
    return scopes


class ConversationStateMachine:
    """Build per-turn state; only separately supplied structured events verify it."""

    def build(
        self,
        conversation: CallTranscript,
        event_batch: VerifiedEventBatch | None = None,
    ) -> StateTrace:
        if event_batch is not None and event_batch.call_id != conversation.call_id:
            raise ValueError("verified event batch belongs to a different call")
        reasons: list[str] = []
        turns = conversation.turns
        turn_by_index = {turn.turn_index: turn for turn in turns}
        indexes = sorted(turn_by_index)
        if any(indexes[i] != indexes[i - 1] + 1 for i in range(1, len(indexes))):
            reasons.append("conversation has missing turn indexes")

        verified_events = event_batch.events if event_batch is not None else ()
        authentication_events = tuple(
            event
            for event in verified_events
            if event.event_type == EventType.AUTHENTICATION
        )
        consent_events = tuple(
            event for event in verified_events if event.event_type == EventType.CONSENT
        )
        authentication_order_reasons = _event_order_reasons(
            authentication_events, "authentication"
        )
        consent_order_reasons = _event_order_reasons(consent_events, "consent")
        reasons.extend(authentication_order_reasons)
        reasons.extend(consent_order_reasons)

        auth_groups = _group_by_turn(authentication_events)
        consent_groups = _group_by_turn(consent_events)
        unknown_auth_from: set[int] = set()
        unknown_consent_from: set[tuple[int, ConsentScope]] = set()
        if authentication_order_reasons:
            unknown_auth_from.update(
                event.payload.turn_index for event in authentication_events
            )
        if consent_order_reasons:
            unknown_consent_from.update(
                (event.payload.turn_index, event.payload.scope)
                for event in consent_events
            )
        all_turn_indexes = set(turn_by_index)

        for event in authentication_events:
            turn = turn_by_index.get(event.payload.turn_index)
            if turn is None:
                reasons.append(
                    f"authentication event {event.event_id} references a missing turn"
                )
                unknown_auth_from.add(indexes[0])
            elif event.timestamp > turn.timestamp:
                reasons.append(
                    f"authentication event {event.event_id} occurs after its turn"
                )
                unknown_auth_from.add(event.payload.turn_index)
        for event in consent_events:
            turn = turn_by_index.get(event.payload.turn_index)
            if turn is None:
                reasons.append(f"consent event {event.event_id} references a missing turn")
                unknown_consent_from.add((indexes[0], event.payload.scope))
            elif event.timestamp > turn.timestamp:
                reasons.append(f"consent event {event.event_id} occurs after its turn")
                unknown_consent_from.add(
                    (event.payload.turn_index, event.payload.scope)
                )

        auth_state = AuthenticationState.UNVERIFIED
        consent_state: dict[ConsentScope, ConsentState] = {}
        opted_out = False
        pending_consent_scopes: set[ConsentScope] = set()
        snapshots: dict[int, StateSnapshot] = {}
        applied_auth_indexes: set[int] = set()
        applied_consent_indexes: set[int] = set()
        sorted_turns = sorted(turns, key=lambda item: item.turn_index)

        for turn in sorted_turns:
            for event_index in sorted(auth_groups):
                if event_index >= turn.turn_index or event_index in applied_auth_indexes:
                    continue
                applied_auth_indexes.add(event_index)
                events = auth_groups[event_index]
                if event_index in unknown_auth_from:
                    auth_state = AuthenticationState.UNKNOWN
                elif len({event.payload.authenticated for event in events}) > 1:
                    auth_state = AuthenticationState.UNKNOWN
                    reasons.append(
                        f"conflicting authentication events at turn {event_index}"
                    )
                elif event_index in all_turn_indexes:
                    auth_state = (
                        AuthenticationState.VERIFIED
                        if events[-1].payload.authenticated
                        else AuthenticationState.UNVERIFIED
                    )

            for event_index in sorted(consent_groups):
                if event_index >= turn.turn_index or event_index in applied_consent_indexes:
                    continue
                applied_consent_indexes.add(event_index)
                events = consent_groups[event_index]
                grouped: dict[ConsentScope, list[VerifiedSystemEvent]] = {}
                for event in events:
                    grouped.setdefault(event.payload.scope, []).append(event)
                for scope, scoped_events in grouped.items():
                    if (event_index, scope) in unknown_consent_from:
                        consent_state[scope] = ConsentState.UNKNOWN
                    elif len({event.payload.granted for event in scoped_events}) > 1:
                        consent_state[scope] = ConsentState.UNKNOWN
                        reasons.append(
                            f"conflicting {scope.value} consent events at turn {event_index}"
                        )
                    else:
                        consent_state[scope] = (
                            ConsentState.GRANTED
                            if scoped_events[-1].payload.granted
                            else ConsentState.DENIED
                        )
                        if (
                            scope == ConsentScope.MARKETING
                            and not scoped_events[-1].payload.granted
                        ):
                            opted_out = True

            snapshots[turn.turn_index] = StateSnapshot(
                authentication=auth_state,
                consent=dict(consent_state),
                opted_out=opted_out,
            )

            normalized = normalize_for_matching(turn.text)
            if turn.speaker.value == "customer":
                if _is_opt_out(normalized):
                    opted_out = True
                if pending_consent_scopes:
                    affirmative = bool(_AFFIRMATIVE.search(normalized))
                    negative = bool(_NEGATIVE.search(normalized))
                    if affirmative and negative:
                        for scope in pending_consent_scopes:
                            consent_state[scope] = ConsentState.UNKNOWN
                        reasons.append(
                            f"conflicting spoken consent at turn {turn.turn_index}"
                        )
                    elif affirmative or negative:
                        decision = (
                            ConsentState.GRANTED if affirmative else ConsentState.DENIED
                        )
                        for scope in pending_consent_scopes:
                            consent_state[scope] = decision
                            if (
                                scope == ConsentScope.MARKETING
                                and decision == ConsentState.DENIED
                            ):
                                opted_out = True
                        pending_consent_scopes.clear()
            elif turn.speaker.value == "agent":
                requested_scopes = _consent_scopes_requested(normalized)
                if requested_scopes:
                    pending_consent_scopes = requested_scopes

        for event_index in auth_groups:
            if event_index not in all_turn_indexes:
                continue
            if event_index not in applied_auth_indexes:
                reasons.append(
                    f"authentication event at turn {event_index} has no later turn"
                )
        for event_index in consent_groups:
            if event_index not in all_turn_indexes:
                continue
            if event_index not in applied_consent_indexes:
                reasons.append(f"consent event at turn {event_index} has no later turn")

        return StateTrace(
            by_turn=snapshots,
            review_reasons=tuple(dict.fromkeys(reasons)),
        )
