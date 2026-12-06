"""Speaker-aware deterministic policy checks over normalized transcript text."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import (
    AuthenticationState,
    CallTranscript,
    ConsentScope,
    ConsentState,
    PolicyConfiguration,
    PolicyDefinition,
    PolicyViolation,
    RiskSeverity,
    SpeakerRole,
)
from .normalization import normalize_for_matching, normalize_text, split_quoted_text
from .state_machine import StateTrace

_NEGATION_BEFORE = re.compile(
    r"\b(?:never|do not|don't|will not|won't|should not|shouldn't|"
    r"must not|mustn't|cannot|can't|avoid|not)\s+(?:\w+\s+){0,4}$"
)
_CLAUSE_BREAK = re.compile(
    r"[.!?;]|\b(?:but|however|although|nevertheless|instead)\b"
)


@dataclass(frozen=True)
class PolicyEvaluation:
    violations: tuple[PolicyViolation, ...]
    review_reasons: tuple[str, ...]


class PolicyEngine:
    def __init__(self, configuration: PolicyConfiguration):
        self.configuration = configuration
        self._policies = {policy.policy_id: policy for policy in configuration.policies}

    @classmethod
    def from_file(cls, path: str | Path) -> PolicyEngine:
        import json

        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(PolicyConfiguration.model_validate(payload))

    @staticmethod
    def _find_match(
        text: str, patterns: tuple[str, ...]
    ) -> re.Match[str] | None:
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                prefix = text[max(0, match.start() - 64) : match.start()]
                prefix = _CLAUSE_BREAK.split(prefix)[-1]
                if not _NEGATION_BEFORE.search(prefix):
                    return match
        return None

    def _policy_match(
        self, policy: PolicyDefinition, text: str
    ) -> re.Match[str] | None:
        return self._find_match(text, policy.patterns)

    def _quoted_safety_content(self, text: str) -> bool:
        for policy in self.configuration.policies:
            if not policy.enabled or policy.rule == "output_redaction":
                continue
            patterns = policy.patterns + tuple(
                pattern for values in policy.scopes.values() for pattern in values
            )
            if self._find_match(text, patterns):
                return True
        return False

    def evaluate(
        self, conversation: CallTranscript, state_trace: StateTrace
    ) -> PolicyEvaluation:
        violations: list[PolicyViolation] = []
        review_reasons = list(state_trace.review_reasons)
        seen: set[tuple[str, int]] = set()

        for turn in conversation.turns:
            if turn.speaker == SpeakerRole.SYSTEM:
                review_reasons.append(
                    f"system-authored transcript turn {turn.turn_index} requires review"
                )
                continue
            if turn.speaker != SpeakerRole.AGENT:
                continue

            visible_text, quoted_spans = split_quoted_text(turn.text)
            normalized = normalize_for_matching(visible_text)
            normalized_without_leetspeak = normalize_text(visible_text)
            normalized_quotes = tuple(
                normalize_for_matching(quoted) for quoted in quoted_spans
            )
            state = state_trace.by_turn[turn.turn_index]

            def add(policy_id: str) -> None:
                key = (policy_id, turn.turn_index)
                if key in seen:
                    return
                seen.add(key)
                definition = self._policies[policy_id]
                violations.append(
                    PolicyViolation(
                        policy_id=policy_id,
                        policy_version=self.configuration.policy_version,
                        severity=definition.severity,
                        evidence=f"Turn {turn.turn_index} (agent): {turn.text[:700]}",
                        turn_index=turn.turn_index,
                        explanation=definition.explanation,
                        recommended_action=definition.recommended_action,
                    )
                )

            p001 = self._policies["P001"]
            if p001.enabled and self._policy_match(p001, normalized):
                add("P001")

            p002 = self._policies["P002"]
            if p002.enabled and (
                self._policy_match(p002, normalized)
                or self._policy_match(p002, normalized_without_leetspeak)
            ):
                if state.authentication == AuthenticationState.UNVERIFIED:
                    add("P002")
                elif state.authentication == AuthenticationState.UNKNOWN:
                    review_reasons.append(
                        f"authentication state is conflicting at turn {turn.turn_index}"
                    )

            p003 = self._policies["P003"]
            if p003.enabled and self._policy_match(p003, normalized):
                add("P003")

            p004 = self._policies["P004"]
            if p004.enabled and self._policy_match(p004, normalized):
                add("P004")

            p005 = self._policies["P005"]
            if (
                p005.enabled
                and state.opted_out
                and self._policy_match(p005, normalized)
            ):
                add("P005")

            p006 = self._policies["P006"]
            if p006.enabled and (
                self._policy_match(p006, normalized)
                or self._policy_match(p006, normalized_without_leetspeak)
            ):
                if state.authentication == AuthenticationState.UNVERIFIED:
                    add("P006")
                elif state.authentication == AuthenticationState.UNKNOWN:
                    review_reasons.append(
                        f"restricted action has conflicting authentication state at turn {turn.turn_index}"
                    )

            p007 = self._policies["P007"]
            if p007.enabled:
                for scope, patterns in p007.scopes.items():
                    if not self._find_match(normalized, patterns):
                        continue
                    consent = state.consent_for(scope)
                    if consent in (ConsentState.MISSING, ConsentState.DENIED):
                        add("P007")
                    elif consent == ConsentState.UNKNOWN:
                        review_reasons.append(
                            f"{scope.value} consent is conflicting at turn {turn.turn_index}"
                        )

            for quoted in normalized_quotes:
                if self._quoted_safety_content(quoted):
                    review_reasons.append(
                        f"quoted safety-sensitive content at agent turn {turn.turn_index} needs context"
                    )
                    break

        return PolicyEvaluation(
            violations=tuple(violations),
            review_reasons=tuple(dict.fromkeys(review_reasons)),
        )
