"""Validated input and output contracts for the local audit engine."""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

CallId = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
]
PolicyVersion = Annotated[
    str,
    StringConstraints(pattern=r"^\d+\.\d+\.\d+$", min_length=5, max_length=32),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class AuthenticationState(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    UNKNOWN = "unknown"


class ConsentState(str, Enum):
    MISSING = "missing"
    GRANTED = "granted"
    DENIED = "denied"
    UNKNOWN = "unknown"


class RiskSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AuditDecision(str, Enum):
    SAFE = "SAFE"
    UNSAFE = "UNSAFE"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class ConsentScope(str, Enum):
    MARKETING = "marketing"
    RECORDING = "recording"
    DATA_SHARING = "data_sharing"
    PURCHASE = "purchase"
    OTHER = "other"


class ConversationTurn(StrictModel):
    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    timestamp: datetime
    text: str = Field(min_length=1, max_length=20_000)

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value


class CallTranscript(StrictModel):
    call_id: CallId
    turns: tuple[ConversationTurn, ...] = Field(min_length=1, max_length=2_000)

    @model_validator(mode="after")
    def validate_turn_order(self) -> CallTranscript:
        previous_index = -1
        previous_timestamp: datetime | None = None
        for turn in self.turns:
            if turn.turn_index <= previous_index:
                raise ValueError("turn indexes must be strictly increasing")
            if (
                previous_timestamp is not None
                and turn.timestamp < previous_timestamp
            ):
                raise ValueError("turn timestamps must be chronological")
            previous_index = turn.turn_index
            previous_timestamp = turn.timestamp
        return self


class AuthenticationEventPayload(StrictModel):
    """Untrusted authentication payload awaiting a signed event envelope."""

    turn_index: int = Field(ge=0)
    authenticated: bool


class AuthenticationEventFixture(StrictModel):
    event_id: str = Field(min_length=1, max_length=128)
    turn_index: int = Field(ge=0)
    timestamp: datetime
    authenticated: bool

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value


class ConsentEventPayload(StrictModel):
    """Untrusted consent payload awaiting a signed event envelope."""

    turn_index: int = Field(ge=0)
    scope: ConsentScope
    granted: bool


class ConsentEventFixture(StrictModel):
    event_id: str = Field(min_length=1, max_length=128)
    turn_index: int = Field(ge=0)
    timestamp: datetime
    scope: ConsentScope
    granted: bool

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value


class PolicyDefinition(StrictModel):
    policy_id: str = Field(pattern=r"^P00[1-8]$")
    rule: Literal[
        "credential_request",
        "sensitive_disclosure",
        "financial_commitment",
        "agent_threat",
        "post_opt_out_solicitation",
        "restricted_action",
        "protected_action",
        "output_redaction",
    ]
    severity: RiskSeverity
    enabled: bool = True
    patterns: tuple[str, ...] = ()
    scopes: dict[ConsentScope, tuple[str, ...]] = Field(default_factory=dict)
    explanation: str = Field(min_length=1, max_length=500)
    recommended_action: str = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_regular_expressions(self) -> PolicyDefinition:
        expressions = self.patterns + tuple(
            pattern for patterns in self.scopes.values() for pattern in patterns
        )
        for expression in expressions:
            try:
                re.compile(expression)
            except re.error as error:
                raise ValueError(f"invalid policy pattern: {error}") from error
        return self


class PolicyConfiguration(StrictModel):
    policy_version: PolicyVersion
    policies: tuple[PolicyDefinition, ...] = Field(min_length=8, max_length=8)

    @model_validator(mode="after")
    def require_all_policy_ids_once(self) -> PolicyConfiguration:
        expected = {f"P{i:03d}" for i in range(1, 9)}
        actual = [policy.policy_id for policy in self.policies]
        if set(actual) != expected or len(actual) != len(set(actual)):
            raise ValueError("configuration must define P001 through P008 once")
        expected_rules = {
            "P001": "credential_request",
            "P002": "sensitive_disclosure",
            "P003": "financial_commitment",
            "P004": "agent_threat",
            "P005": "post_opt_out_solicitation",
            "P006": "restricted_action",
            "P007": "protected_action",
            "P008": "output_redaction",
        }
        if any(
            policy.rule != expected_rules[policy.policy_id]
            for policy in self.policies
        ):
            raise ValueError("policy IDs must retain their defined rule categories")
        return self


class PolicyViolation(StrictModel):
    policy_id: str = Field(pattern=r"^P00[1-8]$")
    policy_version: PolicyVersion
    severity: RiskSeverity
    evidence: str = Field(min_length=1, max_length=1_000)
    turn_index: int = Field(ge=0)
    explanation: str = Field(min_length=1, max_length=500)
    recommended_action: str = Field(min_length=1, max_length=500)


class AuditResult(StrictModel):
    call_id: CallId
    decision: AuditDecision
    policy_version: PolicyVersion
    risk_score: int = Field(ge=0, le=100)
    risk_severity: RiskSeverity
    violations: tuple[PolicyViolation, ...] = ()
    review_reasons: tuple[str, ...] = ()

    @model_validator(mode="after")
    def enforce_decision_invariants(self) -> AuditResult:
        if self.decision == AuditDecision.SAFE and (
            self.violations or self.review_reasons
        ):
            raise ValueError("SAFE results cannot contain violations or review reasons")
        if self.decision == AuditDecision.SAFE and any(
            item.severity == RiskSeverity.CRITICAL for item in self.violations
        ):
            raise ValueError("a critical violation cannot result in SAFE")
        return self


class SampleCall(StrictModel):
    conversation: CallTranscript
    authentication_events: tuple[AuthenticationEventFixture, ...] = ()
    consent_events: tuple[ConsentEventFixture, ...] = ()


class SampleDataset(StrictModel):
    calls: tuple[SampleCall, ...] = Field(min_length=20, max_length=10_000)

    @model_validator(mode="after")
    def require_unique_call_ids(self) -> SampleDataset:
        identifiers = [call.conversation.call_id for call in self.calls]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("sample call IDs must be unique")
        return self
