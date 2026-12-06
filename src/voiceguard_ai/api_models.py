"""HTTP request and response schemas."""

from __future__ import annotations

from pydantic import Field

from .ingestion import SignedSystemEvent
from .models import (
    AuditResult,
    CallTranscript,
    PolicyViolation,
    StrictModel,
)


class AuditRequest(StrictModel):
    conversation: CallTranscript
    events: tuple[SignedSystemEvent, ...] = Field(max_length=500)


class AuditBatchRequest(StrictModel):
    items: tuple[AuditRequest, ...] = Field(min_length=1, max_length=10_000)


class AuditBatchResponse(StrictModel):
    results: tuple[AuditResult, ...]


class AuditPage(StrictModel):
    items: tuple[AuditResult, ...]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class ViolationItem(StrictModel):
    call_id: str
    violation: PolicyViolation


class ViolationPage(StrictModel):
    items: tuple[ViolationItem, ...]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class MetricsResponse(StrictModel):
    total_audits: int = Field(ge=0)
    decisions: dict[str, int]
    total_violations: int = Field(ge=0)
    violations_by_policy: dict[str, int]


class HealthResponse(StrictModel):
    status: str
    ready: bool
    mode: str
