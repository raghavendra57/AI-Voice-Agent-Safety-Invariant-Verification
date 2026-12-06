# Yubi Engineering Campus Challenge - Problem 4

## VoiceGuard AI: AI Voice Agent Safety & Invariant Verification

**Candidate:** Harshini Mandava  
**Institution:** VIT-AP University  
**Roll number:** `23BCE8777`  
**GitHub repository:** `https://github.com/HarshiniMandava/voiceguard-ai`  
**Frozen commit SHA:** `Provided separately with the final submission.`

## Problem definition

Voice agents must prevent unsafe instructions, unauthorized disclosure,
coercive behavior and protected-action execution. VoiceGuard AI audits
transcripts and structured authentication/consent events rather than directly
processing audio. It provides deterministic verification, redacted findings,
persisted audit provenance and a protected monitoring interface.

The P001-P008 policies are proposed demonstration assumptions, not official
Yubi policies. The implementation is an engineering challenge prototype, not a
claim of complete natural-language or real-world production safety.

## Proposed approach

Pydantic validates conversation turns and signed-event requests. The ingestion
adapter verifies HMAC-SHA256 signatures, authorized sources, call binding,
timestamp tolerance and event uniqueness. A verified event token prevents API
callers from forging trusted authentication or consent state.

The speaker-aware state machine separately tracks verified authentication,
consent, opt-out and turn order. The deterministic policy engine evaluates
P001-P008 without passing raw transcript text to an external model. Every
finding is redacted and bound to the policy version. SAFE, UNSAFE and
REVIEW_REQUIRED decisions follow explicit invariants.

## Practical use case

An operator can review a call with pre-authentication disclosure risk,
credential solicitation, unauthorized financial promises, restricted account
actions or missing consent. Historical structured events are audited without
live-clock rejection. Only authorized actions receive verified state.
Supervisors can filter persisted findings and inspect redacted evidence.

## Dashboard and interface

The Streamlit dashboard provides enterprise-style navigation, live backend
metrics, decision and violation charts, searchable audit history, call-detail
inspection, policy cards, benchmark evidence and a verified architecture
diagram. It uses only protected GET endpoints and never stores transcripts or
credentials.

## Architecture and reasoning

```text
Conversation -> FastAPI -> event HMAC/source validation
-> state machine -> policy engine -> invariant verification
-> redacted SQLite persistence -> read API -> Streamlit
```

SQLite uniqueness and idempotency use call ID plus immutable policy and input
fingerprints. `BEGIN IMMEDIATE`, bounded retries and an exclusive connection
pool preserve atomic writes. Event replay is globally constrained by the
verified-event table. Batch and request limits provide bounded processing.

## Safety invariants

SAFE outputs contain no violation or review reason. Critical findings cannot
produce SAFE. Authentication, consent and opt-out state come only from
verification-supported sources. Sensitive output is redacted. Stored findings
retain policy and event provenance, and conflicting payloads cannot silently
reuse an existing call audit.

## Concurrency and edge cases

Concurrent identical retries are expected to create one audit record.
Conflicting payloads receive a conflict response. Invalid signatures,
unauthorized sources, timestamp failures and replay attempts are rejected
without partial persistence. SQLite lock contention has bounded retries.
Database capacity exhaustion, missing configuration and invalid input receive
explicit HTTP errors. Multi-worker SQLite contention may increase tail latency.

## Measured performance

Windows 11, Python 3.12.0, 16 logical CPUs:

| Mode | Workload | Workers | Successful/s | P50/P95/P99 ms |
|---|---:|---:|---:|---|
| Engine | 100k | 1 | 706.386 | 0.784/3.907/8.387 |
| SQLite | 100k | 1 | 191.409 | 3.680/10.694/16.365 |
| In-process API | 10k | 1 | 61.885 | 1707.893/4741.800/6074.851 |

The 100k SQLite run stored 90,912 audits and rejected 9,088 seeded
invalid/replay inputs; it created no duplicates. API latency includes
client-side queueing and is not network latency. These short synthetic
measurements are not sustained production capacity.

Matched 10k one-worker observations showed 681.558 engine, 188.222 persisted,
and 61.885 in-process API successful calls/s after optimization. Historical
comparisons are observational because policy and implementation changed.

## Evaluation and trade-offs

The fresh 24-case and refreshed held-out 18-case authored corpora reported
precision, recall and F1 of 1.000 with zero observed false positives and false
negatives. Small authored corpora do not establish real-world accuracy.
Deterministic rules provide reproducibility and no external model dependency,
but trade recall for false-positive control and require continuous policy
maintenance.

## Scalability at 10x

At 10x synthetic load, likely bottlenecks are SQLite write contention,
connection and transaction scheduling, API queueing, response serialization
and unbounded replay-history growth. Workers do not automatically increase
SQLite throughput; one-worker persistence had better observed tail behavior
than four-worker persistence. The sustained solution should use a separately
measured deployment, queue-based ingestion, database tuning and operational
retention.

## AI assistance audit

AI assistance was used for implementation and investigation. Genuine defects
included a consent pattern matching permission questions as completed
recording, insufficient currency/labeled-personal redaction, confusable
normalization order and benchmark coverage calculations. Each was diagnosed
through tests or reports and corrected with focused regression coverage.
Transcript evidence and secrets were not intentionally included in AI prompts.
AI-generated code was not presumed correct until automated and executable
verification ran.

