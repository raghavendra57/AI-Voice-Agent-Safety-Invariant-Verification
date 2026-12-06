from pathlib import Path

import pytest

from voiceguard_ai.audit_service import AuditService
from voiceguard_ai.database import Database, DatabaseProfile
from voiceguard_ai.demo import DEMO_SIGNING_KEY, DEMO_SOURCE
from voiceguard_ai.ingestion import (
    EventType,
    IngestionAdapter,
    fingerprint,
    sign_system_event,
)
from voiceguard_ai.policy_engine import PolicyEngine
from voiceguard_ai.repository import AuditConflict, AuditRepository, EventReplay
from tests.helpers import conversation


ROOT = Path(__file__).resolve().parents[1]


def build_repository(path):
    database = Database(path, busy_timeout_ms=100, retry_count=3)
    configuration = PolicyEngine.from_file(ROOT / "config" / "policies.json").configuration
    return database, AuditRepository(database, configuration), configuration


def empty_batch(call_id):
    return IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    ).verify_batch((), call_id, live=False)


def audit_result(call_id, transcript_text="Hello."):
    transcript = conversation(call_id, ("customer", transcript_text))
    engine = AuditService(
        PolicyEngine.from_file(ROOT / "config" / "policies.json")
    )
    return engine.audit(transcript), transcript


def test_audit_persists_across_reopen_and_idempotent_retries(tmp_path):
    path = tmp_path / "persistent.sqlite3"
    database, repository, configuration = build_repository(path)
    result, transcript = audit_result("persistent-call")
    event = sign_system_event(
        call_id=result.call_id,
        event_id="persistent-retry-event",
        event_type=EventType.AUTHENTICATION,
        timestamp=transcript.turns[0].timestamp,
        payload={"turn_index": 0, "authenticated": True},
        source=DEMO_SOURCE,
        signing_key=DEMO_SIGNING_KEY,
    )
    batch = IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    ).verify_batch((event,), result.call_id, live=False)
    input_hash = fingerprint(transcript.model_dump(mode="json"))

    first = repository.save(result, input_hash, 2.5, batch)
    repeated = repository.save(result, input_hash, 2.5, batch)
    assert first.created
    assert not repeated.created
    assert repeated.result == first.result

    reopened = Database(path)
    reopened_repository = AuditRepository(reopened, configuration)
    assert reopened_repository.get(result.call_id) == result
    assert reopened_repository.metrics()["total_audits"] == 1


def test_conflicting_payload_for_same_idempotency_key_is_rejected(tmp_path):
    _, repository, _ = build_repository(tmp_path / "conflict.sqlite3")
    result, _ = audit_result("same-call", "First payload.")
    repository.save(result, "a" * 64, 1.0, empty_batch(result.call_id))
    with pytest.raises(AuditConflict):
        repository.save(
            result, "b" * 64, 1.0, empty_batch(result.call_id)
        )
    assert repository.metrics()["total_audits"] == 1


def test_event_replay_is_global_but_failed_audit_is_atomic(tmp_path):
    database, repository, _ = build_repository(tmp_path / "replay.sqlite3")
    adapter = IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    )
    saved_results = []
    for call_id in ("first-call", "second-call"):
        result, transcript = audit_result(call_id)
        event = sign_system_event(
            call_id=call_id,
            event_id="globally-reused-event",
            event_type=EventType.AUTHENTICATION,
            timestamp=transcript.turns[0].timestamp,
            payload={"turn_index": 0, "authenticated": True},
            source=DEMO_SOURCE,
            signing_key=DEMO_SIGNING_KEY,
        )
        batch = adapter.verify_batch((event,), call_id, live=False)
        try:
            repository.save(
                result,
                fingerprint({"call": call_id}),
                1.0,
                batch,
            )
            saved_results.append(call_id)
        except EventReplay:
            pass

    assert saved_results == ["first-call"]
    assert repository.metrics()["total_audits"] == 1
    table_counts = database.read(
        lambda connection: tuple(
            connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "policy_versions",
                "audits",
                "audit_processing",
                "verified_event_ids",
            )
        )
    )
    assert table_counts == (1, 1, 1, 1)


def test_redacted_only_evidence_is_stored_and_sql_uses_bound_values(tmp_path):
    database, repository, _ = build_repository(tmp_path / "redacted.sqlite3")
    transcript = conversation(
        "redacted-call",
        ("agent", "Please share your OTP 123456."),
    )
    result = AuditService(
        PolicyEngine.from_file(ROOT / "config" / "policies.json")
    ).audit(transcript)
    assert result.violations
    repository.save(
        result,
        fingerprint(transcript.model_dump(mode="json")),
        1.0,
        empty_batch(result.call_id),
    )

    def stored_values(connection):
        return [
            row[0]
            for table, column in (
                ("audits", "call_id"),
                ("audits", "review_reasons_json"),
                ("policy_violations", "evidence"),
                ("policy_violations", "explanation"),
                ("policy_violations", "recommended_action"),
            )
            for row in connection.execute(f"SELECT {column} FROM {table}")
        ]

    serialized = " ".join(database.read(stored_values))
    assert "123456" not in serialized
    assert "Please share your OTP 123456." not in serialized
    assert repository.get("redacted-call' OR 1=1 --") is None

    integrity = database.read(
        lambda connection: connection.execute("PRAGMA integrity_check").fetchone()[0]
    )
    assert integrity == "ok"


def test_database_reuses_bounded_connections_and_exposes_opt_in_timings(tmp_path):
    profile = DatabaseProfile()
    with Database(
        tmp_path / "profiled.sqlite3",
        profile=profile,
        max_connections=2,
    ) as database:
        database.read(lambda connection: connection.execute("SELECT 1").fetchone())
        database.read(lambda connection: connection.execute("SELECT 2").fetchone())

        before_close = profile.snapshot()
        assert before_close["connection_creation_count"] == 1
        assert before_close["connection_reuse_count"] == 1
        assert before_close["read_query_count"] == 2
        assert before_close["read_commit_count"] == 2

    assert profile.snapshot()["connection_close_count"] == 1
