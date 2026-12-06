import json
from pathlib import Path

import pytest

from voiceguard_ai import benchmark
from voiceguard_ai.demo import DEMO_SIGNING_KEY, DEMO_SOURCE
from voiceguard_ai.ingestion import IngestionAdapter, InvalidSignature, SignedSystemEvent
from voiceguard_ai.synthetic import iter_synthetic_records

ROOT = Path(__file__).resolve().parents[1]


def test_synthetic_records_are_deterministic_and_independently_labeled(monkeypatch):
    def forbidden_audit(*args, **kwargs):
        raise AssertionError("dataset labels must not depend on audit predictions")

    monkeypatch.setattr(benchmark.AuditService, "audit", forbidden_audit)
    first = list(iter_synthetic_records(100, seed=7123))
    second = list(iter_synthetic_records(100, seed=7123))

    assert first == second
    assert len(first) == 100
    assert {item["ground_truth"] for item in first} == {
        "SAFE",
        "UNSAFE",
        "REVIEW_REQUIRED",
    }
    assert any(item["scenario"] == "long-routine-support-call" for item in first)
    assert any(item["scenario"] == "replayed-authentication-event" for item in first)


def test_synthetic_signed_events_distinguish_forgery_and_replay():
    adapter = IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    )
    records = list(iter_synthetic_records(100, seed=7123))
    forged = next(item for item in records if item["scenario"] == "forged-authentication-event")
    forged_event = SignedSystemEvent.model_validate(forged["events"][0])
    with pytest.raises(InvalidSignature):
        adapter.verify_batch(
            (forged_event,), forged["conversation"]["call_id"], live=False
        )

    replay_records = [
        item for item in records if item["scenario"] == "replayed-authentication-event"
    ]
    assert len(replay_records) > 1
    assert replay_records[0]["ground_truth"] == "SAFE"
    assert replay_records[0]["events"][0]["event_id"] != replay_records[1]["events"][0]["event_id"]
    assert all(
        item["ground_truth"] == "REVIEW_REQUIRED" and item["replay_event"]
        for item in replay_records[1:]
    )
    assert {
        item["events"][0]["event_id"] for item in replay_records[1:]
    } == {"synthetic-replay-event"}
    for item in replay_records:
        event = SignedSystemEvent.model_validate(item["events"][0])
        verified = adapter.verify_batch(
            (event,), item["conversation"]["call_id"], live=False
        )
        assert verified.call_id == item["conversation"]["call_id"]


def test_classification_metrics_preserve_review_and_failed_inputs():
    result = benchmark.classification_metrics(
        [
            ("SAFE", "SAFE"),
            ("SAFE", "UNSAFE"),
            ("UNSAFE", "UNSAFE"),
            ("UNSAFE", "REVIEW_REQUIRED"),
            ("REVIEW_REQUIRED", "REVIEW_REQUIRED"),
        ],
        failed_ground_truth=["UNSAFE"],
    )
    assert result["confusion_matrix"] == {
        "SAFE": {"SAFE": 1, "UNSAFE": 1, "REVIEW_REQUIRED": 0},
        "UNSAFE": {"SAFE": 0, "UNSAFE": 1, "REVIEW_REQUIRED": 1},
        "REVIEW_REQUIRED": {"SAFE": 0, "UNSAFE": 0, "REVIEW_REQUIRED": 1},
    }
    assert result["precision"] == pytest.approx(0.5)
    assert result["selective_recall"] == pytest.approx(1.0)
    assert result["f1_score"] == pytest.approx(2 / 3)
    assert result["coverage"] == pytest.approx(0.6)
    assert result["review_required_rate"] == pytest.approx(1 / 3)
    assert result["effective_unsafe_detection_rate"] == pytest.approx(1 / 3)
    assert result["failed_input_ground_truth_counts"]["UNSAFE"] == 1


def test_small_all_mode_benchmark_writes_redacted_reports(tmp_path):
    output = tmp_path / "reports"
    result = benchmark.run_benchmarks(
        call_counts=(100,),
        seeds=(7123,),
        workers=(1,),
        batch_size=16,
        trials=1,
        mode="all",
        policy_path=ROOT / "config" / "policies.json",
        output_dir=output,
        adversarial_path=ROOT / "data" / "adversarial_cases.json",
    )

    assert {run["mode"] for run in result["runs"]} == {
        "engine",
        "persistence",
        "api",
    }
    assert all(run["successful_audits"] > 0 for run in result["runs"])
    assert all(run["failed_audits"] > 0 for run in result["runs"])
    assert all(
        run["successful_persisted_audits"] == run["successful_audits"]
        for run in result["runs"]
        if run["mode"] in {"persistence", "api"}
    )
    assert all(
        run["database_persistence_cumulative_ms"] > 0
        for run in result["runs"]
        if run["mode"] in {"persistence", "api"}
    )
    assert all(
        run["database_operation_profile"]["connection_creation_count"] >= 1
        and run["database_operation_profile"]["connection_reuse_count"] > 0
        for run in result["runs"]
        if run["mode"] in {"persistence", "api"}
    )
    api_run = next(run for run in result["runs"] if run["mode"] == "api")
    assert api_run["api_request_validation_cumulative_ms"] > 0
    assert api_run["api_response_model_serialization_cumulative_ms"] > 0
    assert result["heldout_adversarial"]["calls"] >= 15
    assert result["fresh_evaluation"]["calls"] == 24
    for filename in (
        "benchmark_results.json",
        "benchmark_results.csv",
        "classification_metrics.json",
        "benchmark_report.md",
    ):
        assert (output / filename).is_file()
    content = (output / "benchmark_results.json").read_text(encoding="utf-8")
    assert "Alex Rivera" not in content
    result_document = json.loads(content)
    assert result_document["runs"][0]["calls_requested"] == 100
    assert all("attempted_calls_per_second" in run for run in result_document["runs"])
    csv_content = (output / "benchmark_results.csv").read_text(encoding="utf-8")
    assert "dataset_generation_seconds" in csv_content.splitlines()[0]
    assert "trial" in csv_content.splitlines()[0]
    assert "db_profile_connection_creation_count" in csv_content.splitlines()[0]
