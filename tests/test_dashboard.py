from __future__ import annotations

import pytest

from voiceguard_ai.dashboard import (
    DashboardApiClient,
    DashboardApiError,
    build_headers,
    derive_status,
    flatten_audit,
    flatten_violation,
    median_benchmark_runs,
    normalize_api_base_url,
)


def test_normalize_api_base_url() -> None:
    assert (
        normalize_api_base_url("  http://127.0.0.1:8000/ ")
        == "http://127.0.0.1:8000"
    )


@pytest.mark.parametrize(
    "value",
    [
        "",
        "127.0.0.1:8000",
        "ftp://127.0.0.1:8000",
        "http://127.0.0.1:8000?key=value",
    ],
)
def test_normalize_api_base_url_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_api_base_url(value)


def test_build_headers_never_sends_blank_api_key() -> None:
    assert build_headers(None)["Accept"] == "application/json"
    assert "X-API-Key" not in build_headers("  ")
    assert build_headers("test-key")["X-API-Key"] == "test-key"


def test_dashboard_client_rejects_invalid_call_ids() -> None:
    client = DashboardApiClient("http://127.0.0.1:8000")
    with pytest.raises(ValueError):
        client.audit("../unsafe")


def test_status_distinguishes_connectivity_from_readiness() -> None:
    status = derive_status({"ready": False, "mode": "production"})
    assert status["api"] == "connected"
    assert status["reads"] == "available"
    assert status["audit"] == "configuration incomplete"
    assert status["mode"] == "PRODUCTION"


def test_status_handles_offline_and_authenticated_read_failures() -> None:
    offline = derive_status(
        None,
        health_error=DashboardApiError("offline"),
    )
    assert offline["api"] == "offline"

    reads = derive_status(
        {"ready": True, "mode": "demo"},
        protected_error=DashboardApiError("authentication required"),
    )
    assert reads["api"] == "connected"
    assert reads["reads"] == "authentication required"


def test_audit_and_violation_rows_are_flattened_without_raw_transcripts() -> None:
    audit_row = flatten_audit(
        {
            "call_id": "call-1",
            "decision": "UNSAFE",
            "risk_score": 82,
            "risk_severity": "critical",
            "policy_version": "1.0.1",
            "violations": [{"evidence": "[REDACTED]"}],
        }
    )
    assert audit_row["Call ID"] == "call-1"
    assert audit_row["Violations"] == 1

    violation_row = flatten_violation(
        {
            "call_id": "call-1",
            "violation": {
                "policy_id": "P001",
                "severity": "critical",
                "evidence": "[REDACTED]",
            },
        }
    )
    assert violation_row["Policy Name"] == "Credential Request"
    assert violation_row["Evidence"] == "[REDACTED]"


def test_benchmark_runs_are_median_grouped() -> None:
    rows = median_benchmark_runs(
        {
            "runs": [
                {
                    "mode": "engine",
                    "calls_requested": 1000,
                    "workers": 1,
                    "trial": 1,
                    "calls_per_second": 100.0,
                    "attempted_calls_per_second": 110.0,
                    "p50_latency_ms": 1.0,
                    "p95_latency_ms": 4.0,
                    "p99_latency_ms": 8.0,
                    "peak_working_set_bytes": 1048576,
                    "duplicate_audit_records": 0,
                    "unexpected_errors": 0,
                },
                {
                    "mode": "engine",
                    "calls_requested": 1000,
                    "workers": 1,
                    "trial": 2,
                    "calls_per_second": 120.0,
                    "attempted_calls_per_second": 130.0,
                    "p50_latency_ms": 2.0,
                    "p95_latency_ms": 5.0,
                    "p99_latency_ms": 9.0,
                    "peak_working_set_bytes": 2097152,
                    "duplicate_audit_records": 0,
                    "unexpected_errors": 0,
                },
            ]
        }
    )
    assert len(rows) == 1
    assert rows[0]["Successful/s"] == 110.0
    assert rows[0]["Peak MiB"] == 1.5
