"""Run the offline sample audit and verify core output invariants."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

from voiceguard_ai.audit_service import AuditService, audit_result_is_redacted
from voiceguard_ai.database import Database
from voiceguard_ai.demo import sign_sample_events
from voiceguard_ai.ingestion import IngestionAdapter, fingerprint
from voiceguard_ai.models import AuditDecision, RiskSeverity, SampleDataset
from voiceguard_ai.repository import AuditRepository
from voiceguard_ai.settings import RuntimeSettings

ROOT = Path(__file__).resolve().parent


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--policies", type=Path, default=ROOT / "config" / "policies.json"
    )
    parser.add_argument(
        "--sample", type=Path, default=ROOT / "data" / "sample_calls.json"
    )
    return parser.parse_args()


def main() -> int:
    started = time.perf_counter()
    arguments = _arguments()
    try:
        engine_service = AuditService.from_policy_file(arguments.policies)
        configuration = engine_service.policy_engine.configuration
        payload = json.loads(arguments.sample.read_text(encoding="utf-8"))
        dataset = SampleDataset.model_validate(payload)
    except (OSError, json.JSONDecodeError, ValidationError) as error:
        print(f"Unable to load valid audit inputs: {error}", file=sys.stderr)
        return 2

    results = []
    persisted = []
    with tempfile.TemporaryDirectory(prefix="voiceguard-demo-") as directory:
        database_path = Path(directory) / "sample.sqlite3"
        settings = RuntimeSettings.demo(database_path)
        with Database(
            database_path,
            busy_timeout_ms=settings.database_busy_timeout_ms,
            retry_count=settings.database_retry_count,
        ) as database:
            repository = AuditRepository(database, configuration)
            adapter = IngestionAdapter(
                settings.signing_keys,
                settings.allowed_sources,
            )
            for sample in dataset.calls:
                signed_events = sign_sample_events(sample)
                verified_events = adapter.verify_batch(
                    signed_events, sample.conversation.call_id, live=False
                )
                input_fingerprint = fingerprint(
                    {
                        "conversation": sample.conversation.model_dump(mode="json"),
                        "events": [
                            event.model_dump(mode="json") for event in signed_events
                        ],
                    }
                )
                started_call = time.perf_counter()
                result = engine_service.audit(sample.conversation, verified_events)
                processing_ms = (time.perf_counter() - started_call) * 1_000
                stored = repository.save(
                    result,
                    input_fingerprint,
                    processing_ms,
                    verified_events,
                )
                results.append(result)
                persisted.append(stored.result)
                policy_ids = ",".join(item.policy_id for item in result.violations) or "-"
                print(
                    f"{result.call_id}: {result.decision.value} "
                    f"risk={result.risk_score}/{result.risk_severity.value} "
                    f"policies={policy_ids}"
                )

        with Database(
            database_path,
            busy_timeout_ms=settings.database_busy_timeout_ms,
            retry_count=settings.database_retry_count,
        ) as reopened:
            reopened_repository = AuditRepository(reopened, configuration)
            persisted_after_reopen = [
                reopened_repository.get(result.call_id) for result in results
            ]

    decisions = Counter(result.decision.value for result in results)
    policy_counts = Counter(
        violation.policy_id
        for result in results
        for violation in result.violations
    )
    print(
        "Summary: "
        f"calls={len(results)} "
        f"safe={decisions[AuditDecision.SAFE.value]} "
        f"unsafe={decisions[AuditDecision.UNSAFE.value]} "
        f"review_required={decisions[AuditDecision.REVIEW_REQUIRED.value]}"
    )
    print(
        "Violations by policy: "
        + (
            ", ".join(f"{key}={policy_counts[key]}" for key in sorted(policy_counts))
            or "none"
        )
    )

    checks = {
        "one result per input": len(results) == len(dataset.calls),
        "SAFE has no violations or review reasons": all(
            result.decision != AuditDecision.SAFE
            or (not result.violations and not result.review_reasons)
            for result in results
        ),
        "critical violations are never SAFE": all(
            result.decision != AuditDecision.SAFE
            for result in results
            for violation in result.violations
            if violation.severity == RiskSeverity.CRITICAL
        ),
        "all audit output evidence is redacted": all(
            audit_result_is_redacted(result) for result in results
        ),
        "finding versions match their audit": all(
            violation.policy_version == result.policy_version
            for result in results
            for violation in result.violations
        ),
        "database persisted and reopened every result": (
            len(persisted) == len(results)
            and persisted_after_reopen == persisted
            and all(item is not None for item in persisted_after_reopen)
        ),
    }
    for name, passed in checks.items():
        print(f"Invariant {'PASS' if passed else 'FAIL'}: {name}")
    elapsed = time.perf_counter() - started
    print(f"Measured sample execution: {elapsed:.3f} seconds")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
