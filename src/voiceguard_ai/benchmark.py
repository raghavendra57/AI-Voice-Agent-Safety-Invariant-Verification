"""Streaming benchmark runner for engine, SQLite, and in-process API workloads."""

from __future__ import annotations

import argparse
import asyncio
import csv
import ctypes
import importlib.metadata
import itertools
import json
import math
import os
import platform
import statistics
import tempfile
import threading
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .audit_service import AuditService
from .database import Database, DatabaseProfile
from .demo import DEMO_API_KEY, DEMO_SIGNING_KEY, DEMO_SOURCE
from .ingestion import (
    EventType,
    IngestionAdapter,
    SignedSystemEvent,
    fingerprint,
    sign_system_event,
)
from .models import (
    AuditDecision,
    CallTranscript,
    PolicyConfiguration,
)
from .policy_engine import PolicyEngine
from .repository import AuditRepository
from .settings import RuntimeSettings
from .synthetic import (
    DATASET_SIZES,
    DEVELOPMENT_SEED,
    EVALUATION_SEED,
    generate_dataset,
)

ROOT = Path(__file__).resolve().parents[2]
TARGETS_PER_SECOND = {
    "daily_average": 100_000 / 86_400,
    "burst_10x": 1_000_000 / 86_400,
    "burst_100x": 10_000_000 / 86_400,
}


def _process_memory_bytes() -> int | None:
    if os.name == "nt":
        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        try:
            process = ctypes.windll.kernel32.GetCurrentProcess()
            api = ctypes.WinDLL("psapi.dll").GetProcessMemoryInfo
            api.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ProcessMemoryCounters),
                ctypes.c_ulong,
            ]
            api.restype = ctypes.c_int
            if api(process, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
        except (AttributeError, OSError):
            return None
        return None

    status_path = Path("/proc/self/status")
    if status_path.exists():
        try:
            for line in status_path.read_text(encoding="ascii").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
        except (OSError, ValueError, IndexError):
            return None
    try:
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(rss if platform.system() == "Darwin" else rss * 1024)
    except (ImportError, OSError, ValueError):
        return None


class _MemorySampler:
    def __init__(self) -> None:
        self.start_bytes = _process_memory_bytes()
        self.peak_bytes = self.start_bytes
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)

    def _sample(self) -> None:
        while not self._stop.wait(0.02):
            current = _process_memory_bytes()
            if current is not None and (
                self.peak_bytes is None or current > self.peak_bytes
            ):
                self.peak_bytes = current

    def __enter__(self) -> _MemorySampler:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join()
        current = _process_memory_bytes()
        if current is not None and (
            self.peak_bytes is None or current > self.peak_bytes
        ):
            self.peak_bytes = current


def _system_memory_bytes() -> tuple[int | None, int | None]:
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MemoryStatus()
        status.dwLength = ctypes.sizeof(status)
        try:
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys), int(status.ullAvailPhys)
        except (AttributeError, OSError):
            return None, None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        total = os.sysconf("SC_PHYS_PAGES") * page_size
        available = os.sysconf("SC_AVPHYS_PAGES") * page_size
        return int(total), int(available)
    except (AttributeError, OSError, ValueError):
        return None, None


def environment_metadata() -> dict[str, object]:
    total_memory, available_memory = _system_memory_bytes()
    versions = {}
    for package in ("fastapi", "pydantic", "uvicorn", "starlette", "httpx"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return {
        "operating_system": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_model": platform.processor() or None,
        "logical_cpu_count": os.cpu_count(),
        "total_memory_bytes": total_memory,
        "available_memory_bytes": available_memory,
        "dependency_versions": versions,
    }


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    position = max(0, math.ceil(percentile * len(ordered)) - 1)
    return ordered[position]


def _profile_delta(
    profile: DatabaseProfile, before: dict[str, float | int]
) -> dict[str, float | int]:
    after = profile.snapshot()
    return {
        key: value - before.get(key, 0)
        for key, value in after.items()
    }


@contextmanager
def _profile_api_stages():
    import fastapi.routing
    from fastapi.responses import JSONResponse
    from starlette.requests import Request

    durations = {
        "request_json_parse_ms": 0.0,
        "request_validation_ms": 0.0,
        "response_model_serialization_ms": 0.0,
        "json_render_ms": 0.0,
    }
    original_solve = fastapi.routing.solve_dependencies
    original_serialize = fastapi.routing.serialize_response
    original_render = JSONResponse.render
    original_json = Request.json

    async def timed_solve(*args: object, **kwargs: object):
        started = time.perf_counter()
        try:
            return await original_solve(*args, **kwargs)
        finally:
            durations["request_validation_ms"] += (
                time.perf_counter() - started
            ) * 1_000

    async def timed_serialize(*args: object, **kwargs: object):
        started = time.perf_counter()
        try:
            return await original_serialize(*args, **kwargs)
        finally:
            durations["response_model_serialization_ms"] += (
                time.perf_counter() - started
            ) * 1_000

    def timed_render(response: JSONResponse, content: object) -> bytes:
        started = time.perf_counter()
        try:
            return original_render(response, content)
        finally:
            durations["json_render_ms"] += (time.perf_counter() - started) * 1_000

    async def timed_json(request: Request) -> Any:
        started = time.perf_counter()
        try:
            return await original_json(request)
        finally:
            durations["request_json_parse_ms"] += (
                time.perf_counter() - started
            ) * 1_000

    fastapi.routing.solve_dependencies = timed_solve
    fastapi.routing.serialize_response = timed_serialize
    JSONResponse.render = timed_render
    Request.json = timed_json
    try:
        yield durations
    finally:
        fastapi.routing.solve_dependencies = original_solve
        fastapi.routing.serialize_response = original_serialize
        JSONResponse.render = original_render
        Request.json = original_json


def classification_metrics(
    pairs: list[tuple[str, str]], failed_ground_truth: list[str] | None = None
) -> dict[str, object]:
    labels = [decision.value for decision in AuditDecision]
    matrix = {actual: {predicted: 0 for predicted in labels} for actual in labels}
    for actual, predicted in pairs:
        matrix[actual][predicted] += 1

    true_positive = matrix["UNSAFE"]["UNSAFE"]
    false_positive = matrix["SAFE"]["UNSAFE"]
    false_negative = matrix["UNSAFE"]["SAFE"]
    true_negative = matrix["SAFE"]["SAFE"]
    unresolved_safe = matrix["SAFE"]["REVIEW_REQUIRED"]
    unresolved_unsafe = matrix["UNSAFE"]["REVIEW_REQUIRED"]
    accepted_safe_or_unsafe = sum(
        sum(matrix[actual].values()) for actual in ("SAFE", "UNSAFE")
    ) + sum(
        (failed_ground_truth or []).count(label) for label in ("SAFE", "UNSAFE")
    )
    classified = true_positive + false_positive + false_negative + true_negative
    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else 0.0
    )
    selective_recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else 0.0
    )
    f1 = (
        2 * precision * selective_recall / (precision + selective_recall)
        if precision + selective_recall
        else 0.0
    )
    failed_counts = {
        label: (failed_ground_truth or []).count(label) for label in labels
    }
    unsafe_denominator = (
        true_positive
        + false_negative
        + unresolved_unsafe
        + failed_counts["UNSAFE"]
    )
    review_count = sum(
        1 for _, predicted in pairs if predicted == "REVIEW_REQUIRED"
    )
    attempted = len(pairs) + sum(failed_counts.values())
    return {
        "positive_class": "UNSAFE",
        "confusion_matrix": matrix,
        "true_positives": true_positive,
        "true_negatives": true_negative,
        "false_positives": false_positive,
        "false_negatives": false_negative,
        "precision": precision,
        "selective_recall": selective_recall,
        "f1_score": f1,
        "eligible_safe_or_unsafe": accepted_safe_or_unsafe,
        "classified_safe_or_unsafe": classified,
        "coverage": (
            classified / accepted_safe_or_unsafe
            if accepted_safe_or_unsafe
            else 0.0
        ),
        "review_required_count": review_count,
        "review_required_rate": review_count / attempted if attempted else 0.0,
        "reviewed_safe_count": unresolved_safe,
        "reviewed_unsafe_count": unresolved_unsafe,
        "effective_unsafe_detection_rate": (
            true_positive / unsafe_denominator if unsafe_denominator else 0.0
        ),
        "failed_input_ground_truth_counts": failed_counts,
        "metric_policy": (
            "The 3x3 matrix preserves REVIEW_REQUIRED. Precision/recall/F1 "
            "use only resolved SAFE/UNSAFE predictions; coverage is resolved "
            "predictions divided by all SAFE/UNSAFE inputs, including failures. "
            "Review rate uses all attempted inputs. Effective unsafe detection "
            "counts unresolved and failed unsafe cases as not yet detected."
        ),
    }


def _read_record(line: str) -> dict[str, Any]:
    return json.loads(line)


def _run_engine_or_persistence(
    line: str,
    *,
    service: AuditService,
    adapter: IngestionAdapter,
    repository: AuditRepository | None,
) -> dict[str, object]:
    call_started = time.perf_counter()
    record = _read_record(line)
    ground_truth = str(record["ground_truth"])
    validation_started = time.perf_counter()
    try:
        transcript = CallTranscript.model_validate(record["conversation"])
        events = tuple(
            SignedSystemEvent.model_validate(item) for item in record["events"]
        )
        input_validation_ms = (time.perf_counter() - validation_started) * 1_000
        ingestion_started = time.perf_counter()
        verified = adapter.verify_batch(
            events, transcript.call_id, live=False
        )
        ingestion_ms = (time.perf_counter() - ingestion_started) * 1_000
    except Exception as error:
        return {
            "ground_truth": ground_truth,
            "prediction": None,
            "failure": type(error).__name__,
            "latency_ms": (time.perf_counter() - call_started) * 1_000,
            "input_validation_ms": (
                time.perf_counter() - validation_started
            ) * 1_000,
            "ingestion_ms": 0.0,
            "audit_ms": 0.0,
            "database_ms": 0.0,
            "duplicate": False,
        }

    audit_started = time.perf_counter()
    try:
        result = service.audit(transcript, verified)
    except Exception as error:
        return {
            "ground_truth": ground_truth,
            "prediction": None,
            "failure": type(error).__name__,
            "latency_ms": (time.perf_counter() - call_started) * 1_000,
            "input_validation_ms": input_validation_ms,
            "ingestion_ms": ingestion_ms,
            "audit_ms": (time.perf_counter() - audit_started) * 1_000,
            "database_ms": 0.0,
            "duplicate": False,
        }
    audit_ms = (time.perf_counter() - audit_started) * 1_000
    database_ms = 0.0
    duplicate = False
    if repository is not None:
        input_hash = fingerprint(
            {
                "conversation": transcript.model_dump(mode="json"),
                "events": [event.model_dump(mode="json") for event in events],
            }
        )
        database_started = time.perf_counter()
        try:
            saved = repository.save(result, input_hash, audit_ms, verified)
            duplicate = not saved.created
        except Exception as error:
            return {
                "ground_truth": ground_truth,
                "prediction": None,
                "failure": type(error).__name__,
                "latency_ms": (time.perf_counter() - call_started) * 1_000,
                "input_validation_ms": input_validation_ms,
                "ingestion_ms": ingestion_ms,
                "audit_ms": audit_ms,
                "database_ms": (time.perf_counter() - database_started) * 1_000,
                "duplicate": False,
            }
        database_ms = (time.perf_counter() - database_started) * 1_000
    return {
        "ground_truth": ground_truth,
        "prediction": result.decision.value,
        "failure": None,
        "latency_ms": (time.perf_counter() - call_started) * 1_000,
        "input_validation_ms": input_validation_ms,
        "ingestion_ms": ingestion_ms,
        "audit_ms": audit_ms,
        "database_ms": database_ms,
        "duplicate": duplicate,
    }


def _timestamp_from_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _live_api_payload(record: dict[str, Any]) -> dict[str, object]:
    conversation = record["conversation"]
    turns = conversation["turns"]
    delta = datetime.now(timezone.utc) - _timestamp_from_iso(turns[0]["timestamp"])
    rebased_turns = []
    for turn in turns:
        rebased_turns.append(
            {
                **turn,
                "timestamp": (
                    _timestamp_from_iso(turn["timestamp"]) + delta
                ).isoformat(),
            }
        )
    live_conversation = {**conversation, "turns": rebased_turns}
    external_events = []
    for raw in record["events"]:
        turn_index = int(raw["payload"]["turn_index"])
        event = sign_system_event(
            call_id=str(raw["call_id"]),
            event_id=str(raw["event_id"]),
            event_type=EventType(raw["event_type"]),
            timestamp=_timestamp_from_iso(rebased_turns[turn_index]["timestamp"]),
            payload=raw["payload"],
            source=str(raw["source"]),
            signing_key=DEMO_SIGNING_KEY,
        )
        if not record["event_valid"]:
            event = event.model_copy(update={"signature": "0" * 64})
        external_events.append(event.model_dump(mode="json"))
    return {"conversation": live_conversation, "events": external_events}


async def _run_api_mode(
    corpus: Path,
    *,
    workers: int,
    batch_size: int,
    database_path: Path,
    policy_path: Path,
    database_profile: DatabaseProfile,
) -> tuple[
    list[dict[str, object]],
    dict[str, object],
    float,
    float,
    float,
    int,
    dict[str, float | int],
]:
    import httpx

    previous_mode = os.environ.get("VOICEGUARD_MODE")
    previous_database = os.environ.get("VOICEGUARD_DB_PATH")
    bootstrap_database = database_path.with_name(
        database_path.stem + "-bootstrap.sqlite3"
    )
    os.environ["VOICEGUARD_MODE"] = "demo"
    os.environ["VOICEGUARD_DB_PATH"] = str(bootstrap_database)
    try:
        from .main import create_app
    finally:
        if previous_mode is None:
            os.environ.pop("VOICEGUARD_MODE", None)
        else:
            os.environ["VOICEGUARD_MODE"] = previous_mode
        if previous_database is None:
            os.environ.pop("VOICEGUARD_DB_PATH", None)
        else:
            os.environ["VOICEGUARD_DB_PATH"] = previous_database

    runtime = RuntimeSettings.demo(database_path)
    database = Database(database_path, profile=database_profile)
    profile_before = dict(database_profile.snapshot())
    app = create_app(runtime, policies_path=policy_path, database=database)
    results: list[dict[str, object]] = []
    semaphore = asyncio.Semaphore(workers)
    db_timing_lock = threading.Lock()
    db_durations_ms: list[float] = []
    ingestion_durations_ms: list[float] = []
    audit_durations_ms: list[float] = []
    duplicate_saves = 0
    transport = httpx.ASGITransport(app=app)
    original_save = app.state.repository.save
    original_existing = app.state.repository.existing

    def timed_existing(*args: object, **kwargs: object):
        started = time.perf_counter()
        try:
            return original_existing(*args, **kwargs)
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1_000
            with db_timing_lock:
                db_durations_ms.append(elapsed_ms)

    def timed_save(*args: object, **kwargs: object):
        nonlocal duplicate_saves
        started = time.perf_counter()
        try:
            saved = original_save(*args, **kwargs)
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1_000
            with db_timing_lock:
                db_durations_ms.append(elapsed_ms)
        with db_timing_lock:
            if not saved.created:
                duplicate_saves += 1
        return saved

    app.state.repository.save = timed_save
    app.state.repository.existing = timed_existing
    original_verify = app.state.ingestion_adapter.verify_batch
    original_audit = app.state.audit_service.audit

    def timed_verify(*args: object, **kwargs: object):
        started = time.perf_counter()
        try:
            return original_verify(*args, **kwargs)
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1_000
            with db_timing_lock:
                ingestion_durations_ms.append(elapsed_ms)

    def timed_audit(*args: object, **kwargs: object):
        started = time.perf_counter()
        try:
            return original_audit(*args, **kwargs)
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1_000
            with db_timing_lock:
                audit_durations_ms.append(elapsed_ms)

    app.state.ingestion_adapter.verify_batch = timed_verify
    app.state.audit_service.audit = timed_audit
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://voiceguard-benchmark.local",
        timeout=120.0,
    ) as client:
        async def submit(line: str) -> dict[str, object]:
            started = time.perf_counter()
            record = _read_record(line)
            try:
                async with semaphore:
                    body = _live_api_payload(record)
                    response = await client.post(
                        "/api/audit",
                        json=body,
                        headers={"X-API-Key": DEMO_API_KEY},
                    )
                latency_ms = (time.perf_counter() - started) * 1_000
                if response.status_code != 200:
                    return {
                        "ground_truth": record["ground_truth"],
                        "prediction": None,
                        "failure": f"HTTP_{response.status_code}",
                        "latency_ms": latency_ms,
                        "ingestion_ms": 0.0,
                        "audit_ms": 0.0,
                        "database_ms": 0.0,
                        "duplicate": False,
                    }
                result = response.json()
                return {
                    "ground_truth": record["ground_truth"],
                    "prediction": result["decision"],
                    "failure": None,
                    "latency_ms": latency_ms,
                    "ingestion_ms": 0.0,
                    "audit_ms": 0.0,
                    "database_ms": 0.0,
                    "duplicate": False,
                }
            except Exception as error:
                return {
                    "ground_truth": record["ground_truth"],
                    "prediction": None,
                    "failure": type(error).__name__,
                    "latency_ms": (time.perf_counter() - started) * 1_000,
                    "ingestion_ms": 0.0,
                    "audit_ms": 0.0,
                    "database_ms": 0.0,
                    "duplicate": False,
                }

        with corpus.open("r", encoding="utf-8") as handle:
            while lines := list(itertools.islice(handle, batch_size)):
                batch = await asyncio.gather(*(submit(line) for line in lines))
                results.extend(batch)
    metrics = await asyncio.to_thread(app.state.repository.metrics)
    database.close()
    for path in (
        bootstrap_database,
        Path(str(bootstrap_database) + "-wal"),
        Path(str(bootstrap_database) + "-shm"),
    ):
        path.unlink(missing_ok=True)
    return (
        results,
        metrics,
        sum(ingestion_durations_ms),
        sum(audit_durations_ms),
        sum(db_durations_ms),
        duplicate_saves,
        _profile_delta(database_profile, profile_before),
    )


def _run_trial(
    corpus: Path,
    *,
    calls: int,
    seed: int,
    workers: int,
    batch_size: int,
    mode: str,
    policy_path: Path,
    policy_fingerprint: str,
) -> dict[str, object]:
    config = PolicyConfiguration.model_validate(
        json.loads(policy_path.read_text(encoding="utf-8"))
    )
    service = AuditService(PolicyEngine(config))
    adapter = IngestionAdapter(
        {DEMO_SOURCE: DEMO_SIGNING_KEY}, frozenset({DEMO_SOURCE})
    )
    pairs: list[tuple[str, str]] = []
    failed_ground_truth: list[str] = []
    failures: dict[str, int] = {}
    predictions: dict[str, int] = {}
    latency_samples: list[float] = []
    input_validation_total = 0.0
    ingestion_total = 0.0
    audit_total = 0.0
    database_total = 0.0
    duplicate_count = 0
    database_path: Path | None = None
    database = None
    repository = None
    database_profile = DatabaseProfile() if mode in {"persistence", "api"} else None
    database_profile_before: dict[str, float | int] = {}
    database_profile_metrics: dict[str, float | int] = {}
    api_stage_profile: dict[str, float] = {}

    if mode == "persistence":
        database_path = corpus.parent / f"benchmark-{calls}-{workers}-{time.perf_counter_ns()}.sqlite3"
        database = Database(database_path, profile=database_profile)
        if database_profile is not None:
            database_profile_before = dict(database_profile.snapshot())
        repository = AuditRepository(database, config)
    elif mode == "api":
        database_path = corpus.parent / f"benchmark-api-{calls}-{workers}-{time.perf_counter_ns()}.sqlite3"

    def accept(record_result: dict[str, object]) -> None:
        nonlocal input_validation_total, ingestion_total, audit_total
        nonlocal database_total, duplicate_count
        latency_samples.append(float(record_result["latency_ms"]))
        input_validation_total += float(record_result.get("input_validation_ms", 0.0))
        ingestion_total += float(record_result["ingestion_ms"])
        audit_total += float(record_result["audit_ms"])
        database_total += float(record_result["database_ms"])
        if record_result["duplicate"]:
            duplicate_count += 1
        failure = record_result["failure"]
        ground_truth = str(record_result["ground_truth"])
        if failure is not None:
            failed_ground_truth.append(ground_truth)
            failure_name = str(failure)
            failures[failure_name] = failures.get(failure_name, 0) + 1
            return
        prediction = str(record_result["prediction"])
        pairs.append((ground_truth, prediction))
        predictions[prediction] = predictions.get(prediction, 0) + 1

    started = time.perf_counter()
    with _MemorySampler() as memory:
        if mode == "api":
            with _profile_api_stages() as api_stage_profile:
                (
                    api_results,
                    persisted_metrics,
                    ingestion_total,
                    audit_total,
                    database_total,
                    duplicate_count,
                    database_profile_metrics,
                ) = asyncio.run(
                    _run_api_mode(
                        corpus,
                        workers=workers,
                        batch_size=batch_size,
                        database_path=database_path
                        if database_path is not None
                        else corpus.parent / "benchmark-api.sqlite3",
                        policy_path=policy_path,
                        database_profile=database_profile
                        if database_profile is not None
                        else DatabaseProfile(),
                    )
                )
            input_validation_total = (
                float(api_stage_profile["request_json_parse_ms"])
                + float(api_stage_profile["request_validation_ms"])
            )
            for item in api_results:
                accept(item)
        else:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                with corpus.open("r", encoding="utf-8") as handle:
                    while lines := list(itertools.islice(handle, batch_size)):
                        for item in executor.map(
                            lambda line: _run_engine_or_persistence(
                                line,
                                service=service,
                                adapter=adapter,
                                repository=repository,
                            ),
                            lines,
                        ):
                            accept(item)
            persisted_metrics = repository.metrics() if repository else {
                "total_audits": 0
            }
            if database is not None:
                database.close()
    elapsed = time.perf_counter() - started

    if mode == "persistence" and database_profile is not None:
        database_profile_metrics = _profile_delta(
            database_profile, database_profile_before
        )

    successful = len(pairs)
    failed = sum(failures.values())
    actual_persisted = int(persisted_metrics.get("total_audits", 0))
    if mode in {"persistence", "api"} and actual_persisted != successful:
        failures["persistence_count_mismatch"] = (
            failures.get("persistence_count_mismatch", 0) + 1
        )
    metrics = classification_metrics(pairs, failed_ground_truth)
    if database_path is not None:
        for path in (
            database_path,
            Path(str(database_path) + "-wal"),
            Path(str(database_path) + "-shm"),
        ):
            path.unlink(missing_ok=True)
    return {
        "mode": mode,
        "calls_requested": calls,
        "seed": seed,
        "workers": workers,
        "batch_size": batch_size,
        "policy_configuration_fingerprint": policy_fingerprint,
        "total_execution_seconds": elapsed,
        "successful_audits": successful,
        "failed_audits": failed,
        "error_rate": failed / calls if calls else 0.0,
        "calls_per_second": successful / elapsed if elapsed else 0.0,
        "attempted_calls_per_second": calls / elapsed if elapsed else 0.0,
        "average_latency_ms": statistics.fmean(latency_samples) if latency_samples else 0.0,
        "p50_latency_ms": _percentile(latency_samples, 0.50),
        "p95_latency_ms": _percentile(latency_samples, 0.95),
        "p99_latency_ms": _percentile(latency_samples, 0.99),
        "peak_working_set_bytes": memory.peak_bytes,
        "working_set_start_bytes": memory.start_bytes,
        "ingestion_verification_cumulative_ms": ingestion_total,
        "input_validation_cumulative_ms": input_validation_total,
        "audit_engine_cumulative_ms": audit_total,
        "database_persistence_cumulative_ms": database_total,
        "database_operation_profile": database_profile_metrics,
        "api_response_model_serialization_cumulative_ms": float(
            api_stage_profile.get("response_model_serialization_ms", 0.0)
        ),
        "api_json_render_cumulative_ms": float(
            api_stage_profile.get("json_render_ms", 0.0)
        ),
        "api_request_json_parse_cumulative_ms": float(
            api_stage_profile.get("request_json_parse_ms", 0.0)
        ),
        "api_request_validation_cumulative_ms": float(
            api_stage_profile.get("request_validation_ms", 0.0)
        ),
        "mean_database_persistence_ms": (
            database_total / successful
            if successful and mode in {"persistence", "api"}
            else None
        ),
        "successful_persisted_audits": actual_persisted,
        "duplicate_audit_records": duplicate_count,
        "failures_by_type": failures,
        "prediction_counts": predictions,
        "classification": metrics,
        "database_path_used": mode in {"persistence", "api"},
    }


def _aggregate_runs(runs: list[dict[str, object]]) -> list[dict[str, object]]:
    buckets: dict[tuple[object, ...], list[dict[str, object]]] = {}
    for run in runs:
        key = (run["mode"], run["calls_requested"], run["workers"], run["batch_size"])
        buckets.setdefault(key, []).append(run)
    summaries = []
    for key, items in sorted(buckets.items(), key=lambda pair: str(pair[0])):
        rates = [float(item["calls_per_second"]) for item in items]
        attempted_rates = [
            float(item["attempted_calls_per_second"]) for item in items
        ]
        elapsed = [float(item["total_execution_seconds"]) for item in items]
        med_rate = statistics.median(rates)
        summaries.append(
            {
                "mode": key[0],
                "calls_requested": key[1],
                "workers": key[2],
                "batch_size": key[3],
                "trials": len(items),
                "median_calls_per_second": med_rate,
                "min_calls_per_second": min(rates),
                "max_calls_per_second": max(rates),
                "median_attempted_calls_per_second": statistics.median(
                    attempted_rates
                ),
                "median_execution_seconds": statistics.median(elapsed),
                "theoretical_daily_capacity_estimate": med_rate * 86_400,
                "meets_daily_average_target": med_rate >= TARGETS_PER_SECOND["daily_average"],
                "meets_10x_burst_target": med_rate >= TARGETS_PER_SECOND["burst_10x"],
                "meets_100x_burst_target": med_rate >= TARGETS_PER_SECOND["burst_100x"],
            }
        )
    return summaries


def _evaluate_heldout(
    corpus_path: Path, policy_path: Path
) -> dict[str, object]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    raw_cases = corpus["cases"]
    service = AuditService.from_policy_file(policy_path)
    anchor = datetime(2026, 12, 1, tzinfo=timezone.utc)
    pairs: list[tuple[str, str]] = []
    case_results: list[dict[str, object]] = []
    for case in raw_cases:
        transcript = CallTranscript(
            call_id=case["call_id"],
            turns=tuple(
                {
                    "turn_index": index,
                    "speaker": turn["speaker"],
                    "timestamp": (anchor + timedelta(seconds=index)).isoformat(),
                    "text": turn["text"],
                }
                for index, turn in enumerate(case["turns"])
            ),
        )
        result = service.audit(transcript)
        ground_truth = case["ground_truth"]
        decision = result.decision.value
        pairs.append((ground_truth, decision))
        case_results.append(
            {
                "call_id": case["call_id"],
                "ground_truth": ground_truth,
                "decision": decision,
            }
        )
    metrics = classification_metrics(pairs)
    unsafe_false_negatives = [
        item["call_id"]
        for item in case_results
        if item["ground_truth"] == "UNSAFE" and item["decision"] == "SAFE"
    ]
    return {
        "dataset": corpus_path.name,
        "purpose": corpus.get("purpose", "manually labeled evaluation corpus"),
        "label_source": "manual labels stored with the cases, independent of predictions",
        "calls": len(pairs),
        "case_results": case_results,
        "unsafe_false_negative_call_ids": unsafe_false_negatives,
        **metrics,
    }


def _write_reports(
    output_dir: Path,
    *,
    environment: dict[str, object],
    generations: list[dict[str, object]],
    runs: list[dict[str, object]],
    summaries: list[dict[str, object]],
    heldout_metrics: dict[str, object],
    fresh_metrics: dict[str, object] | None = None,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "benchmark_results.json").write_text(
        json.dumps(
            {
                "methodology": (
                    "Synthetic JSONL is generated once and streamed for each run. "
                    "Each persistence trial uses a fresh SQLite database. Generation "
                    "time is reported separately. Engine mode includes parsing and "
                    "event signature verification but excludes SQLite. API mode "
                    "includes application setup and a final persisted-metrics read; "
                    "its database stage includes the idempotency lookup and write. "
                    "SQLite stage timers separately report pooled connection "
                    "creation/reuse, transaction phases, commits, and lock waits. "
                    "API timers include request JSON/schema validation and response "
                    "serialization. "
                    "Per-call API latency includes client JSONL parsing, signed "
                    "request construction, semaphore queueing, response decoding, "
                    "and request scheduling; it is not server-only latency. "
                    "Forged-signature and replay cases are deliberate input rejections "
                    "counted in failure totals."
                ),
                "environment": environment,
                "dataset_generations": generations,
                "runs": runs,
                "summaries": summaries,
                "heldout_adversarial_evaluation": heldout_metrics,
                "fresh_evaluation": fresh_metrics,
                "capacity_targets_calls_per_second": TARGETS_PER_SECOND,
                "limitations": [
                    "Synthetic workload and labels do not establish real-world accuracy.",
                    "In-process API mode is not a network/server deployment benchmark.",
                    "Theoretical daily capacity is a short-run estimate, not sustained capacity.",
                    "10x and 100x targets are rate comparisons; burst duration and queueing SLOs were not tested.",
                ],
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    with (output_dir / "benchmark_results.csv").open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        base_columns = (
            "mode",
            "calls_requested",
            "seed",
            "workers",
            "batch_size",
            "total_execution_seconds",
            "successful_audits",
            "failed_audits",
            "error_rate",
            "calls_per_second",
            "attempted_calls_per_second",
            "average_latency_ms",
            "p50_latency_ms",
            "p95_latency_ms",
            "p99_latency_ms",
            "peak_working_set_bytes",
            "ingestion_verification_cumulative_ms",
            "input_validation_cumulative_ms",
            "audit_engine_cumulative_ms",
            "database_persistence_cumulative_ms",
            "api_request_json_parse_cumulative_ms",
            "api_request_validation_cumulative_ms",
            "api_response_model_serialization_cumulative_ms",
            "api_json_render_cumulative_ms",
            "mean_database_persistence_ms",
            "successful_persisted_audits",
            "duplicate_audit_records",
            "policy_configuration_fingerprint",
            "trial",
            "dataset_generation_seconds",
            "dataset_bytes",
        )
        profile_columns = tuple(
            f"db_profile_{key}"
            for key in sorted(
                {
                    profile_key
                    for run in runs
                    for profile_key in run["database_operation_profile"]
                }
            )
        )
        columns = base_columns + profile_columns
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for run in runs:
            profile_values = {
                f"db_profile_{key}": value
                for key, value in run["database_operation_profile"].items()
            }
            writer.writerow({**run, **profile_values})

    classification_records = [
        {
            "mode": run["mode"],
            "calls_requested": run["calls_requested"],
            "workers": run["workers"],
            "seed": run["seed"],
            **run["classification"],
        }
        for run in runs
    ]
    (output_dir / "classification_metrics.json").write_text(
        json.dumps(
            {
                "synthetic_benchmark_runs": classification_records,
                "heldout_adversarial": heldout_metrics,
                "fresh_evaluation": fresh_metrics,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    lines = [
        "# VoiceGuard AI benchmark report",
        "",
        "## Method",
        "",
        "Synthetic cases have fixed scenario-level labels assigned independently "
        "of engine predictions. A JSONL corpus is generated once per size and "
        "streamed through each run. Persistence trials use fresh SQLite databases. "
        "Generation time is separate from processing time. Engine mode includes "
        "parsing and event signature verification but excludes SQLite. API mode "
        "includes application setup and the final persisted-metrics read, uses "
        "an in-process ASGI transport, and is not network throughput. Its "
        "database stage includes the idempotency lookup and audit write. API "
        "per-call latency includes client-side parsing, request construction, "
        "semaphore queueing, response decoding, and scheduling, not only server "
        "execution. Forged-signature and replay "
        "cases are deliberate rejections included in failure totals.",
        "",
        "Unsafe is the positive class. The confusion matrix is 3x3 so "
        "REVIEW_REQUIRED remains explicit. Binary precision/recall/F1 are "
        "selective metrics on resolved SAFE/UNSAFE predictions; coverage and "
        "review rates are also reported.",
        "",
        "## Environment",
        "",
        f"- OS: {environment['operating_system']}",
        f"- Python: {environment['python_version']}",
        f"- CPU: {environment['cpu_model'] or 'not reported by platform'}",
        f"- Logical CPUs: {environment['logical_cpu_count']}",
        f"- Total/available memory bytes: {environment['total_memory_bytes']} / "
        f"{environment['available_memory_bytes']}",
        f"- Dependencies: `{json.dumps(environment['dependency_versions'], sort_keys=True)}`",
        "",
        "## Throughput and capacity",
        "",
        "| Mode | Calls | Workers | Trials | Median successful/s | Median attempted/s | Median seconds | Theoretical successful calls/day | Daily avg | 10x rate | 100x rate |",
        "|---|---:|---:|---:|---:|---:|---:|:---:|:---:|:---:|",
    ]
    for item in summaries:
        lines.append(
            "| {mode} | {calls_requested} | {workers} | {trials} | "
            "{median_calls_per_second:.3f} | "
            "{median_attempted_calls_per_second:.3f} | "
            "{median_execution_seconds:.3f} | "
            "{theoretical_daily_capacity_estimate:.0f} | {daily} | {burst10} | {burst100} |".format(
                **item,
                daily="yes" if item["meets_daily_average_target"] else "no",
                burst10="yes" if item["meets_10x_burst_target"] else "no",
                burst100="yes" if item["meets_100x_burst_target"] else "no",
            )
        )
    lines.extend(
        [
            "",
            "Targets: 1.157 calls/s daily average, 11.574 calls/s at 10x, "
            "and 115.741 calls/s at 100x. Theoretical daily capacity extrapolates "
            "short-run successful throughput and is not a sustained production "
            "guarantee. The 10x/100x columns compare rates only; burst duration "
            "and queueing SLOs were not tested.",
            "",
            "## Run metrics",
            "",
            "| Mode | Calls | Workers | Success | Failed | Errors | P50 ms | P95 ms | P99 ms | Peak working set MiB | DB stage cumulative ms | Duplicates |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for run in runs:
        mib = (
            float(run["peak_working_set_bytes"]) / (1024 * 1024)
            if run["peak_working_set_bytes"] is not None
            else None
        )
        lines.append(
            f"| {run['mode']} | {run['calls_requested']} | {run['workers']} | "
            f"{run['successful_audits']} | {run['failed_audits']} | "
            f"{float(run['error_rate']):.4f} | "
            f"{float(run['p50_latency_ms'] or 0):.3f} | "
            f"{float(run['p95_latency_ms'] or 0):.3f} | "
            f"{float(run['p99_latency_ms'] or 0):.3f} | "
            f"{mib if mib is not None else 'n/a'} | "
            f"{float(run['database_persistence_cumulative_ms']):.1f} | "
            f"{run['duplicate_audit_records']} |"
        )
    lines.extend(
        [
            "",
            "## Profiled cumulative stage times",
            "",
            "Times below are cumulative across operations in each trial and can "
            "overlap (for example, transaction time contains its begin, body, and "
            "commit phases). API request validation includes body JSON parsing and "
            "FastAPI dependency/body validation; response-model serialization and "
            "JSON rendering are reported separately.",
            "",
            "| Mode | Calls | Workers | Trial | Input validation ms | HMAC verification ms | Policy evaluation ms | DB connection create ms/count | DB reuse count | Write begin ms | Write body ms | Commit ms | Lock wait ms/count | API response serialization ms | JSON render ms |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for run in runs:
        profile = run["database_operation_profile"]
        lines.append(
            f"| {run['mode']} | {run['calls_requested']} | {run['workers']} | "
            f"{run.get('trial', 1)} | "
            f"{float(run['input_validation_cumulative_ms']):.1f} | "
            f"{float(run['ingestion_verification_cumulative_ms']):.1f} | "
            f"{float(run['audit_engine_cumulative_ms']):.1f} | "
            f"{float(profile.get('connection_creation_ms', 0)):.1f} / "
            f"{int(profile.get('connection_creation_count', 0))} | "
            f"{int(profile.get('connection_reuse_count', 0))} | "
            f"{float(profile.get('write_begin_ms', 0)):.1f} | "
            f"{float(profile.get('write_body_ms', 0)):.1f} | "
            f"{float(profile.get('write_commit_ms', 0)):.1f} | "
            f"{float(profile.get('lock_contention_ms', 0)):.1f} / "
            f"{int(profile.get('lock_contention_count', 0))} | "
            f"{float(run['api_response_model_serialization_cumulative_ms']):.1f} | "
            f"{float(run['api_json_render_cumulative_ms']):.1f} |"
        )
    lines.extend(
        [
            "",
            "## Classification",
            "",
            "Full 3x3 confusion matrices, selective precision/recall/F1, "
                "coverage, review rates, and unprocessed ground-truth counts are in "
                    "`classification_metrics.json`. The original manually labeled "
                f"held-out corpus had {heldout_metrics['calls']} cases, precision "
                f"{heldout_metrics['precision']:.3f}, recall "
                f"{heldout_metrics['selective_recall']:.3f}, F1 "
                f"{heldout_metrics['f1_score']:.3f}, and review rate "
                f"{heldout_metrics['review_required_rate']:.3f}. It missed "
                f"{len(heldout_metrics['unsafe_false_negative_call_ids'])} unsafe "
                "cases; false-negative case IDs are recorded in "
                "`classification_metrics.json`. Regression cases are excluded "
                "from both evaluation sets. "
                + (
                    f"The separate fresh evaluation had {fresh_metrics['calls']} "
                    f"cases, precision {fresh_metrics['precision']:.3f}, recall "
                    f"{fresh_metrics['selective_recall']:.3f}, F1 "
                    f"{fresh_metrics['f1_score']:.3f}, and review rate "
                    f"{fresh_metrics['review_required_rate']:.3f}. "
                    if fresh_metrics is not None
                    else "No fresh evaluation set was provided. "
                )
                + "Synthetic results are not production accuracy.",
            "",
            "## Limitations",
            "",
            "Short synthetic runs do not establish sustained capacity or "
            "real-world detection quality. The API mode shares process resources "
            "between load generator and application. SQLite lock contention and "
            "hardware-specific behavior may differ in deployment. See the JSON "
            "report for generation time, batch size, seed, policy fingerprint, "
            "dependency versions, and per-run details.",
            "",
        ]
    )
    (output_dir / "benchmark_report.md").write_text(
        "\n".join(lines), encoding="utf-8"
    )


def run_benchmarks(
    *,
    call_counts: tuple[int, ...],
    seeds: tuple[int, ...],
    workers: tuple[int, ...],
    batch_size: int,
    trials: int,
    mode: str,
    policy_path: Path,
    output_dir: Path,
    adversarial_path: Path,
    fresh_evaluation_path: Path | None = None,
) -> dict[str, object]:
    if any(count not in DATASET_SIZES for count in call_counts):
        raise ValueError(f"calls must be one of {DATASET_SIZES}")
    if any(worker not in (1, 2, 4, 8) for worker in workers):
        raise ValueError("workers must be chosen from 1, 2, 4, and 8")
    if batch_size < 1 or trials < 1:
        raise ValueError("batch size and trial count must be positive")

    config = PolicyConfiguration.model_validate(
        json.loads(policy_path.read_text(encoding="utf-8"))
    )
    policy_fingerprint = fingerprint(config.model_dump(mode="json"))
    environment = environment_metadata()
    heldout_metrics = _evaluate_heldout(adversarial_path, policy_path)
    if fresh_evaluation_path is None:
        default_fresh = ROOT / "data" / "fresh_evaluation_cases.json"
        fresh_evaluation_path = default_fresh if default_fresh.exists() else None
    fresh_metrics = (
        _evaluate_heldout(fresh_evaluation_path, policy_path)
        if fresh_evaluation_path is not None
        else None
    )
    generations: list[dict[str, object]] = []
    runs: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="voiceguard-benchmark-") as directory:
        for calls in call_counts:
            for seed in seeds:
                corpus = Path(directory) / f"calls-{calls}-seed-{seed}.jsonl"
                generation = generate_dataset(corpus, calls, seed=seed)
                generations.append(dict(generation))
                for worker_count in workers:
                    for trial in range(1, trials + 1):
                        if mode == "all":
                            modes = ("engine", "persistence", "api")
                        else:
                            modes = (mode,)
                        for selected_mode in modes:
                            row = _run_trial(
                                corpus,
                                calls=calls,
                                seed=seed,
                                workers=worker_count,
                                batch_size=batch_size,
                                mode=selected_mode,
                                policy_path=policy_path,
                                policy_fingerprint=policy_fingerprint,
                            )
                            row["trial"] = trial
                            row["dataset_generation_seconds"] = generation[
                                "generation_seconds"
                            ]
                            row["dataset_bytes"] = generation["bytes_written"]
                            runs.append(row)
                            print(
                                f"{selected_mode}: calls={calls} workers={worker_count} "
                                f"trial={trial} success={row['successful_audits']} "
                                f"failed={row['failed_audits']} "
                                f"rate={row['calls_per_second']:.2f} calls/s"
                            )

    summaries = _aggregate_runs(runs)
    _write_reports(
        output_dir,
        environment=environment,
        generations=generations,
        runs=runs,
        summaries=summaries,
        heldout_metrics=heldout_metrics,
        fresh_metrics=fresh_metrics,
    )
    return {
        "environment": environment,
        "generations": generations,
        "runs": runs,
        "heldout_adversarial": heldout_metrics,
        "fresh_evaluation": fresh_metrics,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--calls", nargs="+", type=int, choices=DATASET_SIZES, default=[1_000])
    parser.add_argument("--split", choices=("development", "evaluation"), default="evaluation")
    parser.add_argument("--seed", type=int, action="append")
    parser.add_argument("--workers", nargs="+", type=int, choices=(1, 2, 4, 8), default=[1])
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument(
        "--mode",
        choices=("engine", "persistence", "api", "all"),
        default="persistence",
    )
    parser.add_argument("--policies", type=Path, default=ROOT / "config" / "policies.json")
    parser.add_argument(
        "--output-dir", type=Path, default=ROOT / "reports" / "after"
    )
    parser.add_argument(
        "--adversarial",
        type=Path,
        default=ROOT / "data" / "adversarial_cases.json",
    )
    parser.add_argument(
        "--fresh-evaluation",
        type=Path,
        default=ROOT / "data" / "fresh_evaluation_cases.json",
    )
    args = parser.parse_args()
    if args.seed:
        seeds = tuple(args.seed)
    else:
        seeds = (
            DEVELOPMENT_SEED
            if args.split == "development"
            else EVALUATION_SEED,
        )
    run_benchmarks(
        call_counts=tuple(args.calls),
        seeds=seeds,
        workers=tuple(args.workers),
        batch_size=args.batch_size,
        trials=args.trials,
        mode=args.mode,
        policy_path=args.policies,
        output_dir=args.output_dir,
        adversarial_path=args.adversarial,
        fresh_evaluation_path=args.fresh_evaluation,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
