"""SQLite connection lifecycle, schema initialization, and bounded write retries."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from queue import Empty, LifoQueue
from typing import TypeVar

T = TypeVar("T")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_versions (
    policy_fingerprint TEXT PRIMARY KEY,
    policy_version TEXT NOT NULL,
    configuration_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audits (
    audit_id INTEGER PRIMARY KEY,
    call_id TEXT NOT NULL,
    policy_fingerprint TEXT NOT NULL
        REFERENCES policy_versions(policy_fingerprint),
    policy_version TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('SAFE', 'UNSAFE', 'REVIEW_REQUIRED')),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_severity TEXT NOT NULL
        CHECK (risk_severity IN ('low', 'medium', 'high', 'critical')),
    review_reasons_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (call_id, policy_fingerprint)
);

CREATE TABLE IF NOT EXISTS audit_processing (
    audit_id INTEGER PRIMARY KEY REFERENCES audits(audit_id) ON DELETE CASCADE,
    input_fingerprint TEXT NOT NULL,
    processing_ms REAL NOT NULL CHECK (processing_ms >= 0),
    processed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_violations (
    violation_id INTEGER PRIMARY KEY,
    audit_id INTEGER NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    evidence TEXT NOT NULL,
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0),
    explanation TEXT NOT NULL,
    recommended_action TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verified_event_ids (
    event_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('authentication', 'consent')),
    event_timestamp TEXT NOT NULL,
    audit_id INTEGER NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audits_decision ON audits(decision);
CREATE INDEX IF NOT EXISTS idx_audits_risk_severity ON audits(risk_severity);
CREATE INDEX IF NOT EXISTS idx_violations_policy ON policy_violations(policy_id);
CREATE INDEX IF NOT EXISTS idx_violations_severity ON policy_violations(severity);
CREATE INDEX IF NOT EXISTS idx_violations_audit ON policy_violations(audit_id);
CREATE INDEX IF NOT EXISTS idx_events_call_id ON verified_event_ids(call_id);
"""


class DatabaseBusy(RuntimeError):
    pass


class DatabaseProfile:
    """Thread-safe opt-in timings for SQLite operations."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals: dict[str, float] = {}
        self._counts: dict[str, int] = {}

    def record(self, name: str, duration_seconds: float) -> None:
        with self._lock:
            self._totals[name] = self._totals.get(name, 0.0) + duration_seconds
            self._counts[name] = self._counts.get(name, 0) + 1

    def snapshot(self) -> dict[str, float | int]:
        with self._lock:
            values: dict[str, float | int] = {
                f"{name}_ms": total * 1_000
                for name, total in self._totals.items()
            }
            values.update(
                {f"{name}_count": count for name, count in self._counts.items()}
            )
            return values


class Database:
    """Uses a bounded pool; each leased connection has only one active caller."""

    def __init__(
        self,
        path: str | Path,
        *,
        busy_timeout_ms: int = 250,
        retry_count: int = 5,
        profile: DatabaseProfile | None = None,
        max_connections: int = 8,
        connection_acquire_timeout_seconds: float = 5.0,
    ):
        self.path = Path(path)
        if (
            busy_timeout_ms < 1
            or retry_count < 0
            or max_connections < 1
            or connection_acquire_timeout_seconds <= 0
        ):
            raise ValueError("invalid SQLite connection or retry configuration")
        self.busy_timeout_ms = busy_timeout_ms
        self.retry_count = retry_count
        self.profile = profile
        self.connection_acquire_timeout_seconds = connection_acquire_timeout_seconds
        self._pool = LifoQueue[sqlite3.Connection](maxsize=max_connections)
        self._pool_slots = threading.BoundedSemaphore(max_connections)
        self._pool_lock = threading.Lock()
        self._closed = False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def __enter__(self) -> Database:
        if self._closed:
            raise RuntimeError("database is closed")
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _record(self, name: str, started: float) -> None:
        if self.profile is not None:
            self.profile.record(name, time.perf_counter() - started)

    def _start_timer(self) -> float:
        return time.perf_counter() if self.profile is not None else 0.0

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
            check_same_thread=False,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        return connection

    def _acquire_connection(self) -> sqlite3.Connection:
        started = self._start_timer()
        acquired = self._pool_slots.acquire(
            timeout=self.connection_acquire_timeout_seconds
        )
        self._record("connection_acquire", started)
        if not acquired:
            raise DatabaseBusy("database connection capacity is exhausted")
        try:
            with self._pool_lock:
                if self._closed:
                    raise RuntimeError("database is closed")
                try:
                    connection = self._pool.get_nowait()
                except Empty:
                    connection = self._profiled_new_connection()
                else:
                    if self.profile is not None:
                        self.profile.record("connection_reuse", 0.0)
                return connection
        except Exception:
            self._pool_slots.release()
            raise

    def _profiled_new_connection(self) -> sqlite3.Connection:
        started = self._start_timer()
        try:
            return self._connect()
        finally:
            self._record("connection_creation", started)

    def _profiled_close(self, connection: sqlite3.Connection) -> None:
        started = self._start_timer()
        try:
            connection.close()
        finally:
            self._record("connection_close", started)

    def _release_connection(self, connection: sqlite3.Connection) -> None:
        with self._pool_lock:
            if self._closed:
                should_close = True
            else:
                self._pool.put_nowait(connection)
                should_close = False
        try:
            if should_close:
                self._profiled_close(connection)
        finally:
            self._pool_slots.release()

    def close(self) -> None:
        """Close idle connections and reject future leases."""
        with self._pool_lock:
            if self._closed:
                return
            self._closed = True
            idle_connections = []
            while True:
                try:
                    idle_connections.append(self._pool.get_nowait())
                except Empty:
                    break
        for connection in idle_connections:
            self._profiled_close(connection)

    def initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(_SCHEMA)
        finally:
            connection.close()

    def read(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        connection = self._acquire_connection()
        transaction_started = self._start_timer()
        try:
            started = self._start_timer()
            connection.execute("BEGIN")
            self._record("read_begin", started)
            started = self._start_timer()
            result = operation(connection)
            self._record("read_query", started)
            started = self._start_timer()
            connection.commit()
            self._record("read_commit", started)
            return result
        except Exception:
            connection.rollback()
            raise
        finally:
            self._record("read_transaction", transaction_started)
            self._release_connection(connection)

    def write(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        for attempt in range(self.retry_count + 1):
            connection = self._acquire_connection()
            transaction_started = self._start_timer()
            begin_started = self._start_timer()
            begin_completed = False
            try:
                connection.execute("BEGIN IMMEDIATE")
                begin_completed = True
                self._record("write_begin", begin_started)
                operation_started = self._start_timer()
                result = operation(connection)
                self._record("write_body", operation_started)
                commit_started = self._start_timer()
                connection.commit()
                self._record("write_commit", commit_started)
                return result
            except sqlite3.OperationalError as error:
                if not begin_completed:
                    contention_started = begin_started
                    self._record("write_begin", begin_started)
                else:
                    contention_started = operation_started
                connection.rollback()
                message = str(error).lower()
                if "locked" not in message and "busy" not in message:
                    raise
                if self.profile is not None:
                    self.profile.record(
                        "lock_contention",
                        time.perf_counter() - contention_started,
                    )
                if attempt >= self.retry_count:
                    raise DatabaseBusy("database is busy; retry the request") from error
                sleep_started = self._start_timer()
                time.sleep(min(0.01 * (2**attempt), 0.2))
                self._record("lock_retry_sleep", sleep_started)
            except Exception:
                connection.rollback()
                raise
            finally:
                self._record("write_transaction", transaction_started)
                self._release_connection(connection)
        raise DatabaseBusy("database remained busy after bounded retries")
