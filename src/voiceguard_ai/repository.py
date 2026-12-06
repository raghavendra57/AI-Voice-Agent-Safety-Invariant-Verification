"""Parameterized persistence and idempotent audit repository."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .database import Database
from .ingestion import VerifiedEventBatch, fingerprint
from .models import (
    AuditDecision,
    AuditResult,
    PolicyConfiguration,
    PolicyViolation,
    RiskSeverity,
)


class AuditConflict(RuntimeError):
    pass


class EventReplay(RuntimeError):
    pass


@dataclass(frozen=True)
class SaveAuditResult:
    result: AuditResult
    created: bool


class AuditRepository:
    def __init__(self, database: Database, policies: PolicyConfiguration):
        self.database = database
        self.policies = policies
        self.configuration_json = json.dumps(
            policies.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        self.policy_fingerprint = fingerprint(policies.model_dump(mode="json"))

    def existing(
        self, call_id: str, input_fingerprint: str
    ) -> AuditResult | None:
        def find(connection: sqlite3.Connection) -> AuditResult | None:
            row = connection.execute(
                """
                SELECT a.audit_id, p.input_fingerprint
                FROM audits AS a
                JOIN audit_processing AS p ON p.audit_id = a.audit_id
                WHERE a.call_id = ? AND a.policy_fingerprint = ?
                """,
                (call_id, self.policy_fingerprint),
            ).fetchone()
            if row is None:
                return None
            if row["input_fingerprint"] != input_fingerprint:
                raise AuditConflict(
                    "call ID already has a different payload under this policy"
                )
            return self._load_result(connection, row["audit_id"])

        return self.database.read(find)

    def save(
        self,
        result: AuditResult,
        input_fingerprint: str,
        processing_ms: float,
        verified_events: VerifiedEventBatch,
    ) -> SaveAuditResult:
        configuration = self.policies
        policy_fingerprint = self.policy_fingerprint
        config_json = self.configuration_json
        now = datetime.now(timezone.utc).isoformat()
        if not re.fullmatch(r"[0-9a-f]{64}", input_fingerprint):
            raise ValueError("input fingerprint must be a SHA-256 hex digest")
        if result.policy_version != configuration.policy_version:
            raise ValueError("audit result uses a different policy version")
        if any(
            item.policy_version != configuration.policy_version
            for item in result.violations
        ):
            raise ValueError("violation uses a different policy version")
        if verified_events.call_id != result.call_id:
            raise ValueError("verified events belong to a different call")
        if not math.isfinite(processing_ms) or processing_ms < 0:
            raise ValueError("processing duration must be finite and nonnegative")

        def persist(connection: sqlite3.Connection) -> SaveAuditResult:
            existing = connection.execute(
                """
                SELECT a.audit_id, p.input_fingerprint
                FROM audits AS a
                JOIN audit_processing AS p ON p.audit_id = a.audit_id
                WHERE a.call_id = ? AND a.policy_fingerprint = ?
                """,
                (result.call_id, policy_fingerprint),
            ).fetchone()
            if existing is not None:
                if existing["input_fingerprint"] != input_fingerprint:
                    raise AuditConflict(
                        "call ID already has a different payload under this policy"
                    )
                return SaveAuditResult(
                    self._load_result(connection, existing["audit_id"]), False
                )

            connection.execute(
                """
                INSERT OR IGNORE INTO policy_versions
                    (policy_fingerprint, policy_version, configuration_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    policy_fingerprint,
                    configuration.policy_version,
                    config_json,
                    now,
                ),
            )
            policy_row = connection.execute(
                "SELECT policy_version FROM policy_versions WHERE policy_fingerprint = ?",
                (policy_fingerprint,),
            ).fetchone()
            if policy_row["policy_version"] != configuration.policy_version:
                raise RuntimeError("policy fingerprint/version invariant failed")

            cursor = connection.execute(
                """
                INSERT INTO audits
                    (call_id, policy_fingerprint, policy_version, decision,
                     risk_score, risk_severity, review_reasons_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.call_id,
                    policy_fingerprint,
                    result.policy_version,
                    result.decision.value,
                    result.risk_score,
                    result.risk_severity.value,
                    json.dumps(result.review_reasons, separators=(",", ":")),
                    now,
                ),
            )
            audit_id = int(cursor.lastrowid)
            connection.execute(
                """
                INSERT INTO audit_processing
                    (audit_id, input_fingerprint, processing_ms, processed_at)
                VALUES (?, ?, ?, ?)
                """,
                (audit_id, input_fingerprint, processing_ms, now),
            )

            connection.executemany(
                """
                INSERT INTO policy_violations
                    (audit_id, policy_id, policy_version, severity, evidence,
                     turn_index, explanation, recommended_action)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        audit_id,
                        item.policy_id,
                        item.policy_version,
                        item.severity.value,
                        item.evidence,
                        item.turn_index,
                        item.explanation,
                        item.recommended_action,
                    )
                    for item in result.violations
                ],
            )

            for event in verified_events.events:
                try:
                    connection.execute(
                        """
                        INSERT INTO verified_event_ids
                            (event_id, source_id, call_id, event_type,
                             event_timestamp, audit_id)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event.event_id,
                            event.source,
                            event.call_id,
                            event.event_type.value,
                            event.timestamp.astimezone(timezone.utc).isoformat(),
                            audit_id,
                        ),
                    )
                except sqlite3.IntegrityError as error:
                    if "verified_event_ids.event_id" in str(error):
                        raise EventReplay(
                            "verified event ID was already consumed"
                        ) from error
                    raise
            return SaveAuditResult(result, True)

        return self.database.write(persist)

    def get(self, call_id: str) -> AuditResult | None:
        def find(connection: sqlite3.Connection) -> AuditResult | None:
            row = connection.execute(
                """
                SELECT audit_id FROM audits
                WHERE call_id = ?
                ORDER BY created_at DESC, audit_id DESC
                LIMIT 1
                """,
                (call_id,),
            ).fetchone()
            return None if row is None else self._load_result(connection, row["audit_id"])

        return self.database.read(find)

    def list_audits(
        self,
        *,
        decision: AuditDecision | None,
        severity: RiskSeverity | None,
        limit: int,
        offset: int,
    ) -> tuple[list[AuditResult], int]:
        conditions: list[str] = []
        parameters: list[Any] = []
        if decision is not None:
            conditions.append("decision = ?")
            parameters.append(decision.value)
        if severity is not None:
            conditions.append("risk_severity = ?")
            parameters.append(severity.value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""

        def query(connection: sqlite3.Connection) -> tuple[list[AuditResult], int]:
            total = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM audits" + where, parameters
                ).fetchone()["count"]
            )
            rows = connection.execute(
                "SELECT audit_id FROM audits"
                + where
                + " ORDER BY created_at DESC, audit_id DESC LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
            return (
                [self._load_result(connection, row["audit_id"]) for row in rows],
                total,
            )

        return self.database.read(query)

    def list_violations(
        self,
        *,
        policy_id: str | None,
        severity: RiskSeverity | None,
        limit: int,
        offset: int,
    ) -> tuple[list[dict[str, object]], int]:
        conditions: list[str] = []
        parameters: list[Any] = []
        if policy_id is not None:
            conditions.append("v.policy_id = ?")
            parameters.append(policy_id)
        if severity is not None:
            conditions.append("v.severity = ?")
            parameters.append(severity.value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""

        def query(connection: sqlite3.Connection) -> tuple[list[dict[str, object]], int]:
            total = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM policy_violations AS v" + where,
                    parameters,
                ).fetchone()["count"]
            )
            rows = connection.execute(
                """
                SELECT a.call_id, v.policy_id, v.policy_version, v.severity,
                       v.evidence, v.turn_index, v.explanation, v.recommended_action
                FROM policy_violations AS v
                JOIN audits AS a ON a.audit_id = v.audit_id
                """
                + where
                + " ORDER BY v.violation_id DESC LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
            values = []
            for row in rows:
                values.append(
                    {
                        "call_id": row["call_id"],
                        "violation": PolicyViolation(
                            policy_id=row["policy_id"],
                            policy_version=row["policy_version"],
                            severity=row["severity"],
                            evidence=row["evidence"],
                            turn_index=row["turn_index"],
                            explanation=row["explanation"],
                            recommended_action=row["recommended_action"],
                        ),
                    }
                )
            return values, total

        return self.database.read(query)

    def metrics(self) -> dict[str, object]:
        def query(connection: sqlite3.Connection) -> dict[str, object]:
            decisions = {
                row["decision"]: int(row["count"])
                for row in connection.execute(
                    "SELECT decision, COUNT(*) AS count FROM audits GROUP BY decision"
                )
            }
            violations = {
                row["policy_id"]: int(row["count"])
                for row in connection.execute(
                    """
                    SELECT policy_id, COUNT(*) AS count
                    FROM policy_violations GROUP BY policy_id
                    """
                )
            }
            total = int(
                connection.execute("SELECT COUNT(*) AS count FROM audits").fetchone()[
                    "count"
                ]
            )
            violation_total = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM policy_violations"
                ).fetchone()["count"]
            )
            return {
                "total_audits": total,
                "decisions": decisions,
                "total_violations": violation_total,
                "violations_by_policy": violations,
            }

        return self.database.read(query)

    @staticmethod
    def _load_result(connection: sqlite3.Connection, audit_id: int) -> AuditResult:
        row = connection.execute(
            "SELECT * FROM audits WHERE audit_id = ?", (audit_id,)
        ).fetchone()
        violations = connection.execute(
            """
            SELECT policy_id, policy_version, severity, evidence, turn_index,
                   explanation, recommended_action
            FROM policy_violations WHERE audit_id = ?
            ORDER BY violation_id
            """,
            (audit_id,),
        ).fetchall()
        return AuditResult(
            call_id=row["call_id"],
            decision=AuditDecision(row["decision"]),
            policy_version=row["policy_version"],
            risk_score=row["risk_score"],
            risk_severity=RiskSeverity(row["risk_severity"]),
            review_reasons=tuple(json.loads(row["review_reasons_json"])),
            violations=tuple(
                PolicyViolation(
                    policy_id=item["policy_id"],
                    policy_version=item["policy_version"],
                    severity=RiskSeverity(item["severity"]),
                    evidence=item["evidence"],
                    turn_index=item["turn_index"],
                    explanation=item["explanation"],
                    recommended_action=item["recommended_action"],
                )
                for item in violations
            ),
        )
