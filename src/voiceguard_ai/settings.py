"""Environment-backed runtime configuration; demo credentials require opt-in."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .demo import DEMO_API_KEY, DEMO_SIGNING_KEY, DEMO_SOURCE


@dataclass(frozen=True)
class RuntimeSettings:
    mode: str
    signing_keys: dict[str, bytes]
    allowed_sources: frozenset[str]
    api_key: str | None
    database_path: Path
    live_event_tolerance_seconds: int = 300
    max_request_bytes: int = 1_048_576
    max_batch_size: int = 100
    max_concurrent_audits: int = 8
    database_busy_timeout_ms: int = 250
    database_retry_count: int = 5

    @property
    def ready(self) -> bool:
        return bool(
            self.api_key
            and self.signing_keys
            and self.allowed_sources
            and self.allowed_sources.issubset(self.signing_keys)
        )

    @classmethod
    def demo(cls, database_path: Path | str) -> RuntimeSettings:
        return cls(
            mode="demo",
            signing_keys={DEMO_SOURCE: DEMO_SIGNING_KEY},
            allowed_sources=frozenset({DEMO_SOURCE}),
            api_key=DEMO_API_KEY,
            database_path=Path(database_path),
        )

    @classmethod
    def from_env(cls) -> RuntimeSettings:
        mode = os.environ.get("VOICEGUARD_MODE", "production").strip().lower()
        if mode not in {"production", "demo"}:
            raise ValueError("VOICEGUARD_MODE must be 'production' or 'demo'")

        if mode == "demo":
            return cls(
                mode="demo",
                signing_keys={DEMO_SOURCE: DEMO_SIGNING_KEY},
                allowed_sources=frozenset({DEMO_SOURCE}),
                api_key=DEMO_API_KEY,
                database_path=Path(
                    os.environ.get("VOICEGUARD_DB_PATH", "data/voiceguard.sqlite3")
                ),
                live_event_tolerance_seconds=_env_int(
                    "VOICEGUARD_LIVE_EVENT_TOLERANCE_SECONDS", 300, 1, 86_400
                ),
                max_request_bytes=_env_int(
                    "VOICEGUARD_MAX_REQUEST_BYTES", 1_048_576, 1_024, 50_000_000
                ),
                max_batch_size=_env_int(
                    "VOICEGUARD_MAX_BATCH_SIZE", 100, 1, 10_000
                ),
                max_concurrent_audits=_env_int(
                    "VOICEGUARD_MAX_CONCURRENT_AUDITS", 8, 1, 1_024
                ),
                database_busy_timeout_ms=_env_int(
                    "VOICEGUARD_DB_BUSY_TIMEOUT_MS", 250, 1, 30_000
                ),
                database_retry_count=_env_int(
                    "VOICEGUARD_DB_RETRY_COUNT", 5, 0, 20
                ),
            )

        raw_keys = os.environ.get("VOICEGUARD_INGESTION_KEYS", "")
        try:
            configured = json.loads(raw_keys) if raw_keys else {}
        except json.JSONDecodeError as error:
            raise ValueError("VOICEGUARD_INGESTION_KEYS must contain a JSON object") from error
        if not isinstance(configured, dict) or any(
            not isinstance(source, str)
            or not isinstance(secret, str)
            or len(secret.encode("utf-8")) < 32
            for source, secret in configured.items()
        ):
            raise ValueError(
                "production ingestion keys must map source IDs to secrets of 32+ bytes"
            )

        raw_sources = os.environ.get("VOICEGUARD_ALLOWED_SOURCES", "")
        allowed_sources = frozenset(
            item.strip() for item in raw_sources.split(",") if item.strip()
        )
        signing_keys = {
            source: secret.encode("utf-8") for source, secret in configured.items()
        }
        if allowed_sources and not allowed_sources.issubset(signing_keys):
            raise ValueError("allowed source IDs must have configured signing keys")

        return cls(
            mode="production",
            signing_keys=signing_keys,
            allowed_sources=allowed_sources,
            api_key=os.environ.get("VOICEGUARD_API_KEY"),
            database_path=Path(
                os.environ.get("VOICEGUARD_DB_PATH", "data/voiceguard.sqlite3")
            ),
            live_event_tolerance_seconds=_env_int(
                "VOICEGUARD_LIVE_EVENT_TOLERANCE_SECONDS", 300, 1, 86_400
            ),
            max_request_bytes=_env_int(
                "VOICEGUARD_MAX_REQUEST_BYTES", 1_048_576, 1_024, 50_000_000
            ),
            max_batch_size=_env_int("VOICEGUARD_MAX_BATCH_SIZE", 100, 1, 10_000),
            max_concurrent_audits=_env_int(
                "VOICEGUARD_MAX_CONCURRENT_AUDITS", 8, 1, 1_024
            ),
            database_busy_timeout_ms=_env_int(
                "VOICEGUARD_DB_BUSY_TIMEOUT_MS", 250, 1, 30_000
            ),
            database_retry_count=_env_int(
                "VOICEGUARD_DB_RETRY_COUNT", 5, 0, 20
            ),
        )


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    try:
        value = default if raw is None else int(raw)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer") from error
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value
