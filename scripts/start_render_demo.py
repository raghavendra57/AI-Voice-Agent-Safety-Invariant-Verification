"""Start the VoiceGuard AI demo backend and Streamlit dashboard for Render."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from voiceguard_ai.audit_service import AuditService
from voiceguard_ai.database import Database
from voiceguard_ai.demo import DEMO_API_KEY, sign_sample_events
from voiceguard_ai.ingestion import IngestionAdapter, fingerprint
from voiceguard_ai.models import SampleDataset
from voiceguard_ai.repository import AuditRepository
from voiceguard_ai.settings import RuntimeSettings


def seed_demo_database(database_path: Path) -> int:
    """Populate the demo SQLite database with checked-in sample calls if missing."""
    database_path.parent.mkdir(parents=True, exist_ok=True)
    settings = RuntimeSettings.demo(database_path)
    service = AuditService.from_policy_file(ROOT / "config" / "policies.json")
    payload = json.loads((ROOT / "data" / "sample_calls.json").read_text(encoding="utf-8"))
    dataset = SampleDataset.model_validate(payload)

    inserted = 0
    with Database(
        database_path,
        busy_timeout_ms=settings.database_busy_timeout_ms,
        retry_count=settings.database_retry_count,
    ) as database:
        repository = AuditRepository(database, service.policy_engine.configuration)
        adapter = IngestionAdapter(settings.signing_keys, settings.allowed_sources)
        for sample in dataset.calls:
            signed_events = sign_sample_events(sample)
            verified_events = adapter.verify_batch(
                signed_events, sample.conversation.call_id, live=False
            )
            input_fingerprint = fingerprint(
                {
                    "conversation": sample.conversation.model_dump(mode="json"),
                    "events": [event.model_dump(mode="json") for event in signed_events],
                }
            )
            if repository.existing(sample.conversation.call_id, input_fingerprint) is not None:
                continue
            started = time.perf_counter()
            result = service.audit(sample.conversation, verified_events)
            processing_ms = (time.perf_counter() - started) * 1_000
            repository.save(result, input_fingerprint, processing_ms, verified_events)
            inserted += 1
    return inserted


def wait_for_backend(health_url: str, process: subprocess.Popen[bytes], timeout_seconds: float = 30.0) -> None:
    """Wait until the FastAPI backend answers /health or raise if it exits early."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"FastAPI backend exited early with code {process.returncode}")
        try:
            with urlopen(health_url, timeout=2.0) as response:
                if response.status == 200:
                    return
        except (URLError, TimeoutError, OSError):
            time.sleep(0.25)
    raise TimeoutError(f"FastAPI backend did not become ready at {health_url}")


def _terminate_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


def main() -> int:
    db_path = Path(os.environ.get("VOICEGUARD_DB_PATH", "data/voiceguard.sqlite3"))
    if not db_path.is_absolute():
        db_path = ROOT / db_path

    api_port = int(os.environ.get("VOICEGUARD_API_PORT", "8000"))
    web_port = int(os.environ.get("PORT", "8501"))

    inserted = seed_demo_database(db_path)
    print(f"VoiceGuard demo database ready at {db_path} (newly seeded: {inserted})", flush=True)

    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{SRC_DIR}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(SRC_DIR)
    )
    env["VOICEGUARD_MODE"] = "demo"
    env["VOICEGUARD_DB_PATH"] = str(db_path)
    env["VOICEGUARD_DASHBOARD_URL"] = f"http://127.0.0.1:{api_port}"
    env["VOICEGUARD_DASHBOARD_API_KEY"] = DEMO_API_KEY

    api_proc: subprocess.Popen[bytes] | None = None
    ui_proc: subprocess.Popen[bytes] | None = None
    stopping = False

    def handle_signal(signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True
        _terminate_process(ui_proc)
        _terminate_process(api_proc)

    signal.signal(signal.SIGINT, handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_signal)

    try:
        api_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "voiceguard_ai.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(api_port),
            ],
            cwd=str(ROOT),
            env=env,
        )
        wait_for_backend(f"http://127.0.0.1:{api_port}/health", api_proc)

        ui_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                "dashboard.py",
                "--server.address",
                "0.0.0.0",
                "--server.port",
                str(web_port),
                "--server.headless",
                "true",
            ],
            cwd=str(ROOT),
            env=env,
        )

        while not stopping:
            if api_proc.poll() is not None:
                print(f"FastAPI backend stopped with exit code {api_proc.returncode}", file=sys.stderr)
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                print(f"Streamlit dashboard stopped with exit code {ui_proc.returncode}", file=sys.stderr)
                return ui_proc.returncode or 1
            time.sleep(0.5)
        return 0
    finally:
        _terminate_process(ui_proc)
        _terminate_process(api_proc)


if __name__ == "__main__":
    raise SystemExit(main())
