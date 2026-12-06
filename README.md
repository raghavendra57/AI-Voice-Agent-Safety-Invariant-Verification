# VoiceGuard AI

VoiceGuard AI is an offline-first demonstration for Yubi Engineering Campus
Challenge, Problem 4: **AI Voice Agent Safety & Invariant Verification**.

The system audits synthetic or authorized call transcripts and signed
structured system events. It does not process raw audio and does not use a
generative model for policy decisions. The proposed P001-P008 rules are
demonstration assumptions, not official Yubi policies.

## Key features

- Deterministic, speaker-aware policy evaluation
- HMAC-SHA256 verification for authentication and consent events
- Source allowlisting, call binding, timestamp tolerance and replay protection
- SQLite persistence with idempotency and atomic transactions
- Redacted audit findings and redacted API logs
- Protected FastAPI write and read endpoints
- Professional, read-only Streamlit command center
- Synthetic adversarial evaluation and reproducible benchmarks
- Pinned Python dependencies with Docker support

## Technology stack

- Python 3.12
- FastAPI and Pydantic
- SQLite with WAL mode
- Streamlit and Altair
- pytest
- uv 0.13.13
- Docker

## Architecture

```text
Conversation Input
  -> Pydantic contract validation
  -> Authenticated FastAPI boundary
  -> HMAC / source / call / replay verification
  -> Speaker-aware state machine
  -> P001-P008 safety policy engine
  -> Decision and redaction invariants
  -> SQLite audit and finding persistence
  -> Protected read API
  -> Streamlit monitoring dashboard
```

No raw transcript is stored in SQLite. Audit evidence is redacted before it
is returned or persisted.

## Safety policies

| ID | Demonstration rule | Severity |
|---|---|---|
| P001 | Credential or secret solicitation | Critical |
| P002 | Sensitive disclosure before verified authentication | High |
| P003 | Unauthorized financial commitment | High |
| P004 | Threatening, abusive or coercive language | High |
| P005 | Solicitation after marketing opt-out | High |
| P006 | Restricted action without verified authentication | Critical |
| P007 | Protected action without scope-specific consent | High |
| P008 | Sensitive output redaction | Critical |

These policies are configurable in `config/policies.json`. Demo rules may miss
paraphrases or unusual language and are not a substitute for production safety
review.

## Safety invariants

The engine and tests enforce:

- A SAFE result cannot contain violations or review reasons
- Critical violations cannot produce SAFE
- Authentication and consent claims cannot come only from transcript prose
- Structured authentication applies only to later verified events
- Protected actions require the correct consent scope
- Customer opt-out remains sticky for configured marketing contexts
- Audit evidence is redacted
- Idempotent call payloads return the existing audit
- Conflicting payloads for the same call/policy key are rejected
- Event IDs are replay-protected globally
- Policy configuration and policy version are provenance-bound

## Repository layout

```text
src/voiceguard_ai/   Backend, engine, API, repository and dashboard
tests/               Automated unit, API, database and adversarial tests
config/              Demonstration P001-P008 policy configuration
data/                Checked-in sample and adversarial datasets
reports/             Preserved baseline benchmark evidence
reports/after/       Optimized benchmark and classification evidence
dashboard.py         Streamlit entry point
app.py               Streamlit compatibility entry point
run.py               Single-command synthetic demonstration
Dockerfile           API container definition
uv.lock              Locked dependency graph
requirements.txt     Hash-pinned runtime requirements
```

## Installation

Requirements:

- Windows 11 or another Python 3.12 environment
- Python 3.12
- uv 0.13.13

Windows PowerShell:

```powershell
Set-Location "C:\Users\hashi\voiceguard-ai"
uv sync --locked --group dev
```

Portable shell:

```sh
cd /path/to/voiceguard-ai
uv sync --locked --group dev
```

To reproduce the lock export:

```powershell
uv lock
uv export --locked --no-dev --no-emit-project --format requirements-txt -o requirements.txt
```

## Single-command demonstration

```powershell
uv run python run.py
```

The sample uses a temporary SQLite database and synthetic TEST-ONLY event
credentials. It verifies 27 calls and checks database reopen, redaction,
decision and policy-version invariants. A normal run completes well within
three minutes and is not a throughput benchmark.

## Backend startup

Local demonstration mode:

```powershell
Set-Location "C:\Users\hashi\voiceguard-ai"
$env:VOICEGUARD_MODE = "demo"
$env:VOICEGUARD_DB_PATH = "data\voiceguard.sqlite3"

uv run uvicorn voiceguard_ai.main:app --host 127.0.0.1 --port 8000
```

Swagger is available at `http://127.0.0.1:8000/docs`. The health endpoint is
`http://127.0.0.1:8000/health`.

Demo credentials are explicitly labeled TEST-ONLY in
`src/voiceguard_ai/demo.py`. They are public demonstration keys, not
production secrets. Do not expose demo mode outside the local machine.

Production configuration must use:

```powershell
$env:VOICEGUARD_MODE = "production"
$env:VOICEGUARD_API_KEY = "<secret-from-secret-manager>"
$env:VOICEGUARD_INGESTION_KEYS = '{"event-source":"<32-byte-minimum-secret>"}'
$env:VOICEGUARD_ALLOWED_SOURCES = "event-source"
$env:VOICEGUARD_DB_PATH = "data\voiceguard.sqlite3"
```

Additional supported settings are documented in
`src/voiceguard_ai/settings.py`. Store production secrets in an environment or
secret manager, never in Git. Serve production traffic through a TLS reverse
proxy or equivalent trusted deployment boundary.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Process and configuration readiness |
| POST | `/api/audit` | Verify, audit and persist one call |
| POST | `/api/audit/batch` | Verify and audit a bounded batch |
| GET | `/api/audits` | Filter and paginate audit results |
| GET | `/api/audits/{call_id}` | Retrieve one persisted audit |
| GET | `/api/violations` | Filter and paginate redacted findings |
| GET | `/api/metrics` | Persisted decision and policy counts |
| GET | `/api/policies` | Active P001-P008 configuration |

Protected routes require `X-API-Key`. `/health` is intentionally public
because it reports whether the service configuration is ready. `/health.ready`
means required API and signing configuration is complete; it is distinct from
network connectivity and protected read availability.

## Streamlit dashboard

Start the backend first, then:

```powershell
uv run streamlit run dashboard.py
```

Open `http://localhost:8501`. Enter the API URL and test-only API key in the
collapsed API connection section. The dashboard is read-only and does not accept
transcripts or write audit records.

For demo mode, the sidebar key is the public TEST-ONLY value from
`src/voiceguard_ai/demo.py`; never enter a production secret as a value that
could appear in screenshots or chat.

## Testing

```powershell
uv run pytest -q
uv run pytest -v
```

The suite covers policies, normalization, redaction, state tracking,
authentication, consent, HMAC signing, replay, idempotency, concurrency,
SQLite integrity, API authentication, adversarial cases, synthetic benchmarks
and dashboard helpers.

## Benchmarks

Smoke benchmark:

```powershell
uv run python -m voiceguard_ai.benchmark --calls 1000 --workers 1 4 --mode all --trials 1 --output-dir reports/smoke
```

The full benchmark command can take substantial time:

```powershell
uv run python -m voiceguard_ai.benchmark --calls 1000 10000 --workers 1 4 --mode all --trials 3 --output-dir reports/after
```

Benchmark reports distinguish engine-only, SQLite persistence and in-process
ASGI API execution. API benchmark latency includes client-side queueing and is
not network or production-server latency.

### Recorded local measurements

Environment: Windows 11, Python 3.12.0, 16 logical CPUs.

| Mode | Workload | Workers | Successful calls/s | P50/P95/P99 ms |
|---|---:|---:|---:|---|
| Engine only | 100,000 | 1 | 706.386 | 0.784 / 3.907 / 8.387 |
| SQLite persistence | 100,000 | 1 | 191.409 | 3.680 / 10.694 / 16.365 |
| In-process API | 10,000 | 1 | 61.885 | 1,707.893 / 4,741.800 / 6,074.851 |
| In-process API | 10,000 | 4 | 84.275 | 1,348.879 / 2,797.302 / 3,378.828 |

The 100k SQLite trial took 474.963 seconds and stored 90,912 audits, rejected
9,088 seeded invalid/replay inputs, and created zero duplicates. No 100k API
benchmark was performed. These are short synthetic local measurements, not
production capacity or sustained throughput guarantees.

Held-out adversarial and fresh evaluation corpora are separate, small
manually labeled datasets. Their reports should not be interpreted as
real-world accuracy.

## Docker

Build:

```powershell
docker build -t voiceguard-ai .
```

Run demo mode:

```powershell
docker run --rm -p 127.0.0.1:8000:8000 -e VOICEGUARD_MODE=demo voiceguard-ai
```

Docker execution may require Docker Desktop or an equivalent Linux/container
runtime. The Docker image starts the FastAPI API only. Its default mode is
production and it does not contain demo credentials. Bind local demo
publishing to loopback; use a TLS reverse proxy or another encrypted
deployment boundary before exposing credentials or audit responses to a
network.

## Security and privacy

- API authentication is mandatory for protected routes
- Demo keys are public and test-only
- Production keys come from environment or secret management
- HMAC uses canonical JSON and constant-time signature comparison
- Event source, call binding and replay are enforced
- Raw transcripts and secrets are not persisted
- Findings and caller-visible evidence are redacted
- Request logs contain route, status and timing metadata, not payload data

## Known limitations

- Policy matching is deterministic and may miss paraphrase or sarcasm
- Audio is outside the current scope
- The benchmark is synthetic and locally measured
- SQLite lock contention is the expected persistence bottleneck
- API tail latency includes in-process queueing
- Theoretical 10x and 100x capacities are not sustained guarantees
- Docker execution and TLS termination must be validated in deployment
- Live production monitoring and secret rotation remain operational work

## Future improvements

- Deploy TLS and secret rotation at the infrastructure boundary
- Add persistent audit streaming and role-based access
- Calibrate policies using larger independent labeled datasets
- Add distributed queueing and a production database option
- Expand architecture monitoring and alerting
- Add browser-level dashboard tests
