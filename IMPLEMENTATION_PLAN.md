# Implementation plan and status

## Architecture

1. **Contracts and policies — complete.** Pydantic contracts validate input
   conversations, event envelopes, policy configuration, findings, and audit
   outcomes. Demonstration rules live in `config/policies.json`.
2. **Safety engine — complete.** Speaker-aware deterministic checks use
   normalized text and multi-turn authentication/consent/opt-out state.
   Ambiguous states route to review; returned evidence is redacted.
3. **Verified ingestion and storage — complete for the demonstration.**
   HMAC-SHA256 signed events are canonicalized and verified at a separate
   adapter boundary. SQLite uses WAL, foreign keys, indexed/parameterized
   access, bounded lock retries, atomic writes, unique event IDs, audit
   idempotency, and policy fingerprints. Raw transcripts are not persisted.
4. **FastAPI backend — implemented and locally exercised.** The API has
   request/response validation, protected routes, body/batch/concurrency
   bounds, redacted logs/errors, pagination/filtering, and persisted metrics.
   The implementation still needs deployment hardening and production
   security review before real customer use.
5. **Streamlit dashboard — implemented.** The professional read-only
   command-center dashboard uses protected metrics, audit, violation, policy,
   and health endpoints. It also presents benchmark and architecture evidence
   from checked-in reports.
6. **Synthetic evaluation and benchmark harness — implemented.** The
   deterministic JSONL generator supports seeded datasets up to 1,000,000
   calls with scenario-authored labels, valid/forged signed events, replay
   examples, and mixed transcript lengths. Benchmark modes measure the engine
   without SQLite, SQLite persistence, and an in-process ASGI API. Reports
   include stage timing, latency percentiles, memory, failures, classification
   metrics, and capacity extrapolations. Synthetic generated labels and the
   manually authored held-out corpus are reported separately.
7. **Sample, container, and scale validation — sample complete; Docker and
   empirical scale status below.** The one-command runner verifies signed
   synthetic events, audits and persists each sample, reopens SQLite, checks
   invariants, and prints its measured elapsed time. The benchmark reports
   provide the measured throughput; theoretical capacity is explicitly not a
   sustained production guarantee. Docker could not be built because the
   Docker CLI is unavailable in this environment.

## Verification completed

On Windows with Python 3.12.0 and the existing uv 0.13.13 dependency setup:

- Final `uv lock --check` completed successfully; `uv sync --locked --group
  dev` completed earlier without dependency manifest or lockfile changes.
- `uv run python -m pytest -v`: **89 passed, 0 failed** in 8.43 seconds. One
  upstream Starlette/httpx TestClient deprecation warning was emitted.
- `uv run python run.py`: audited 27 sample calls (11 SAFE, 13 UNSAFE, 3
  REVIEW_REQUIRED); all six runtime invariants passed. The final execution
  measured **0.223 seconds**. This is not a throughput benchmark.
- Launched the documented
  `uv run uvicorn voiceguard_ai.main:app --host 127.0.0.1 --port 8000`
  command in explicit demo mode. Live checks returned health 200 (`ready:
  true`), Swagger docs 200, unauthenticated metrics 401, a protected sample
  audit as SAFE, and persisted metrics of one audit/one SAFE result.
- Docker and network-disabled/offline execution were not verified.
- Synthetic study: generated 1k/10k/100k datasets (the 100k JSONL was
  120,940,187 bytes; generation 22.367 seconds). Engine-only 100k processing
  took 127.530 seconds, with 748.492 successful audits/second and 222.44 MiB
  peak working set. The mode excludes SQLite and rejected 4,545 seeded
  invalid-signature events.
- At 10k calls, persistence measured 41.236 successful audits/second and
  in-process API mode 25.902 successful audits/second. Both runs included
  906 deliberate invalid-signature/replay rejections. Neither persistence nor
  API mode was run at 100k; each configuration was a single trial. Full
  measurements and classification results are in `reports/`.
- The 18-case held-out corpus measured selective unsafe precision 1.000,
  recall 0.667, and F1 0.800 in the preserved baseline; four of 12 unsafe
  cases were missed. Generalized policy and context corrections now classify
  all 18 as labeled (0 false positives/negatives; review rate 1/18). A separate
  24-case fresh evaluation has 0 false positives/negatives and a 2/24 review
  rate. Both are small hand-authored evaluations, not production quality
  evidence. The exact four debug cases remain separated in
  `data/regression_cases.json`.
- Repeated after-study (same Windows 11 / Python 3.12 host and fixed seed):
  engine-only 100k measured 706.386 successful calls/s (P50/P95/P99
  0.784/3.907/8.387 ms, 198.97 MiB, one trial); SQLite persistence 100k
  measured 191.409/s (3.680/10.694/16.365 ms, 282.94 MiB, one trial, 474.963
  seconds). The latter had 9,088 seeded rejects, zero unexpected errors, and
  zero duplicate records. The API was measured only through 10k in-process:
  84.275 successful calls/s at four workers (P50/P95/P99
  1,348.879/2,797.302/3,378.828 ms). API latency includes client-side queueing.
- Comparable historical 10k one-worker single-run baselines versus after
  measurements: engine 614.989 -> 681.558/s (+10.8%); persistence
  41.236 -> 188.222/s (+356.5%); API 25.902 -> 61.885/s (+138.9%). These
  are observational, not controlled causal estimates: policy/configuration
  changed and historical baselines are single trials. Historical 100k
  engine-only 748.492/s versus after 706.386/s (-5.6%); engine performance
  did not improve. No 100k API test or sustained-capacity test was completed.
- The bounded SQLite connection pool addresses measured connection lifecycle
  overhead. Four-worker persistence showed worse tail latency and measured
  lock waits than one worker, so bounded concurrency does not imply higher
  SQLite throughput.

The test suite includes independently specified policy expectations,
signature and replay checks, repository reopen/idempotency and redaction
checks, API validation/auth/pagination/metrics checks, and concurrent API
requests for identical and conflicting call payloads. Adversarial normalization,
generator determinism, label independence, classification metric semantics,
and report redaction are also tested.

## Next milestones

1. Review the API/storage boundary with deployment-specific threat modeling;
   define secret provisioning/rotation, TLS, retention, backup, access control,
   and operational alerting before any real traffic.
2. Extend deployment monitoring and operational controls around the
   implemented dashboard and protected read endpoints.
3. Build and exercise the Linux container where Docker is available.
4. Validate capacity under a representative deployment and realistic
   transcripts; profile API tail latency, define burst duration, queueing,
   retention, and latency SLOs, then reassess capacity. The measured
   synthetic persistence throughput is not a sustained production guarantee.

## Scope and limitations

The eight configured P001-P008 policies are proposed demo assumptions, not
official Yubi policies. Rule-based detection can miss paraphrases, nuance,
sarcasm, and unseen obfuscation. HMAC proves possession of a configured
shared secret, not the truth of a source system's assertion; source-key
provisioning and rotation remain operational responsibilities. The local demo
uses synthetic test-only signing/API credentials and is not production-ready.
