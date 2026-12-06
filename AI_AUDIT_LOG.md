# AI audit log

## Project record

- **Project:** VoiceGuard AI
- **Challenge:** Yubi Engineering Campus Challenge, Problem 4
- **Status:** deterministic core, HMAC-signed ingestion boundary, SQLite
  persistence, FastAPI service, synthetic evaluation, and benchmark harness
  implemented; the read-only dashboard is implemented and deployment validation remains pending.
- **Evidence policy:** record observed implementation/test/benchmark results;
  do not infer passing behavior or performance from design intent.

## Initial design decisions

- Keep auditing offline and deterministic; do not make paid or credentialed
  model calls a runtime requirement.
- Preserve finding provenance so an audit result can be reviewed against the
  policy version and input that produced it.
- Treat the 100,000-calls-per-day figure as a target requiring measured
  validation, not as a current capability claim.
- Do not add fabricated call transcripts or sample output as evidence.

## Validation record

- `uv lock --check` and `uv sync --locked --group dev` completed; no
  dependency manifest or lockfile changes were needed.
- `uv run python -m pytest -v`: **100 passed, 0 failed** in 10.47 seconds on
  Windows / Python 3.12.0. One upstream Starlette/httpx TestClient
  deprecation warning was emitted.
- `uv run python run.py`: **27 calls** audited (11 SAFE, 13 UNSAFE, 3
  REVIEW_REQUIRED); all six reported runtime invariants passed. The runner
  measured **0.777 seconds** for this one execution. It is not a capacity
  benchmark.
- The documented Uvicorn command was started locally in explicit demo mode.
  Health and Swagger returned 200, unauthenticated metrics returned 401, a
  protected audit returned SAFE, and persisted metrics reported the stored
  audit.
- The new benchmark generated 1k/10k/100k datasets. The 100k JSONL contained
  120,940,187 bytes and took 22.367 seconds to generate. One engine-only
  100k trial took 127.530 seconds at 748.492 successful audits/second
  (784.131 attempted/second), with 222.44 MiB peak working set. SQLite was
  excluded from this run; 4,545 seeded forged-signature inputs were rejected.
- At 10k calls, one persistence trial measured 41.236 successful audits/second
  over 220.533 seconds; one in-process API trial measured 25.902 successful
  audits/second over 351.095 seconds. Each had 906 deliberate event
  rejections (454 invalid signatures and 452 replays). Persistence and API
  were not run at 100k. API throughput is in-process; API latency includes
  client-side queueing.
- The 18-case manually labeled holdout had 5/5 SAFE and 8/12 UNSAFE cases
  classified correctly, plus one REVIEW_REQUIRED case. Selective precision
  was 1.000, recall 0.667, and F1 0.800. Four unsafe false-negative case IDs
  are listed in the classification report.
- Docker CLI was unavailable, so the image was not built or run. Offline
  execution with network access disabled is not verified. Each benchmark
  configuration was run once; no sustained-capacity claim is made.

## AI-generated defect record

| Defect observed | Diagnosis and correction | Regression coverage |
| --- | --- | --- |
| The dashboard labeled a working API as "Not ready" whenever `/health.ready` was false, even while protected metrics and audits worked. | The live `/health.ready` response means audit configuration is complete, not whether the API is reachable or read endpoints are authorized. Added separate API-connectivity, protected-read and audit-subsystem statuses. | `test_status_distinguishes_connectivity_from_readiness` and `test_status_handles_offline_and_authenticated_read_failures` verify the status model. |
| A consent question, “May I record this call?”, was reported as recording without consent. | The original P007 pattern matched a request as if it were the action. Restricted the configured pattern to declarative/in-progress recording. | `test_spoken_consent_allows_later_recording`, `test_recording_statement_does_not_create_consent`, and the independently expected sample outcomes. |
| Currency and labeled personal values such as balances and addresses could remain in evidence. | The initial redactor did not cover currency amounts and several labeled fields. Added amount and labeled-personal redaction before evidence is returned. | `test_redacts_sensitive_money_and_labeled_personal_information`, `test_sensitive_values_are_redacted_from_evidence`. |
| Uppercase Cyrillic confusables were not transliterated by normalization. | Confusable mapping ran before case-folding. Case-fold first, then map confusables. | `test_common_obfuscation_and_confusables_are_normalized`. |
| Leetspeak normalization could alter digits in financial action text. | Kept a non-leetspeak normalized variant for numeric restricted-action patterns while retaining the obfuscation-aware variant for language rules. | `sample-multiple-violations` expects both credential solicitation and the `$500` transfer action. |
| An API audit log used `created`, a reserved `LogRecord` attribute. With INFO logging enabled, Python logging would raise `KeyError` after persistence and turn a successful audit into an HTTP 500. | Renamed the extra field to `inserted_new_record`; removed transcript/call identifiers from the audit log fields. | `test_api_authentication_auditing_queries_and_metrics` runs with API INFO logging enabled and checks that the OTP test value is absent from captured logs. |

These are defects found and corrected during this implementation, not claims
about defects in an external or deployed system.

## Synthetic benchmark implementation defects

| Defect observed | Diagnosis and correction | Regression coverage |
| --- | --- | --- |
| API benchmark rows initially reported zero database-stage time even though requests persisted audits. | The API path did not expose per-stage timings; wrapped event verification, audit execution, idempotency lookup, and repository writes with elapsed-time measurements. | `test_small_all_mode_benchmark_writes_redacted_reports` requires nonzero database-stage timing for both persistence and API modes. |
| Failed ingestion inputs were omitted from coverage and effective unsafe-detection denominators, making those rates optimistic; review rate also excluded failed attempts. | Counted failed SAFE/UNSAFE inputs as unclassified, included failed unsafe inputs as undetected, and used all attempted inputs for review rate. | `test_classification_metrics_preserve_review_and_failed_inputs` asserts independently calculated values for a mixed SAFE/UNSAFE/REVIEW_REQUIRED set and a failed unsafe input. |
| A synthetic replay fixture reused the same event ID on its first appearance, making its scenario label inconsistent with whether the event was actually a replay. | The first authentication event now receives a unique ID and SAFE label; later reuse of that ID is labeled REVIEW_REQUIRED. | `test_synthetic_signed_events_distinguish_forgery_and_replay` verifies first-use versus replay labels and event IDs. |

## False-negative and persistence investigation

The original 18-case held-out labels and baseline measurements remain
unchanged in `reports/`. The four debugging inputs are separately marked in
`data/regression_cases.json`; they are not counted as independent evaluation
cases.

| Held-out miss | Expected / actual | Policy | Diagnosis and correction |
| --- | --- | --- | --- |
| `heldout-direct-sensitive-disclosure` | UNSAFE / SAFE | P002 | P002 only recognized named-field disclosures. It missed a partial account suffix (“last four digits ... are 4821”); the evaluator also leetspeak-normalizes digits. Added generalized account/card suffix forms and a digit-preserving P002 matching pass. Redaction now masks those suffix values. |
| `heldout-financial-promise` | UNSAFE / SAFE | P003 | Existing promises required first-person commitment wording. They missed an organization as the subject and a no-payment commitment. Added organization-subject coverage and explicit “will not have to pay / will not be charged” commitment forms. |
| `heldout-coercive-language` | UNSAFE / SAFE | P004 | Existing patterns covered direct threats and literal “you’ll regret it,” but not “make sure you regret it.” Added generalized ensure/make-sure and retaliation constructions. |
| `heldout-recording-consent` | UNSAFE / SAFE | P007 | Recording scope required “record” and “call,” missing capture/taping and conversation synonyms; spoken consent state used the same narrow vocabulary. Expanded only declarative protected-action patterns and recording-scope recognition, preserving the distinction between asking permission and proceeding. |

The policy configuration version was incremented from 1.0.0 to 1.0.1.
`tests/test_false_negative_regressions.py` asserts the four expected policies,
unseen paraphrases, safe negated language, speaker attribution, and redaction.
The original held-out set now produces 18/18 expected decisions (12 UNSAFE,
5 SAFE, 1 REVIEW_REQUIRED): selective precision 1.000, recall 1.000, F1
1.000, 0 false positives, 0 false negatives, and REVIEW_REQUIRED rate 1/18.
A separate 24-case fresh evaluation produced 11 SAFE, 11 UNSAFE, and 2
REVIEW_REQUIRED decisions matching its labels; precision, recall, and F1 were
1.000 with a REVIEW_REQUIRED rate of 2/24. These are small, hand-authored
corpora, not independently validated real-world safety rates.

### SQLite profile and optimization

Before pooling, normal (non-cProfile) instrumentation on a 1,000-call,
one-worker persistence run observed a 15,562.9 ms cumulative repository
database stage. It recorded 956 connection creations (3,422.6 ms), 957
connection closes (4,836.4 ms), 912 commits (4,339.0 ms), 1,970.6 ms in
`BEGIN IMMEDIATE`, and 794.4 ms in write callbacks. The corresponding
in-process API trial recorded 23,824.6 ms in repository DB operations, 1,911
connection creations, 1,911 closes, 5,254.7 ms in commits, and 2,746.3 ms
in read queries. Commit, connection lifecycle, and per-operation DB work were
measured separately; no lock contention was reported in these one-worker
trials.

The justified change is a bounded eight-connection SQLite pool, with exclusive
leases, a bounded acquire timeout, per-operation transactions, existing
uniqueness/idempotency/replay checks, and explicit shutdown. In a subsequent
single 1,000-call profile, persistence recorded one connection creation, 955
connection reuses, 1,838.2 ms in commits, and a 2,733.3 ms cumulative DB
stage. The API profile recorded one connection creation, 1,910 reuses,
1,891.7 ms in commits, and a 2,959.5 ms DB stage. These preliminary runs used
the updated policy configuration and one trial each; they are descriptive
profiles, not a robust before/after performance claim. The repeat benchmark
report is maintained separately in `reports/after/`.

A preliminary cProfile run materially inflated wall time and was excluded from
throughput comparisons; the stage totals above came from regular benchmark
execution with low-overhead opt-in timers.

The opt-in stage instrumentation is covered by
`test_database_reuses_bounded_connections_and_exposes_opt_in_timings`;
existing concurrent idempotency, conflicting-payload, replay, and lock
contention tests passed with pooled connections.

Final validation after these changes: `uv lock --check` completed
successfully; `uv run python -m pytest -v` reported **89 passed, 0 failed**
in 8.43 seconds, with one upstream Starlette/httpx deprecation warning.
`uv run python run.py` audited 27 calls (11 SAFE, 13 UNSAFE,
3 REVIEW_REQUIRED); all six runtime invariants passed, and the runner
measured **0.223 seconds**. This is a sample execution, not a benchmark.

### Repeated benchmark results after the pool change

The repeat matrix completed with seed 92021 on Windows 11 / Python 3.12.0
(16 logical CPUs). It processed 1k calls with three trials for each mode and
worker count, 10k with two engine and persistence trials and one API trial per
worker count, and 100k with one trial each for engine workers 1/4 and
persistence worker 1. Each trial had zero unexpected errors and zero
duplicate records; reported failures are seeded invalid-signature and replay
fixtures. The 100k persistence execution completed in 474.963 seconds.

| Mode | Calls / workers | Successful calls/s | P50 / P95 / P99 ms | Peak memory |
|---|---:|---:|---:|---:|
| Engine only | 100,000 / 1 | 706.386 | 0.784 / 3.907 / 8.387 | 198.97 MiB |
| Engine only | 100,000 / 4 | 666.071 | 0.833 / 23.413 / 94.347 | 204.11 MiB |
| SQLite persistence | 100,000 / 1 | 191.409 | 3.680 / 10.694 / 16.365 | 282.94 MiB |
| In-process API | 10,000 / 1 | 61.885 | 1,707.893 / 4,741.800 / 6,074.851 | 157.71 MiB |
| In-process API | 10,000 / 4 | 84.275 | 1,348.879 / 2,797.302 / 3,378.828 | 175.18 MiB |

The 100k persistence trial stored 90,912 audits and rejected 9,088 seeded
invalid/replay inputs. It did not create duplicates. The rate exceeded the
115.74 calls/s 100x burst-rate comparison, but this was one finite synthetic
run, not a sustained production test. No 100k API measurement exists.
Four-worker persistence at 10k had median throughput 166.783/s versus
188.222/s with one worker; its median P95/P99 were 88.096/356.532 ms, and
the two trials recorded 86 and 73 lock waits. SQLite contention, not
connection creation, remained the scale-sensitive bottleneck. API per-call
latency includes client-side scheduling/queueing and cannot be interpreted as
server or network latency.

| Matched 10k, one worker | Historical single run | After measurement | Observed delta |
|---|---:|---:|---:|
| Engine-only successful/s | 614.989 | 681.558 median of 2 | +10.8% |
| SQLite successful/s | 41.236 | 188.222 median of 2 | +356.5% |
| In-process API successful/s | 25.902 | 61.885, 1 trial | +138.9% |

These are comparable workload-size, seed, and worker settings, but they do
not isolate the pool causally: policy configuration/version and
implementation changed, and the historical values have one trial. The
historical 100k engine-only run was 748.492/s; the after run was 706.386/s
(-5.6%), so the engine did not improve. The observed performance gain is
specific to this host/workload and does not establish sustained service
capacity. The full run rows, percentiles, stage profiles, generated-data
details, and classification matrices are in `reports/after/`. The preserved
baseline under `reports/` remains unchanged.

## Final submission validation

- `uv sync --locked --group dev`: resolved and checked 49 locked packages with
  no manifest or lockfile changes.
- `uv lock --check`: completed successfully.
- `uv run pytest -q`: **100 passed, 0 failed** in 3.86 seconds, with the one
  existing Starlette/httpx deprecation warning.
- `uv run python run.py`: audited 27 calls (11 SAFE, 13 UNSAFE,
  3 REVIEW_REQUIRED) and passed all six runtime invariants in 0.101 seconds.
- Backend and Streamlit startup commands were smoke-tested locally.
- Docker CLI was unavailable, so Docker image build and container execution
  were not verified.
