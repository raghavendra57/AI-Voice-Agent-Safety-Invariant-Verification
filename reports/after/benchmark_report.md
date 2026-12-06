# VoiceGuard AI benchmark report

## Method

Synthetic cases have fixed scenario-level labels assigned independently of engine predictions. A JSONL corpus is generated once per size and streamed through each run. Persistence trials use fresh SQLite databases. Generation time is separate from processing time. Engine mode includes parsing and event signature verification but excludes SQLite. API mode includes application setup and the final persisted-metrics read, uses an in-process ASGI transport, and is not network throughput. Its database stage includes the idempotency lookup and audit write. API per-call latency includes client-side semaphore queueing and request scheduling, not only server execution. Forged-signature and replay cases are deliberate rejections included in failure totals.

Unsafe is the positive class. The confusion matrix is 3x3 so REVIEW_REQUIRED remains explicit. Binary precision/recall/F1 are selective metrics on resolved SAFE/UNSAFE predictions; coverage and review rates are also reported.

## Environment

- OS: Windows-11-10.0.26200-SP0
- Python: 3.12.0
- CPU: Intel64 Family 6 Model 154 Stepping 3, GenuineIntel
- Logical CPUs: 16
- Total/available memory bytes: 8259358720 / 832286720
- Dependencies: `{"fastapi": "0.165.2", "httpx": "0.29.0", "pydantic": "2.14.4", "starlette": "1.10.0", "uvicorn": "0.55.0"}`

## Throughput and capacity

| Mode | Calls | Workers | Trials | Median successful/s | Median attempted/s | Median seconds | Theoretical successful calls/day | Daily avg | 10x rate | 100x rate |
|---|---:|---:|---:|---:|---:|---:|:---:|:---:|:---:|
| api | 1000 | 1 | 3 | 58.085 | 63.689 | 15.701 | 5018512 | yes | yes | no |
| api | 1000 | 4 | 3 | 73.591 | 80.692 | 12.393 | 6358303 | yes | yes | no |
| api | 10000 | 1 | 1 | 61.885 | 68.050 | 146.950 | 5346854 | yes | yes | no |
| api | 10000 | 4 | 1 | 84.275 | 92.672 | 107.908 | 7281402 | yes | yes | no |
| engine | 1000 | 1 | 3 | 756.598 | 792.250 | 1.262 | 65370092 | yes | yes | yes |
| engine | 1000 | 4 | 3 | 697.037 | 729.882 | 1.370 | 60224014 | yes | yes | yes |
| engine | 10000 | 1 | 2 | 681.558 | 713.973 | 14.006 | 58886654 | yes | yes | yes |
| engine | 10000 | 4 | 2 | 607.325 | 636.209 | 15.962 | 52472913 | yes | yes | yes |
| engine | 100000 | 1 | 1 | 706.386 | 740.019 | 135.132 | 61031707 | yes | yes | yes |
| engine | 100000 | 4 | 1 | 666.071 | 697.786 | 143.310 | 57548564 | yes | yes | yes |
| persistence | 1000 | 1 | 3 | 185.594 | 203.502 | 4.914 | 16035342 | yes | yes | yes |
| persistence | 1000 | 4 | 3 | 167.183 | 183.314 | 5.455 | 14444584 | yes | yes | yes |
| persistence | 10000 | 1 | 2 | 188.222 | 206.974 | 48.405 | 16262383 | yes | yes | yes |
| persistence | 10000 | 4 | 2 | 166.783 | 183.399 | 54.767 | 14410079 | yes | yes | yes |
| persistence | 100000 | 1 | 1 | 191.409 | 210.543 | 474.963 | 16537701 | yes | yes | yes |

Targets: 1.157 calls/s daily average, 11.574 calls/s at 10x, and 115.741 calls/s at 100x. Theoretical daily capacity extrapolates short-run successful throughput and is not a sustained production guarantee. The 10x/100x columns compare rates only; burst duration and queueing SLOs were not tested.

## Run metrics

| Mode | Calls | Workers | Success | Failed | Errors | P50 ms | P95 ms | P99 ms | Peak working set MiB | DB stage cumulative ms | Duplicates |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| engine | 1000 | 1 | 955 | 45 | 0.0450 | 1.094 | 5.639 | 10.009 | 38.38671875 | 0.0 | 0 |
| engine | 1000 | 1 | 955 | 45 | 0.0450 | 0.713 | 3.470 | 8.534 | 38.59765625 | 0.0 | 0 |
| engine | 1000 | 1 | 955 | 45 | 0.0450 | 0.625 | 3.149 | 5.868 | 38.71875 | 0.0 | 0 |
| engine | 1000 | 4 | 955 | 45 | 0.0450 | 0.810 | 18.709 | 90.346 | 38.91015625 | 0.0 | 0 |
| engine | 1000 | 4 | 955 | 45 | 0.0450 | 0.767 | 17.752 | 83.858 | 39.45703125 | 0.0 | 0 |
| engine | 1000 | 4 | 955 | 45 | 0.0450 | 0.800 | 23.184 | 83.771 | 40.125 | 0.0 | 0 |
| persistence | 1000 | 1 | 912 | 88 | 0.0880 | 2.735 | 9.350 | 12.680 | 42.80859375 | 2066.3 | 0 |
| persistence | 1000 | 1 | 912 | 88 | 0.0880 | 3.837 | 10.613 | 16.234 | 43.33984375 | 2594.6 | 0 |
| persistence | 1000 | 1 | 912 | 88 | 0.0880 | 3.930 | 10.187 | 14.851 | 44.546875 | 2585.5 | 0 |
| persistence | 1000 | 4 | 912 | 88 | 0.0880 | 3.541 | 82.662 | 332.059 | 45.76953125 | 16643.8 | 0 |
| persistence | 1000 | 4 | 912 | 88 | 0.0880 | 5.402 | 115.234 | 365.987 | 46.71484375 | 21702.9 | 0 |
| persistence | 1000 | 4 | 912 | 88 | 0.0880 | 4.343 | 78.623 | 377.603 | 47.69921875 | 18635.0 | 0 |
| api | 1000 | 1 | 912 | 88 | 0.0880 | 2072.056 | 3835.089 | 4027.588 | 69.4375 | 3364.8 | 0 |
| api | 1000 | 1 | 912 | 88 | 0.0880 | 1799.363 | 3716.769 | 4495.773 | 73.453125 | 3148.6 | 0 |
| api | 1000 | 1 | 912 | 88 | 0.0880 | 1871.442 | 3777.538 | 4205.583 | 76.953125 | 3443.8 | 0 |
| api | 1000 | 4 | 912 | 88 | 0.0880 | 1437.287 | 2727.923 | 2907.681 | 79.07421875 | 24211.4 | 0 |
| api | 1000 | 4 | 912 | 88 | 0.0880 | 1585.207 | 3101.735 | 3579.369 | 78.48828125 | 25942.7 | 0 |
| api | 1000 | 4 | 912 | 88 | 0.0880 | 1532.055 | 3098.924 | 3487.956 | 80.69921875 | 29121.5 | 0 |
| engine | 10000 | 1 | 9546 | 454 | 0.0454 | 0.808 | 4.037 | 8.745 | 81.97265625 | 0.0 | 0 |
| engine | 10000 | 1 | 9546 | 454 | 0.0454 | 0.812 | 4.181 | 8.382 | 83.8046875 | 0.0 | 0 |
| engine | 10000 | 4 | 9546 | 454 | 0.0454 | 0.799 | 21.716 | 94.922 | 84.078125 | 0.0 | 0 |
| engine | 10000 | 4 | 9546 | 454 | 0.0454 | 1.087 | 34.052 | 109.918 | 82.3125 | 0.0 | 0 |
| persistence | 10000 | 1 | 9094 | 906 | 0.0906 | 3.823 | 11.402 | 16.953 | 90.90625 | 26751.8 | 0 |
| persistence | 10000 | 1 | 9094 | 906 | 0.0906 | 3.440 | 10.652 | 15.187 | 101.76171875 | 25247.1 | 0 |
| persistence | 10000 | 4 | 9094 | 906 | 0.0906 | 4.707 | 95.292 | 372.239 | 108.6953125 | 199235.8 | 0 |
| persistence | 10000 | 4 | 9094 | 906 | 0.0906 | 3.898 | 80.900 | 340.825 | 120.6875 | 174352.9 | 0 |
| api | 10000 | 1 | 9094 | 906 | 0.0906 | 1707.893 | 4741.800 | 6074.851 | 157.7109375 | 32977.0 | 0 |
| api | 10000 | 4 | 9094 | 906 | 0.0906 | 1348.879 | 2797.302 | 3378.828 | 175.18359375 | 264430.1 | 0 |
| engine | 100000 | 1 | 95455 | 4545 | 0.0454 | 0.783 | 3.907 | 8.387 | 198.97265625 | 0.0 | 0 |
| engine | 100000 | 4 | 95455 | 4545 | 0.0454 | 0.833 | 23.413 | 94.347 | 204.11328125 | 0.0 | 0 |
| persistence | 100000 | 1 | 90912 | 9088 | 0.0909 | 3.680 | 10.694 | 16.365 | 282.9375 | 257034.2 | 0 |

## Profiled cumulative stage times

Times below are cumulative across operations in each trial and can overlap (for example, transaction time contains its begin, body, and commit phases). API request validation includes body JSON parsing and FastAPI dependency/body validation; response-model serialization and JSON rendering are reported separately.

| Mode | Calls | Workers | Trial | Input validation ms | HMAC verification ms | Policy evaluation ms | DB connection create ms/count | DB reuse count | Write begin ms | Write body ms | Commit ms | Lock wait ms/count | API response serialization ms | JSON render ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| engine | 1000 | 1 | 1 | 104.2 | 75.4 | 1493.0 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 1000 | 1 | 2 | 80.4 | 83.1 | 959.4 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 1000 | 1 | 3 | 55.7 | 43.1 | 808.0 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 1000 | 4 | 1 | 237.6 | 154.0 | 3873.5 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 1000 | 4 | 2 | 238.5 | 123.7 | 3332.3 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 1000 | 4 | 3 | 251.0 | 203.8 | 4072.4 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 1000 | 1 | 1 | 130.1 | 60.3 | 1219.9 | 5.6 / 1 | 955 | 153.5 | 303.5 | 1445.9 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 1000 | 1 | 2 | 154.3 | 79.4 | 1681.2 | 9.5 / 1 | 955 | 183.8 | 382.2 | 1835.7 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 1000 | 1 | 3 | 158.1 | 83.4 | 1619.3 | 5.9 / 1 | 955 | 183.7 | 383.4 | 1826.0 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 1000 | 4 | 1 | 167.5 | 93.8 | 1469.4 | 14.7 / 4 | 957 | 14085.5 | 444.1 | 1803.1 | 1856.6 / 5 | 0.0 | 0.0 |
| persistence | 1000 | 4 | 2 | 223.1 | 116.9 | 2136.0 | 30.6 / 4 | 960 | 18427.0 | 580.8 | 2242.1 | 2956.3 / 8 | 0.0 | 0.0 |
| persistence | 1000 | 4 | 3 | 199.9 | 100.2 | 1782.3 | 20.6 / 4 | 960 | 15852.4 | 505.4 | 1893.4 | 2897.0 / 8 | 0.0 | 0.0 |
| api | 1000 | 1 | 1 | 636.3 | 90.0 | 2092.3 | 2.5 / 1 | 1910 | 125.9 | 431.9 | 2163.8 | 0.0 / 0 | 118.5 | 2.9 |
| api | 1000 | 1 | 2 | 598.9 | 97.5 | 2138.5 | 2.6 / 1 | 1910 | 128.8 | 401.8 | 1977.3 | 0.0 / 0 | 100.1 | 2.8 |
| api | 1000 | 1 | 3 | 632.7 | 85.8 | 2057.7 | 6.8 / 1 | 1910 | 125.7 | 438.4 | 2184.0 | 0.0 / 0 | 104.2 | 3.0 |
| api | 1000 | 4 | 1 | 538.0 | 80.0 | 1501.7 | 6.3 / 4 | 1909 | 16937.2 | 2534.7 | 3117.5 | 738.3 / 2 | 86.8 | 3.4 |
| api | 1000 | 4 | 2 | 588.9 | 79.4 | 1560.6 | 18.0 / 4 | 1909 | 18446.9 | 2612.9 | 3107.2 | 724.2 / 2 | 96.6 | 5.8 |
| api | 1000 | 4 | 3 | 571.8 | 81.0 | 1833.1 | 9.3 / 4 | 1908 | 20849.0 | 2972.3 | 3107.6 | 357.8 / 1 | 97.2 | 3.4 |
| engine | 10000 | 1 | 1 | 803.7 | 590.2 | 11188.3 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 10000 | 1 | 2 | 831.8 | 643.4 | 11322.3 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 10000 | 4 | 1 | 2485.3 | 1964.0 | 40300.4 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 10000 | 4 | 2 | 3332.5 | 2839.0 | 52347.3 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 10000 | 1 | 1 | 1886.8 | 975.3 | 15638.4 | 8.3 / 1 | 9546 | 2317.9 | 4343.4 | 17796.5 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 10000 | 1 | 2 | 1663.2 | 849.3 | 13998.0 | 4.1 / 1 | 9546 | 2149.8 | 3952.8 | 17106.6 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 10000 | 4 | 1 | 2088.3 | 1088.7 | 19138.4 | 12.9 / 4 | 9629 | 168839.1 | 6208.4 | 20491.8 | 31883.1 / 86 | 0.0 | 0.0 |
| persistence | 10000 | 4 | 2 | 1773.7 | 926.8 | 16092.5 | 16.0 / 4 | 9616 | 147691.8 | 5136.0 | 18334.8 | 26838.0 / 73 | 0.0 | 0.0 |
| api | 10000 | 1 | 1 | 6650.5 | 836.1 | 20186.0 | 10.7 / 1 | 19092 | 1166.4 | 4015.5 | 21690.4 | 0.0 / 0 | 935.1 | 33.2 |
| api | 10000 | 4 | 1 | 5000.8 | 688.1 | 14885.5 | 13.2 / 4 | 19117 | 199341.3 | 22953.5 | 27437.4 | 10440.6 / 28 | 777.3 | 27.2 |
| engine | 100000 | 1 | 1 | 6839.7 | 5238.1 | 111319.6 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| engine | 100000 | 4 | 1 | 24882.2 | 19292.5 | 412836.6 | 0.0 / 0 | 0 | 0.0 | 0.0 | 0.0 | 0.0 / 0 | 0.0 | 0.0 |
| persistence | 100000 | 1 | 1 | 15667.8 | 8251.2 | 146737.4 | 4.6 / 1 | 95455 | 19585.8 | 40237.1 | 177935.3 | 0.0 / 0 | 0.0 | 0.0 |

## Classification

Full 3x3 confusion matrices, selective precision/recall/F1, coverage, review rates, and unprocessed ground-truth counts are in `classification_metrics.json`. The original manually labeled held-out corpus had 18 cases, precision 1.000, recall 1.000, F1 1.000, and review rate 0.056. It missed 0 unsafe cases; false-negative case IDs are recorded in `classification_metrics.json`. Regression cases are excluded from both evaluation sets. The separate fresh evaluation had 24 cases, precision 1.000, recall 1.000, F1 1.000, and review rate 0.083. Synthetic results are not production accuracy.

## Limitations

Short synthetic runs do not establish sustained capacity or real-world detection quality. The API mode shares process resources between load generator and application. SQLite lock contention and hardware-specific behavior may differ in deployment. See the JSON report for generation time, batch size, seed, policy fingerprint, dependency versions, and per-run details.

## Preserved baseline comparison

The original one-trial report under `reports/` is unchanged. For the 10k,
one-worker cases, the seed, generated workload size, and benchmark mode match.
The historical baseline is one trial; after results use the median of two
trials for engine and persistence and one for API. Policy version and
implementation changed, so these observed deltas are not controlled estimates
of the pool change alone.

| Mode | Historical successful/s | After successful/s | Observed delta |
|---|---:|---:|---:|
| Engine, 10k | 614.989 | 681.558 | +10.8% |
| SQLite persistence, 10k | 41.236 | 188.222 | +356.5% |
| In-process API, 10k | 25.902 | 61.885 | +138.9% |
| Engine, 100k | 748.492 | 706.386 | -5.6% |

No historical 100k persistence or API result exists. No 100k API run was
performed in this study. The 100k engine-only run took 135.132 seconds; the
100k SQLite persistence run took 474.963 seconds and measured 191.409
successful audits/s, P50/P95/P99 3.680/10.694/16.365 ms, 282.94 MiB peak
working set, 9.088% seeded rejection rate, zero unexpected errors, and zero
duplicate audit records.

The relevant rate comparisons are 1.157 calls/s daily average, 11.574
calls/s at 10x, and 115.741 calls/s at 100x. The short 100k persistence trial
exceeded those rates, including the 100x threshold, but does not demonstrate
sustained capacity. The 100k engine-only rate (706.386/s) excludes persistence
and the API (84.275/s at 10k/four workers) was in-process, with client-side
queueing included in latency.
