# VoiceGuard AI benchmark report

## Method

Synthetic cases have fixed scenario-level labels assigned independently of engine predictions. A JSONL corpus is generated once per size and streamed through each run. Persistence trials use fresh SQLite databases. Generation time is separate from processing time. Engine mode includes parsing and event signature verification but excludes SQLite. API mode includes application setup and the final persisted-metrics read, uses an in-process ASGI transport, and is not network throughput. Its database stage includes the idempotency lookup and audit write. API per-call latency includes client-side semaphore queueing and request scheduling, not only server execution. Forged-signature and replay cases are deliberate rejections included in failure totals.

Unsafe is the positive class. The confusion matrix is 3x3 so REVIEW_REQUIRED remains explicit. Binary precision/recall/F1 are selective metrics on resolved SAFE/UNSAFE predictions; coverage and review rates are also reported.

## Environment

- OS: Windows-11-10.0.26200-SP0
- Python: 3.12.0
- CPU: Intel64 Family 6 Model 154 Stepping 3, GenuineIntel
- Logical CPUs: 16
- Total/available memory bytes: 8259358720 / 770826240
- Dependencies: `{"fastapi": "0.165.2", "httpx": "0.29.0", "pydantic": "2.14.4", "starlette": "1.10.0", "uvicorn": "0.55.0"}`

## Throughput and capacity

| Mode | Calls | Workers | Trials | Median successful/s | Median attempted/s | Median seconds | Theoretical successful calls/day | Daily avg | 10x rate | 100x rate |
|---|---:|---:|---:|---:|---:|---:|:---:|:---:|:---:|
| api | 1000 | 1 | 1 | 41.803 | 45.837 | 21.817 | 3611780 | yes | yes | no |
| api | 1000 | 2 | 1 | 32.178 | 35.283 | 28.342 | 2780214 | yes | yes | no |
| api | 1000 | 4 | 1 | 40.738 | 44.669 | 22.387 | 3519739 | yes | yes | no |
| api | 1000 | 8 | 1 | 35.655 | 39.096 | 25.578 | 3080601 | yes | yes | no |
| api | 10000 | 1 | 1 | 25.902 | 28.482 | 351.095 | 2237919 | yes | yes | no |
| engine | 1000 | 1 | 1 | 1419.873 | 1486.777 | 0.673 | 122676985 | yes | yes | yes |
| engine | 1000 | 2 | 1 | 1408.723 | 1475.103 | 0.678 | 121713674 | yes | yes | yes |
| engine | 1000 | 4 | 1 | 1393.788 | 1459.464 | 0.685 | 120423268 | yes | yes | yes |
| engine | 1000 | 8 | 1 | 368.985 | 386.371 | 2.588 | 31880279 | yes | yes | yes |
| engine | 10000 | 1 | 1 | 614.989 | 644.237 | 15.522 | 53135009 | yes | yes | yes |
| engine | 10000 | 2 | 1 | 404.489 | 423.726 | 23.600 | 34947867 | yes | yes | yes |
| engine | 10000 | 4 | 1 | 323.510 | 338.896 | 29.508 | 27951251 | yes | yes | yes |
| engine | 10000 | 8 | 1 | 371.188 | 388.841 | 25.717 | 32070607 | yes | yes | yes |
| engine | 100000 | 1 | 1 | 748.492 | 784.131 | 127.530 | 64669717 | yes | yes | yes |
| persistence | 1000 | 1 | 1 | 72.287 | 79.262 | 12.616 | 6245606 | yes | yes | no |
| persistence | 1000 | 2 | 1 | 66.399 | 72.806 | 13.735 | 5736901 | yes | yes | no |
| persistence | 1000 | 4 | 1 | 57.196 | 62.715 | 15.945 | 4941747 | yes | yes | no |
| persistence | 1000 | 8 | 1 | 49.771 | 54.574 | 18.324 | 4300254 | yes | yes | no |
| persistence | 10000 | 1 | 1 | 41.236 | 45.345 | 220.533 | 3562831 | yes | yes | no |

Targets: 1.157 calls/s daily average, 11.574 calls/s at 10x, and 115.741 calls/s at 100x. Theoretical daily capacity extrapolates short-run successful throughput and is not a sustained production guarantee. The 10x/100x columns compare rates only; burst duration and queueing SLOs were not tested.

## Run metrics

| Mode | Calls | Workers | Success | Failed | Errors | P50 ms | P95 ms | P99 ms | Peak working set MiB | DB stage cumulative ms | Duplicates |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| engine | 1000 | 1 | 955 | 45 | 0.0450 | 0.462 | 1.791 | 3.285 | 36.3046875 | 0.0 | 0 |
| persistence | 1000 | 1 | 912 | 88 | 0.0880 | 13.006 | 18.168 | 23.262 | 40.765625 | 11109.3 | 0 |
| api | 1000 | 1 | 912 | 88 | 0.0880 | 2676.318 | 4986.067 | 5279.793 | 64.59375 | 14712.9 | 0 |
| engine | 1000 | 2 | 955 | 45 | 0.0450 | 0.482 | 2.555 | 19.268 | 64.22265625 | 0.0 | 0 |
| persistence | 1000 | 2 | 912 | 88 | 0.0880 | 25.929 | 46.736 | 55.577 | 67.4453125 | 25923.3 | 0 |
| api | 1000 | 2 | 912 | 88 | 0.0880 | 3563.460 | 6786.980 | 7278.431 | 73.5546875 | 48883.1 | 0 |
| engine | 1000 | 4 | 955 | 45 | 0.0450 | 0.479 | 2.718 | 48.658 | 72.40234375 | 0.0 | 0 |
| persistence | 1000 | 4 | 912 | 88 | 0.0880 | 51.737 | 143.871 | 181.953 | 75.44921875 | 61261.2 | 0 |
| api | 1000 | 4 | 912 | 88 | 0.0880 | 2699.796 | 5258.826 | 5732.562 | 81.12890625 | 79282.1 | 0 |
| engine | 1000 | 8 | 955 | 45 | 0.0450 | 1.901 | 81.265 | 243.532 | 80.734375 | 0.0 | 0 |
| persistence | 1000 | 8 | 912 | 88 | 0.0880 | 113.334 | 326.461 | 490.155 | 81.64453125 | 138137.4 | 0 |
| api | 1000 | 8 | 912 | 88 | 0.0880 | 3203.260 | 6784.402 | 7251.055 | 85.97265625 | 173504.9 | 0 |
| engine | 10000 | 1 | 9546 | 454 | 0.0454 | 0.996 | 3.920 | 10.181 | 87.87890625 | 0.0 | 0 |
| engine | 10000 | 2 | 9546 | 454 | 0.0454 | 1.486 | 21.026 | 49.621 | 88.05859375 | 0.0 | 0 |
| engine | 10000 | 4 | 9546 | 454 | 0.0454 | 1.882 | 62.996 | 143.001 | 86.75390625 | 0.0 | 0 |
| engine | 10000 | 8 | 9546 | 454 | 0.0454 | 1.649 | 90.054 | 236.688 | 87.6484375 | 0.0 | 0 |
| persistence | 10000 | 1 | 9094 | 906 | 0.0906 | 19.852 | 41.617 | 56.539 | 128.8046875 | 195847.2 | 0 |
| api | 10000 | 1 | 9094 | 906 | 0.0906 | 4447.711 | 8792.393 | 9923.177 | 199.41796875 | 242659.4 | 0 |
| engine | 100000 | 1 | 95455 | 4545 | 0.0454 | 0.728 | 3.825 | 7.864 | 222.44140625 | 0.0 | 0 |

## Classification

Full 3x3 confusion matrices, selective precision/recall/F1, coverage, review rates, and unprocessed ground-truth counts are in `classification_metrics.json`. The separate manually labeled held-out corpus had 18 cases, precision 1.000, recall 0.667, F1 0.800, and review rate 0.056. It missed 4 unsafe cases; false-negative case IDs are recorded in `classification_metrics.json`. Synthetic results are not production accuracy.

## Limitations

Short synthetic runs do not establish sustained capacity or real-world detection quality. The API mode shares process resources between load generator and application. SQLite lock contention and hardware-specific behavior may differ in deployment. See the JSON report for generation time, batch size, seed, policy fingerprint, dependency versions, and per-run details.
