# External evaluation — OWASP Juice Shop

- timestamp: `20261129_134024`  repetitions: 3  target: `http://127.0.0.1:3000`
- ground truth: `eval/external/ground_truth/juice.json` (5 vulnerable, 3 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **0.60 ± 0.00** | 3.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | 120.00 ± 3.61 | 4.37 ± 0.06 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.67 ± 0.06 |
| **AuthProbe (manual)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.60 ± 0.00 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 66.90 ± 0.40 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 14.17 ± 6.00 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | FOUND | yes |
| `POST /rest/basket/{id}/checkout` | vuln | FOUND | yes |
| `GET /api/Users/{id}` | vuln | FOUND | yes |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

### AuthProbe (auto)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | MISSED | no |
| `POST /rest/basket/{id}/checkout` | vuln | MISSED | no |
| `GET /api/Users/{id}` | vuln | MISSED | no |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

### AuthProbe (manual)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | MISSED | no |
| `POST /rest/basket/{id}/checkout` | vuln | MISSED | no |
| `GET /api/Users/{id}` | vuln | MISSED | no |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | MISSED | no |
| `POST /rest/basket/{id}/checkout` | vuln | MISSED | no |
| `GET /api/Users/{id}` | vuln | MISSED | no |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

### RESTler
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | MISSED | no |
| `POST /rest/basket/{id}/checkout` | vuln | MISSED | no |
| `GET /api/Users/{id}` | vuln | MISSED | no |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=123
- **AuthProbe (auto)**: authprobe findings=1
- **AuthProbe (manual)**: authprobe findings=1
- **EvoMaster**: 60s budget; potential_faults=3
- **RESTler**: bug_bucket_files=7
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/juice/20261129_134024`
