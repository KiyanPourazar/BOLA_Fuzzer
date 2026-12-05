# External evaluation — OWASP crAPI

- timestamp: `20261129_134906`  repetitions: 3  target: `http://127.0.0.1:8888`
- ground truth: `eval/external/ground_truth/crapi.json` (3 vulnerable, 2 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 3.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 135.67 ± 3.51 | 16.53 ± 0.35 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.50 ± 0.00 |
| **AuthProbe (manual)** | 1.00 ± 0.00 | **0.33 ± 0.00** | 1.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.73 ± 0.06 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 77.60 ± 0.36 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 16.30 ± 1.13 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | FOUND | yes |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | FOUND | yes |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | FOUND | yes |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

### AuthProbe (auto)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | MISSED | no |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | MISSED | no |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

### AuthProbe (manual)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | FOUND | yes |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | MISSED | no |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | MISSED | no |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | MISSED | no |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

### RESTler
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | MISSED | no |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | MISSED | no |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=136
- **AuthProbe (auto)**: authprobe findings=0
- **AuthProbe (manual)**: authprobe findings=2
- **EvoMaster**: 60s budget; potential_faults=2
- **RESTler**: bug_bucket_files=11
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/crapi/20261129_134906`
