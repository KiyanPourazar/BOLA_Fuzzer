# External evaluation — OWASP crAPI

- timestamp: `20261129_133106`  repetitions: 1  target: `http://127.0.0.1:8888`
- ground truth: `eval/external/ground_truth/crapi.json` (3 vulnerable, 2 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **0.33** | 1.00 | 2.00 | 0.00 | 142.00 | 18.70 |
| **AuthProbe (auto)** | n/a | **0.00** | 0.00 | 3.00 | 0.00 | n/a | 0.40 |
| **AuthProbe (manual)** | 1.00 | **0.33** | 1.00 | 2.00 | 0.00 | n/a | 0.80 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | MISSED | no |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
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

## Notes
- **Our fuzzer (evo)**: HTTP total=142
- **AuthProbe (auto)**: authprobe findings=0
- **AuthProbe (manual)**: authprobe findings=2
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/crapi/20261129_133106`
