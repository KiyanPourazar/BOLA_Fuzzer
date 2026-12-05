# External evaluation — OWASP crAPI

- timestamp: `20261129_133539`  repetitions: 1  target: `http://127.0.0.1:8888`
- ground truth: `eval/external/ground_truth/crapi.json` (3 vulnerable, 2 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **0.67** | 2.00 | 1.00 | 0.00 | 142.00 | 15.80 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | vuln | FOUND | yes |
| `GET /workshop/api/shop/orders/{order_id}` | vuln | MISSED | no |
| `GET /workshop/api/mechanic/mechanic_report` | vuln | FOUND | yes |
| `PUT /workshop/api/shop/orders/{order_id}` | secure | OK | yes |
| `GET /community/api/v2/community/posts/{postId}` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=142
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/crapi/20261129_133539`
