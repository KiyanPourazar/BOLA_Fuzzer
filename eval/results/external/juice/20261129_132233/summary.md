# External evaluation — OWASP Juice Shop

- timestamp: `20261129_132233`  repetitions: 1  target: `http://127.0.0.1:3000`
- ground truth: `eval/external/ground_truth/juice.json` (6 vulnerable, 4 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **0.33** | 2.00 | 4.00 | 0.00 | 122.00 | 4.50 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | FOUND | yes |
| `POST /rest/basket/{id}/checkout` | vuln | MISSED | no |
| `GET /api/Users/{id}` | vuln | FOUND | yes |
| `GET /api/BasketItems/{id}` | vuln | MISSED | no |
| `PUT /api/BasketItems/{id}` | vuln | MISSED | no |
| `DELETE /api/BasketItems/{id}` | vuln | MISSED | no |
| `GET /api/Cards/{id}` | secure | OK | yes |
| `GET /api/Addresss/{id}` | secure | OK | yes |
| `DELETE /api/Addresss/{id}` | secure | OK | yes |
| `GET /api/Products/{id}` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=122
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/juice/20261129_132233`
