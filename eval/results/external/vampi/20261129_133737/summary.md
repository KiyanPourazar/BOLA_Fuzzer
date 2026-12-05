# External evaluation — VAmPI

- timestamp: `20261129_133737`  repetitions: 1  target: `http://127.0.0.1:5002`
- ground truth: `eval/external/ground_truth/vampi.json` (2 vulnerable, 1 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **1.00** | 2.00 | 0.00 | 0.00 | 58.00 | 0.80 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | FOUND | yes |
| `PUT /users/v1/{username}/password` | vuln | FOUND | yes |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=58
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/vampi/20261129_133737`
