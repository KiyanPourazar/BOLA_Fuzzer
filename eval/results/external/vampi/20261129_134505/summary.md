# External evaluation — VAmPI

- timestamp: `20261129_134505`  repetitions: 3  target: `http://127.0.0.1:5002`
- ground truth: `eval/external/ground_truth/vampi.json` (2 vulnerable, 1 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 2.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 56.67 ± 1.53 | 0.77 ± 0.06 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.50 ± 0.00 |
| **AuthProbe (manual)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.40 ± 0.00 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 26.80 ± 12.31 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 48.63 ± 3.30 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | FOUND | yes |
| `PUT /users/v1/{username}/password` | vuln | FOUND | yes |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

### AuthProbe (auto)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | MISSED | no |
| `PUT /users/v1/{username}/password` | vuln | MISSED | no |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

### AuthProbe (manual)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | MISSED | no |
| `PUT /users/v1/{username}/password` | vuln | MISSED | no |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | MISSED | no |
| `PUT /users/v1/{username}/password` | vuln | MISSED | no |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

### RESTler
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /books/v1/{book_title}` | vuln | MISSED | no |
| `PUT /users/v1/{username}/password` | vuln | MISSED | no |
| `PUT /users/v1/{username}/email` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=57
- **AuthProbe (auto)**: authprobe findings=2
- **AuthProbe (manual)**: authprobe findings=2
- **EvoMaster**: 60s budget; potential_faults=?
- **RESTler**: bug_bucket_files=0
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities as `--header0/1`.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/vampi/20261129_134505`
