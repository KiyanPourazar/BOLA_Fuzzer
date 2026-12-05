# External evaluation — VAmPI

- timestamp: `20261129_141146`  repetitions: 1  target: `http://127.0.0.1:5002`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `21921c84891291bd`
- ground truth: `eval/external/ground_truth/vampi.json` (2 vulnerable, 1 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **EvoMaster** | n/a | **0.00** | 0.00 | 2.00 | 0.00 | n/a | 51.90 |
| **RESTler** | n/a | **0.00** | 0.00 | 2.00 | 0.00 | n/a | 33.40 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| EvoMaster | 0.00 / 2 | 0.00 / 2 | 0.00 / 2 |
| RESTler | 1.00 / 2 | 0.00 / 2 | 0.00 / 2 |

## Per-API results (last repetition)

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
- **EvoMaster**: 30s budget per identity (2 runs); parsed_calls=0; potential_faults=?
- **RESTler**: bug_bucket_files=5; parsed_calls=23
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster black-box cannot switch users within a run, so it is run once per identity (full budget each) and the results are unioned.

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/vampi/20261129_141146`
