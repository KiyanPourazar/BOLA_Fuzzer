# External evaluation — VAmPI

- timestamp: `20261129_160847`  repetitions: 3  target: `http://127.0.0.1:5002`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `076cd2f7ae9cafc0`
- ground truth: `eval/external/ground_truth/vampi.json` (2 vulnerable, 1 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 2.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 56.67 ± 1.53 | 0.53 ± 0.06 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.40 ± 0.00 |
| **AuthProbe (manual)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.30 ± 0.00 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 95.93 ± 0.15 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 7.80 ± 0.36 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 2.00 ± 0.00 / 2 | 2.00 ± 0.00 / 2 | 2.00 ± 0.00 / 2 |
| EvoMaster | 1.67 ± 0.58 / 2 | 1.33 ± 0.58 / 2 | 0.00 ± 0.00 / 2 |
| RESTler | 1.00 ± 0.00 / 2 | 0.00 ± 0.00 / 2 | 0.00 ± 0.00 / 2 |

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
- **EvoMaster**: 90s budget, both identities via WFC auth file; parsed_calls=56; potential_faults=2
- **RESTler**: bug_bucket_files=0; parsed_calls=22
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/vampi/20261129_160847`
