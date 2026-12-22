# External evaluation — DVAPI (held-out #2)

- timestamp: `20261129_165752`  repetitions: 3  target: `http://127.0.0.1:3000`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `076cd2f7ae9cafc0`
- ground truth: `eval/external/ground_truth/dvapi.json` (1 vulnerable, 3 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 1.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 14.00 ± 0.00 | 0.23 ± 0.06 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 1.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.23 ± 0.06 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 1.00 ± 0.00 | 0.00 ± 0.00 | n/a | 95.00 ± 0.36 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 1.00 ± 0.00 | 0.00 ± 0.00 | n/a | 7.70 ± 0.00 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 1.00 ± 0.00 / 1 | 1.00 ± 0.00 / 1 | 1.00 ± 0.00 / 1 |
| EvoMaster | 1.00 ± 0.00 / 1 | 1.00 ± 0.00 / 1 | 0.00 ± 0.00 / 1 |
| RESTler | 1.00 ± 0.00 / 1 | 0.00 ± 0.00 / 1 | 0.00 ± 0.00 / 1 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/getNote` | vuln | FOUND | yes |
| `GET /api/profile` | secure | OK | yes |
| `POST /api/profile` | secure | OK | yes |
| `GET /api/getSolves` | secure | OK | yes |

### AuthProbe (auto)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/getNote` | vuln | MISSED | no |
| `GET /api/profile` | secure | OK | yes |
| `POST /api/profile` | secure | OK | yes |
| `GET /api/getSolves` | secure | OK | yes |

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/getNote` | vuln | MISSED | no |
| `GET /api/profile` | secure | OK | yes |
| `POST /api/profile` | secure | OK | yes |
| `GET /api/getSolves` | secure | OK | yes |

### RESTler
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/getNote` | vuln | MISSED | no |
| `GET /api/profile` | secure | OK | yes |
| `POST /api/profile` | secure | OK | yes |
| `GET /api/getSolves` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=14
- **AuthProbe (auto)**: authprobe findings=0
- **EvoMaster**: 90s budget, both identities via WFC auth file; parsed_calls=50; potential_faults=1
- **RESTler**: bug_bucket_files=7; parsed_calls=30
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/dvapi/20261129_165752`
