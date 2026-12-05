# External evaluation — OWASP Juice Shop

- timestamp: `20261129_160235`  repetitions: 3  target: `http://127.0.0.1:3000`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `076cd2f7ae9cafc0`
- ground truth: `eval/external/ground_truth/juice.json` (5 vulnerable, 3 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 5.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 156.00 ± 9.54 | 3.27 ± 0.06 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.50 ± 0.00 |
| **AuthProbe (manual)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.40 ± 0.00 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 102.90 ± 1.57 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 5.00 ± 0.00 | 0.00 ± 0.00 | n/a | 10.70 ± 3.81 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 5.00 ± 0.00 / 5 | 5.00 ± 0.00 / 5 | 5.00 ± 0.00 / 5 |
| EvoMaster | 3.67 ± 0.58 / 5 | 3.67 ± 0.58 / 5 | 0.00 ± 0.00 / 5 |
| RESTler | 3.00 ± 0.00 / 5 | 0.00 ± 0.00 / 5 | 0.00 ± 0.00 / 5 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /rest/basket/{id}` | vuln | FOUND | yes |
| `POST /rest/basket/{id}/checkout` | vuln | FOUND | yes |
| `GET /api/Users/{id}` | vuln | FOUND | yes |
| `GET /api/BasketItems/{id}` | vuln | FOUND | yes |
| `PUT /api/BasketItems/{id}` | vuln | FOUND | yes |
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
- **Our fuzzer (evo)**: HTTP total=161
- **AuthProbe (auto)**: authprobe findings=1
- **AuthProbe (manual)**: authprobe findings=1
- **EvoMaster**: 90s budget, both identities via WFC auth file; parsed_calls=90; potential_faults=1
- **RESTler**: bug_bucket_files=7; parsed_calls=33
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/juice/20261129_160235`
