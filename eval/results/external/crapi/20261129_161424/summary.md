# External evaluation — OWASP crAPI

- timestamp: `20261129_161424`  repetitions: 3  target: `http://127.0.0.1:8888`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `076cd2f7ae9cafc0`
- ground truth: `eval/external/ground_truth/crapi.json` (3 vulnerable, 2 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 ± 0.00 | **1.00 ± 0.00** | 3.00 ± 0.00 | 0.00 ± 0.00 | 0.00 ± 0.00 | 135.67 ± 3.51 | 12.50 ± 0.10 |
| **AuthProbe (auto)** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 0.50 ± 0.26 |
| **AuthProbe (manual)** | 1.00 ± 0.00 | **0.33 ± 0.00** | 1.00 ± 0.00 | 2.00 ± 0.00 | 0.00 ± 0.00 | n/a | 1.00 ± 1.04 |
| **EvoMaster** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 423.43 ± 535.26 |
| **RESTler** | n/a | **0.00 ± 0.00** | 0.00 ± 0.00 | 3.00 ± 0.00 | 0.00 ± 0.00 | n/a | 15.20 ± 1.25 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 3.00 ± 0.00 / 3 | 3.00 ± 0.00 / 3 | 3.00 ± 0.00 / 3 |
| EvoMaster | 3.00 ± 0.00 / 3 | 3.00 ± 0.00 / 3 | 0.00 ± 0.00 / 3 |
| RESTler | 2.00 ± 0.00 / 3 | 0.00 ± 0.00 / 3 | 0.00 ± 0.00 / 3 |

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
- **EvoMaster**: 90s budget, both identities via WFC auth file; parsed_calls=172; potential_faults=2
- **RESTler**: bug_bucket_files=11; parsed_calls=111
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/crapi/20261129_161424`
