# External evaluation — Damn Vulnerable RESTaurant (held-out)

- timestamp: `20261129_154143`  repetitions: 1  target: `http://127.0.0.1:8091`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `c557ce223e25c881`
- ground truth: `eval/external/ground_truth/dvra.json` (2 vulnerable, 3 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **1.00** | 2.00 | 0.00 | 0.00 | 68.00 | 1.50 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 2.00 / 2 | 2.00 / 2 | 2.00 / 2 |

## Per-API results (last repetition)

### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /orders/{order_id}` | vuln | FOUND | yes |
| `PUT /profile` | vuln | FOUND | yes |
| `GET /orders/status/{order_id}` | secure | OK | yes |
| `PATCH /profile` | secure | OK | yes |
| `GET /orders` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: HTTP total=68
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/dvra/20261129_154143`
