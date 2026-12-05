# External evaluation — OWASP Juice Shop

- timestamp: `20261129_154117`  repetitions: 1  target: `http://127.0.0.1:3000`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `c557ce223e25c881`
- ground truth: `eval/external/ground_truth/juice.json` (5 vulnerable, 3 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | 1.00 | **1.00** | 5.00 | 0.00 | 0.00 | 162.00 | 4.30 |

## Metric B — reachability of the vulnerable endpoints
A tool can only expose BOLA if it first *successfully exercises* the endpoint (HTTP 2xx). Columns: vulnerable endpoints reached with 2xx by any identity / reached under every identity it used / actually reported as BOLA (Metric A). The gap between the 1st and 3rd column is the missing oracle, not missing exploration.

| Tool | Reached (2xx) | Reached by all identities | Reported as BOLA |
|---|---:|---:|---:|
| Our fuzzer (evo) | 5.00 / 5 | 5.00 / 5 | 5.00 / 5 |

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

## Notes
- **Our fuzzer (evo)**: HTTP total=162
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/juice/20261129_154117`
