# AuthProbe baseline — independent re-run (2026-11-23)

Re-executed **today** with local AuthProbe + Django shop via `eval/run_baseline.py`.  
Not copied from older Claude-era notes; folders below are the source of truth.

## Runs
| Tag | Folder | AuthProbe exit |
|---|---|---:|
| default (`spec: auto`) | `authprobe_20261123_183739_independent_default/` | 0 |
| manual resources | `authprobe_20261123_183745_independent_manual/` | 1 |

## Scores vs `testbed/ground_truth.json`
| Mode | TP | FN | FP | TN | Precision | Recall (8 vulns) | Recall GET-only | HTTP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **default** | 0 | 8 | 0 | 6 | n/a | **0.00** | 0.00 | 0 API |
| **manual** | 2 | 6 | 0 | 6 | 1.00 | **0.25** | 0.40 | 54 GET |

Manual FOUND only:
- `GET /api/orders/{id}/`
- `GET /api/shipments/{id}/`

Default: `detected_resources.json` → **0 resources** (trailing-slash OpenAPI).

## Compare dumps
- `..._independent_default/compare.txt`
- `..._independent_manual/compare.txt`
