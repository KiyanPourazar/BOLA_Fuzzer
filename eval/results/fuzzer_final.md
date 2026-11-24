# Final evaluation: evolutionary BOLA fuzzer vs AuthProbe

Date: 2026-11-15  
Target: local Django testbed (`testbed/`, 8 vulnerable + 6 secure endpoints)  
Fuzzer command: `python -m fuzzer --config fuzzer/config.yaml --json-out fuzzer/out/evo_report.json --generations 4 --pop-size 10`

## Summary

| Tool | Mode | TP | FN | FP | TN | Precision | Recall | HTTP reqs |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| AuthProbe 1.0.0 | default (`spec: auto`) | 0 | 8 | 0 | 6 | n/a | 0.00 | ~0 API (only openapi) |
| AuthProbe 1.0.0 | manual resources | 2 | 6 | 0 | 6 | 1.00 | 0.25 | 54 |
| **Our fuzzer** | evolutionary black-box | **8** | **0** | **0** | **6** | **1.00** | **1.00** | **163** |

AuthProbe numbers from `eval/results/baseline.md` / week-02 report.  
Fuzzer numbers from `eval/compare_fuzzer.py` on `fuzzer/out/evo_report.json`.

## Per-endpoint (fuzzer)

| Method | Path | Gap | Verdict |
|---|---|---|---|
| GET | `/api/orders/{id}/` | — | FOUND |
| PUT | `/api/orders/{id}/` | write verbs | FOUND |
| PATCH | `/api/orders/{id}/` | write verbs | FOUND |
| GET | `/api/profiles/{id}/` | no list | FOUND |
| POST | `/api/invoices/` | body id | FOUND |
| GET | `/api/receipts/{id}/` | no list | FOUND |
| GET | `/api/users/{user_id}/orders/{order_id}/` | nested | FOUND |
| GET | `/api/shipments/{id}/` | wrapped body | FOUND |
| GET | `/api/v2/orders/{id}/` | secure | ok |
| GET | `/api/documents/{uuid}/` | secure | ok |
| GET lists | orders/documents/shipments/nested list | secure | ok |

## Interpretation

- AuthProbe is cheap and precise on classic list+item GET resources, but misses no-list, nested, body-id, write verbs, and (in default mode) Django trailing-slash specs.
- The evolutionary fuzzer spends more requests (163 vs 54) but covers all planted BOLA cases with zero false positives on this testbed.
- Contribution for the thesis: fitness guided by multi-identity response evidence (not code coverage), plus candidate extraction that does not require a collection endpoint.
