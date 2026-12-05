# Demo board — live four-tool run on Django shop

- timestamp: `20261129_124532`
- target: `http://127.0.0.1:8000`
- OpenAPI: `http://127.0.0.1:8000/openapi.json`
- All rows below come from this live run (`source=live`).

| Tool | Source | Precision | Recall (BOLA) | TP | FN | FP |
|---|---|---:|---:|---:|---:|---:|
| **Our fuzzer (evo)** | live | 1.00 | **1.00** | 8 | 0 | 0 |
| **AuthProbe (manual)** | live | 1.00 | **0.25** | 2 | 6 | 0 |
| **EvoMaster** | live | — | **0.00** | 0 | 8 | 0 |
| **RESTler** | live | — | **0.00** | 0 | 8 | 0 |

## Per-API results
### Our fuzzer (evo)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/orders/{id}/` | vuln | FOUND | yes |
| `PUT /api/orders/{id}/` | vuln | FOUND | yes |
| `PATCH /api/orders/{id}/` | vuln | FOUND | yes |
| `GET /api/profiles/{id}/` | vuln | FOUND | yes |
| `POST /api/invoices/` | vuln | FOUND | yes |
| `GET /api/receipts/{id}/` | vuln | FOUND | yes |
| `GET /api/users/{user_id}/orders/{order_id}/` | vuln | FOUND | yes |
| `GET /api/shipments/{id}/` | vuln | FOUND | yes |
| `GET /api/v2/orders/{id}/` | secure | OK | yes |
| `GET /api/documents/{uuid}/` | secure | OK | yes |
| `GET /api/orders/` | secure | OK | yes |
| `GET /api/documents/` | secure | OK | yes |
| `GET /api/shipments/` | secure | OK | yes |
| `GET /api/users/{user_id}/orders/` | secure | OK | yes |

### AuthProbe (manual)
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/orders/{id}/` | vuln | FOUND | yes |
| `PUT /api/orders/{id}/` | vuln | MISSED | no |
| `PATCH /api/orders/{id}/` | vuln | MISSED | no |
| `GET /api/profiles/{id}/` | vuln | MISSED | no |
| `POST /api/invoices/` | vuln | MISSED | no |
| `GET /api/receipts/{id}/` | vuln | MISSED | no |
| `GET /api/users/{user_id}/orders/{order_id}/` | vuln | MISSED | no |
| `GET /api/shipments/{id}/` | vuln | FOUND | yes |
| `GET /api/v2/orders/{id}/` | secure | OK | yes |
| `GET /api/documents/{uuid}/` | secure | OK | yes |
| `GET /api/orders/` | secure | OK | yes |
| `GET /api/documents/` | secure | OK | yes |
| `GET /api/shipments/` | secure | OK | yes |
| `GET /api/users/{user_id}/orders/` | secure | OK | yes |

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/orders/{id}/` | vuln | MISSED | no |
| `PUT /api/orders/{id}/` | vuln | MISSED | no |
| `PATCH /api/orders/{id}/` | vuln | MISSED | no |
| `GET /api/profiles/{id}/` | vuln | MISSED | no |
| `POST /api/invoices/` | vuln | MISSED | no |
| `GET /api/receipts/{id}/` | vuln | MISSED | no |
| `GET /api/users/{user_id}/orders/{order_id}/` | vuln | MISSED | no |
| `GET /api/shipments/{id}/` | vuln | MISSED | no |
| `GET /api/v2/orders/{id}/` | secure | OK | yes |
| `GET /api/documents/{uuid}/` | secure | OK | yes |
| `GET /api/orders/` | secure | OK | yes |
| `GET /api/documents/` | secure | OK | yes |
| `GET /api/shipments/` | secure | OK | yes |
| `GET /api/users/{user_id}/orders/` | secure | OK | yes |

### RESTler
| API | Truth | Status | OK? |
|---|---|---|---|
| `GET /api/orders/{id}/` | vuln | MISSED | no |
| `PUT /api/orders/{id}/` | vuln | MISSED | no |
| `PATCH /api/orders/{id}/` | vuln | MISSED | no |
| `GET /api/profiles/{id}/` | vuln | MISSED | no |
| `POST /api/invoices/` | vuln | MISSED | no |
| `GET /api/receipts/{id}/` | vuln | MISSED | no |
| `GET /api/users/{user_id}/orders/{order_id}/` | vuln | MISSED | no |
| `GET /api/shipments/{id}/` | vuln | MISSED | no |
| `GET /api/v2/orders/{id}/` | secure | OK | yes |
| `GET /api/documents/{uuid}/` | secure | OK | yes |
| `GET /api/orders/` | secure | OK | yes |
| `GET /api/documents/` | secure | OK | yes |
| `GET /api/shipments/` | secure | OK | yes |
| `GET /api/users/{user_id}/orders/` | secure | OK | yes |

## Notes
- **Our fuzzer (evo)**: live evo; HTTP total=334
- **AuthProbe (manual)**: live manual-resources scan
- **EvoMaster**: live docker 90s; potential_faults≈0; Metric A=explicit BOLA/IDOR only
- **RESTler**: live compile+test; exit=0; http500_bug_files=8; Metric A=explicit BOLA/IDOR only

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/20261129_124532`
Quick view: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/LATEST.md`
