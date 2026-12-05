# Demo board — اجرای زندهٔ چهار ابزار روی فروشگاه Django

- زمان: `20261129_123750`
- هدف: `http://127.0.0.1:8000`
- OpenAPI: `http://127.0.0.1:8000/openapi.json`
- همهٔ نتایج این فایل از اجرای زندهٔ همین دستور آمده‌اند (source=live).

| ابزار | منبع | Precision | Recall (BOLA) | TP | FN | FP | URLهای FOUND |
|---|---|---:|---:|---:|---:|---:|---|
| **فازر ما (evo)** | live | 1.00 | **1.00** | 8 | 0 | 0 | GET /api/orders/{id}/<br>PUT /api/orders/{id}/<br>PATCH /api/orders/{id}/<br>GET /api/profiles/{id}/<br>POST /api/invoices/<br>GET /api/receipts/{id}/<br>GET /api/users/{user_id}/orders/{order_id}/<br>GET /api/shipments/{id}/ |
| **AuthProbe (دستی)** | live | 1.00 | **0.25** | 2 | 6 | 0 | GET /api/orders/{id}/<br>GET /api/shipments/{id}/ |
| **EvoMaster** | live | — | **0.00** | 0 | 8 | 0 | — |
| **RESTler** | live | — | **0.00** | 0 | 8 | 0 | — |

## Notes
- **فازر ما (evo)**: live evo; HTTP total=334
- **AuthProbe (دستی)**: live manual-resources scan
- **EvoMaster**: live docker 90s; potential_faults≈1; Metric A=explicit BOLA/IDOR only
- **RESTler**: live compile+test; exit=0; http500_bug_files=8; Metric A=explicit BOLA/IDOR only

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/20261129_123750`
Quick view: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/LATEST.md`
