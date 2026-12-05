# Demo board — چهار فازر روی فروشگاه Django

- زمان: `20261129_121842`
- هدف: `http://127.0.0.1:8000`
- OpenAPI: `http://127.0.0.1:8000/openapi.json`
- Ground truth: `testbed/ground_truth.json` (۸ آسیب‌پذیر / ۶ امن)

| ابزار | منبع اجرا | Precision | Recall (BOLA) | TP | FN | FP | URLهای FOUND |
|---|---|---:|---:|---:|---:|---:|---|
| **فازر ما (evo)** | live | 1.00 | **1.00** | 8 | 0 | 0 | GET /api/orders/{id}/<br>PUT /api/orders/{id}/<br>PATCH /api/orders/{id}/<br>GET /api/profiles/{id}/<br>POST /api/invoices/<br>GET /api/receipts/{id}/<br>GET /api/users/{user_id}/orders/{order_id}/<br>GET /api/shipments/{id}/ |
| **AuthProbe (دستی)** | live | 1.00 | **0.25** | 2 | 6 | 0 | GET /api/orders/{id}/<br>GET /api/shipments/{id}/ |
| **EvoMaster** | cached | — | **0.00** | 0 | 8 | 0 | — |
| **RESTler** | cached | — | **0.00** | 0 | 8 | 0 | — |

## یادداشت منصفانه
- EvoMaster و RESTler برای کشف BOLA طراحی نشده‌اند؛ متریک اینجا **گزارش BOLA** است.
- AuthProbe در حالت دستی بهترین پیکربندی منصفانه‌اش است.
- فازر ما با Oracle چندهویتی همان ground truth را کامل پوشش داد.

## فایل‌های این اجرا
- پوشه: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/20261129_121842`
- کپی سریع برای دمو: `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/LATEST.md` و `/Users/kiyan/Documents/bola-fuzzer/eval/results/demo_four/LATEST.json`

### فازر ما (evo)
- notes: Oracle چندهویتی + OpenAPI

### AuthProbe (دستی)
- notes: manual resources — بهترین حالت منصفانه

### EvoMaster
- notes: Metric A=گزارش BOLA؛ اجرای قبلی black-box ≈۳ دقیقه

### RESTler
- notes: Metric A=گزارش BOLA؛ اجرای قبلی test+fuzz-lean
