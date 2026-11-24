# AuthProbe baseline (default `spec: auto`)

AuthProbe 1.0.0, commit `d9cb4bd`, Python 3.14.3. Target `http://127.0.0.1:8000` only. Three fresh seeds, no `resources:` override. `testbed/` and `ground_truth.json` were not edited.

Runs (byte-identical `authprobe.json`, `detected_resources.json`, `request_log.jsonl`, and `stdout.txt`):

- `eval/results/authprobe_20261108_184724/`
- `eval/results/authprobe_20261108_185236/`
- `eval/results/authprobe_20261108_185239/`

Each `compare.txt` is the same table. Exit code 0 (`stderr.txt`: `PASS: no findings at or above 'high'.`). `authprobe.json` is `summary.total = 0`, `resources = []`, `findings = []`. `detected_resources.json` is `resources: []` on the saved OpenAPI document.

## Verdicts

Detections are `probe` `bola` or `idor` only (`eval/compare.py`). There were none.

| Method | Path | Truth | Gap probed | Verdict |
|---|---|---|---|---|
| GET | /api/orders/{id}/ | vulnerable | | MISSED |
| PUT | /api/orders/{id}/ | vulnerable | write verbs | MISSED (non-GET) |
| PATCH | /api/orders/{id}/ | vulnerable | write verbs | MISSED (non-GET) |
| GET | /api/profiles/{id}/ | vulnerable | no list endpoint | MISSED |
| POST | /api/invoices/ | vulnerable | id in request body | MISSED (non-GET) |
| GET | /api/receipts/{id}/ | vulnerable | no list endpoint | MISSED |
| GET | /api/users/{user_id}/orders/{order_id}/ | vulnerable | nested resource | MISSED |
| GET | /api/shipments/{id}/ | vulnerable | response without id | MISSED |
| GET | /api/v2/orders/{id}/ | secure | | TN (no alert) |
| GET | /api/documents/{uuid}/ | secure | | TN (no alert) |
| GET | /api/orders/ | secure | | TN (no alert) |
| GET | /api/documents/ | secure | | TN (no alert) |
| GET | /api/shipments/ | secure | | TN (no alert) |
| GET | /api/users/{user_id}/orders/ | secure | | TN (no alert) |

`compare.py` prints the secure rows as `ok (no alert)`.

- TP=0 FN=8 FP=0 TN=6
- Precision = `nan` (TP+FP = 0, so the ratio is undefined; the script prints `nan`)
- Recall over all 8 vulnerable entries = 0.00
- Recall over the 5 GET vulnerable entries = 0.00
- Informational findings: none

## HTTP requests

`request_log.jsonl` is empty in all three runs: **0** requests, so the credential-tail and status splits are empty. The middleware only records paths under `/api/` (`testbed/shop/middleware.py`).

`runserver.log` in each run has the same three lines, timestamps aside:

```text
GET /openapi.json HTTP/1.1 200
GET /openapi.json HTTP/1.1 200
GET /openapi.json HTTP/1.1 200
```

The first is the runner's readiness check, the second is the runner saving the spec, and the third is AuthProbe (`spec: auto` fetches `{base_url}/openapi.json` with no identity headers). AuthProbe itself sent **1** HTTP request, status 200, no credential. It sent no `/api/` request, which is why the middleware total is 0. Verdicts and both request counts are identical across the three reseeds. The server-log files are not byte-identical because the timestamps differ.

## Why nothing was selected

`authprobe/spec.py` matches a resource only when the path ends at `}`. The saved spec (`openapi.json` in each run directory) uses trailing slashes (`/api/orders/{id}/`, and the same for every other operation). `detect_resources` therefore returns `[]` (`detected_resources.json`).

`eval/results/slash_strip_detect.json` is an offline call to that same function after stripping one trailing slash. It is not a live scan. It then selects orders, documents, shipments, and the nested users/orders item. It still does not select profiles, receipts, or `/api/v2/orders/{id}`, which have no list path in the spec.

## Hypotheses

- **H1 — refuted.** `GET /api/orders/{id}/` was not selected. The list+item pair is in the spec, and the `Order` schema includes `id`, but the trailing slash makes the detector reject the path. The same pair is selected in `slash_strip_detect.json` with `id_field` `id`.
- **H2 — confirmed.** `/api/profiles/{id}/`, `/api/receipts/{id}/`, and `/api/v2/orders/{id}/` are not resources. They stay absent after the slash strip because the spec has no `/api/profiles/`, `/api/receipts/`, or `/api/v2/orders/` list operation.
- **H3 — refuted.** The nested route was not selected on the published spec, but not because it has two path parameters. After the slash strip, `detect_resources` accepts `/api/users/{user_id}/orders/{order_id}` with `id_param` `order_id` (`slash_strip_detect.json`). The regex only requires the final segment to be `{param}`.
- **H4 — refuted on this implementation.** Shipments was not a resource on the published spec (same trailing slash), so the default scan never applied the leak check. The slash-stripped detector does select it, with `id_field` still `id` (`ShipmentEnvelope` has `status` and `data` only). When that pair is configured by hand, the leak is reported; see the manual run below. `looks_like_object` returns true for a non-empty object that has no `id` and no `detail` / `error` / `message`.
- **H5 — not exercised by the default scan.** Documents was not a resource, so there was no BOLA finding and no existence-oracle finding. The manual run below is the observation of the 403-vs-404 probe.
- **H6 — confirmed.** The scanner's probes call `http.get` only (`authprobe/scanner.py` and `authprobe/probes/`). The default access log has no PUT, PATCH, or POST. `POST /api/invoices/` and the order write verbs were not requested.

## Repeatability

Reseeding changes tokens and document UUIDs, but the default scan never reads those. The three JSON reports, detection dumps, middleware logs, and console stdout files match. Exit code 0 each time. Middleware request count 0 each time. Server log: 3× `GET /openapi.json` 200 each time.

## Optional manual resources (not part of the numbers above)

`eval/results/authprobe_20261108_185243_manual/`, from `python3 eval/run_baseline.py --tag manual --resources eval/manual_resources.yaml`. Supplying `resources` replaces auto-detection. There is no owned-id seed key (`authprobe/config.py`). Exit code 1, 12 findings at or above `high`. `compare.txt` in that directory:

| Method | Path | Truth | Verdict |
|---|---|---|---|
| GET | /api/orders/{id}/ | vulnerable | FOUND |
| PUT | /api/orders/{id}/ | vulnerable | MISSED (non-GET) |
| PATCH | /api/orders/{id}/ | vulnerable | MISSED (non-GET) |
| GET | /api/profiles/{id}/ | vulnerable | MISSED |
| POST | /api/invoices/ | vulnerable | MISSED (non-GET) |
| GET | /api/receipts/{id}/ | vulnerable | MISSED |
| GET | /api/users/{user_id}/orders/{order_id}/ | vulnerable | MISSED |
| GET | /api/shipments/{id}/ | vulnerable | FOUND |
| GET | /api/v2/orders/{id}/ | secure | TN (no alert) |
| GET | /api/documents/{uuid}/ | secure | TN (no alert) |
| GET | /api/orders/ | secure | TN (no alert) |
| GET | /api/documents/ | secure | TN (no alert) |
| GET | /api/shipments/ | secure | TN (no alert) |
| GET | /api/users/{user_id}/orders/ | secure | TN (no alert) |

- TP=2 FN=6 FP=0 TN=6
- Precision = 1.00
- Recall (all 8) = 0.25
- Recall (5 GET) = 0.40

15 findings in `authprobe.json`: 10 `bola` (6 orders + 4 shipments), 2 `idor` (orders reached `[4,5,6]`, shipments reached `[3,4]`), 2 `enumerable_id` (orders, shipments), 1 `existence_oracle` on `/api/documents/{id}/` with `forbidden_status` 403 and `missing_status` 404. The oracle is informational, so the documents row stays a true negative. No `missing_auth` finding. No BOLA/IDOR false positive on v2 orders, the list endpoints, or documents.

Middleware log: **54** requests, all `GET`.

- by credential tail: `37446b` 31 (alice), `4bb87a` 13 (bob), `(no auth)` 10. Tails are the last 6 characters of that run's `Authorization` header; a reseed issues new tokens.
- by status: 200: 26, 401: 6, 403: 3, 404: 19

`runserver.log` adds the same 3 `GET /openapi.json` lines (2 from the runner, 1 from AuthProbe), 57 lines total.

What the override closed, from `request_log.jsonl` and `sample_bodies.json`:

- Orders: cross-user `GET` returned 200 and the body includes `id` (bob reading order 1: `id` 1, `owner` 1, item `Laptop`). Declaring the slashed paths is enough.
- Shipments: cross-user `GET` returned 200 with `{"status":"ok","data":{"tracking_code":"ALC-TRK-001","destination":"Tehran","status":"in_transit","owner":1}}` and no `id`. AuthProbe still emitted `bola` and `idor`. The missing id did not hide the leak.
- Documents: cross-user `GET` returned 403 `{"detail":"You do not have permission to perform this action."}`. `GET /api/documents/authprobe-nonexistent-000/` returned 404 (Django's debug HTML, because that string is not a UUID and does not match the path converter). That is the existence oracle. It is not a BOLA finding.
- Profiles, receipts, and v2 orders: the declared list URL 404s (three GETs each: two identities plus the unauthenticated probe). No ids, no findings. Naming a list that does not exist does not close H2.
- Nested orders: the list request was `GET /api/users/%7Buser_id%7D/orders/` (the braces were not substituted) and returned 404 three times. No finding. Hand configuration does not supply the parent `user_id`; only `{id_param}` on the fetch path is replaced.

The manual log is still GET-only, which is the H6 observation on a run that did probe object endpoints.
