# AuthProbe 1.0.0 — config, CLI, and report schema

Observed from a local checkout of <https://github.com/jbarach2012/AuthProbe> at
commit `d9cb4bdd7fabbf56d91935034a245ac8092d0fe6` (tagless `1.0.0` in
`pyproject.toml`). Installed with Python 3.14.3 into `../tools/AuthProbe/.venv`
(`pip install -e ".[test]"`). The install succeeded; a 3.12/3.11 fallback was
not needed. `python -m authprobe.demo` scanned the bundled vulnerable target
(4 findings: 2 `bola`, 1 `idor`, 1 `enumerable_id`) and the bundled secure
target (0 findings).

The testbed interpreter is `../tools/bola-testbed-venv` (Python 3.14.3,
Django 5.2.19). Scans use `eval/runtime_settings.py`, which imports
`testbed/config/settings.py` and only redirects the sqlite file and the request
log to `eval/.runtime/`. That keeps `db.sqlite3` and `request_log.jsonl` out of
`testbed/`. `testbed/` sources and `ground_truth.json` were not edited.
A stray `testbed/.venv` and `testbed/db.sqlite3` created during an early setup
attempt were removed; they were not the database the recorded scans used.

## Config keys

Loader: `authprobe/config.py` `load_config`. Unknown keys raise `TypeError`
because the dataclasses are constructed with `**`.

| Key | Required | Meaning |
|---|---|---|
| `target.base_url` | yes | API origin. Non-local hosts are refused unless `settings.allow_remote` or `--i-have-authorization`. |
| `target.spec` | no (default `"auto"`) | `"auto"` fetches `{base_url}/openapi.json`. An `http(s)` URL or a filesystem path is also accepted (`authprobe/spec.py` `load_spec`). The file must be JSON, not YAML. |
| `identities[].name` | yes | Identity label used in findings. At least two identities (`authprobe/identities.py`). |
| `identities[].headers` | no | Copied onto each request. This testbed needs `Authorization: Token <key>`. |
| `resources` | no | If non-empty, **replaces** auto-detection (`scanner.py`: `config.resources or detect_resources(spec)`). |
| `resources[].name` | yes | Label stored in the report (the JSON report keeps only this name). |
| `resources[].list_path` | yes | Fetched as-is. `{...}` in this path is not substituted. |
| `resources[].fetch_path` | yes | `{id_param}` is replaced with the object id. |
| `resources[].id_param` | yes | Path placeholder to substitute. |
| `resources[].id_field` | no (default `"id"`) | JSON field compared to the requested id. |
| `settings.fail_on` | no (default `high`) | `info`, `low`, `medium`, `high`, or `critical`. Exit status is 1 when any finding is at or above this level. |
| `settings.enumeration_neighbors` | no (default `5`) | Half-width of the IDOR walk (`±N`). |
| `settings.allow_remote` | no (default `false`) | Allow a non-local `base_url`. |

There is no owned-id / seed override. The example file
(`examples/config.example.yaml`) documents the same keys. `eval/make_config.py`
writes `target`, `identities`, and `settings` (with the three settings pinned)
and can append a token-free `resources:` fragment via `--resources`.

`eval/my.yaml` contains the live tokens and is gitignored. `eval/.runtime/`
(sqlite, seed log, request log) is gitignored. The saved reports under
`eval/results/authprobe_*/` were checked and do not contain full tokens, so
they are not gitignored. `auth_tail` in the request log is the last 6
characters of the `Authorization` header.

## CLI

`authprobe scan` (`authprobe/cli.py`):

| Flag | Meaning |
|---|---|
| `--config PATH` | Required YAML. |
| `--format {console,json,md,junit}` | One or more. Default: `console`. |
| `--out DIR` | Writes `authprobe.txt`, `authprobe.json`, `authprobe.md`, or `authprobe.xml` (junit). Also prints the console report on stdout. |
| `--fail-on {info,low,medium,high,critical}` | Overrides `settings.fail_on`. |
| `--i-have-authorization` | Required for a non-local target when `allow_remote` is false. Not used here (`127.0.0.1`). |

With `fail_on: high`, the default scans exited 0 (`stderr.txt`: `PASS: no findings at or above 'high'.`). The manual-resource scan exited 1 (`FAIL: 12 finding(s) at or above 'high'.`).

## JSON report schema

Written by `authprobe/report.py` `to_json`. Confirmed against
`eval/results/authprobe_20261108_184724/authprobe.json` (empty) and
`eval/results/authprobe_20261108_185243_manual/authprobe.json` (15 findings).

```json
{
  "summary": {"total": 0, "by_severity": {"high": 0}},
  "resources": ["orders"],
  "findings": [
    {
      "probe": "bola",
      "severity": "high",
      "resource": "orders",
      "endpoint": "/api/orders/{id}/",
      "title": "Broken Object Level Authorization (BOLA)",
      "description": "...",
      "remediation": "...",
      "evidence": {}
    }
  ]
}
```

`resources` is a list of **names only**, not the path pair.
`summary.by_severity` omits severities with a zero count (it was `{}` on the empty scans).

Finding `probe` values present in this tree, with the severity the code assigns:

| `probe` | Severity | Evidence keys observed or defined in source |
|---|---|---|
| `bola` | high | `attacker`, `victim`, `object_id`, `status` |
| `idor` | high | `walked_from`, `reached` |
| `enumerable_id` | medium | `sample_ids` |
| `missing_auth` | critical | `status`, and `object_id` on the item variant. Not produced on this testbed (unauthenticated calls returned 401). |
| `existence_oracle` | low | `forbidden_status`, `missing_status` |

JUnit (`authprobe.xml`) uses one `testcase` per finding, `name="{probe}:{endpoint}"`, `classname="authprobe.{resource}"`, and puts `evidence` JSON in the `failure` body. An empty scan is a single passing testcase named `authorization`.

`eval/compare.py` treats `probe` `bola` and `idor` as detections. The other three probes are informational and do not move a ground-truth row to FOUND or FALSE POSITIVE.

## Resource detection (why the default scan is empty)

`authprobe/spec.py` `_COLL_ITEM` is `^(?P<coll>/.+)/\{(?P<param>[^/}]+)\}$`.
It only matches a path that **ends at `}`**. Every path in the saved spec
(`eval/results/authprobe_20261108_184724/openapi.json`, also copied into the
other run directories) has a trailing slash, so `detect_resources` returned
`[]`. That dump is `detected_resources.json` in each run directory.
`eval/results/slash_strip_detect.json` is the same function on the saved spec
after removing one trailing slash from each path key. It is not a live scan.
After that edit the detector returns:

- `orders` — `/api/orders` + `/api/orders/{id}`, `id_field` `id`
- `documents` — `/api/documents` + `/api/documents/{id}`, `id_field` `id`
- `shipments` — `/api/shipments` + `/api/shipments/{id}`, `id_field` `id` (the 200 schema is `ShipmentEnvelope`, which has `status` and `data` only, so the guess stays `"id"`)
- `orders` (name collision) — `/api/users/{user_id}/orders` + `/api/users/{user_id}/orders/{order_id}`, `id_param` `order_id`

Still absent after the slash strip, because no list path exists: `/api/profiles/{id}`, `/api/receipts/{id}`, `/api/v2/orders/{id}`.

The leak check is `authprobe/diff.py` `looks_like_object`, not “body must contain `id`”. If `id_field` is missing from a non-empty object that also lacks `detail`, `error`, and `message`, the function returns true without comparing the id. That is why the manual shipments run reported BOLA. The captured body is `eval/results/authprobe_20261108_185243_manual/sample_bodies.json`: `{"status":"ok","data":{...}}` with no `id`. The order body in the same file does contain `id`.

## Ground truth

Not modified. Nothing in it looked wrong against the responses that were
actually fetched: non-owner `GET /api/documents/{uuid}/` is 403 with
`{"detail":"You do not have permission to perform this action."}`, and
`GET /api/shipments/{id}/` is 200 with a wrapped body and no `id`. The
existence-oracle finding on documents is informational; `compare.py` leaves
that row as a true negative.
