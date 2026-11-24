# Conditions A / B / C

The run `authprobe_20261108_191623` is not evidence that the API is clean.
Auto-detection returned no resources, so the probe loop never ran.
`stderr.txt` still says `PASS: no findings at or above 'high'.` because
`fail_on` is `high` and the findings list is empty (`authprobe/cli.py`).
The same PASS-on-empty result is repeated in condition A.

## Diagnosis

`eval/results/authprobe_20261108_191623/runserver.log` shows three
`GET /openapi.json` responses, each `200` (34711 bytes). Two are the runner
(readiness and saving the spec). The third is AuthProbe: `spec: auto` fetches
`{base_url}/openapi.json` (`authprobe/spec.py` `load_spec`). Condition C loads
a file instead, and its `runserver.log` has only the runner's two GETs.

`eval/run_baseline.py` sets `BOLA_REQUEST_LOG=1` on the server process it
spawns. The same launcher produced non-empty middleware logs in B and C.
The middleware records only paths under `/api/` (`testbed/shop/middleware.py`),
so `/openapi.json` never appears in `request_log.jsonl`. Condition A's empty
log means AuthProbe sent no `/api/` request.

There is no verbose or debug CLI flag. `authprobe scan --help` is saved in
`eval/results/diagnosis/cli_help.txt`. Calling `detect_resources` on that
run's `openapi.json` (`eval/results/diagnosis/path_match.txt`): 13 paths,
0 regex matches, 0 resources.

The pairing pattern is `authprobe/spec.py` line 17:

```text
_COLL_ITEM = re.compile(r"^(?P<coll>/.+)/\{(?P<param>[^/}]+)\}$")
```

`detect_resources` (lines 70–91) keeps a path only when that regex matches,
the item path has GET, and `paths[coll]` also has GET. The `/api` prefix is
not stripped; it sits inside `coll`. The id field is `_guess_id_field`
(lines 40–57): the fetch operation's HTTP 200 JSON properties, preferring
`id`, then `uuid`, then a key ending in `_id`, otherwise `"id"`. It is never
called when the regex fails. Every path in the saved spec ends with `/`, so
none match `$` after `}`.

Sanity control, same install, `python -m authprobe.demo`
(`eval/results/diagnosis/demo_stdout.txt`): vulnerable demo target 4 findings
(2 `bola`, 1 `idor`, 1 `enumerable_id`); secure demo target 0 findings.

## A — default auto-detect

`eval/results/authprobe_20261108_193455_condA_autodetect/`
Exit 0. `resources: []`, `findings: []`. Middleware requests: 0.
`compare.txt`: TP=0 FN=8 FP=0 TN=6, Precision `nan`, Recall 0.00 / 0.00.
This is an empty detector, not a tested-clean API.

## B — explicit list+item resources

`eval/results/authprobe_20261108_193500_condB_explicit/`
Config fragment: `eval/condB_resources.yaml` (orders, documents, shipments,
nested orders). Profiles, receipts, and v2 have no collection GET, so they
are not in this override.
Exit 1. 15 findings (12 high, 2 medium, 1 low). Middleware: 45 GET.
Status 200:26, 401:6, 403:3, 404:10.
`compare.txt`: TP=2 FN=6 FP=0 TN=6, Precision 1.00, Recall 0.25 / 0.40.
GET orders FOUND, GET shipments FOUND. Documents: `existence_oracle` only
(403 vs 404), not a BOLA detection. Nested list was requested as
`/api/users/%7Buser_id%7D/orders/` and returned 404 three times; no finding.

## C — slash-normalised spec copy

`eval/specs/openapi_noslash.json` is the 191623 OpenAPI document with one
trailing slash removed from each path key. The testbed was not edited.
`eval/results/authprobe_20261108_193504_condC_noslash/`
Exit 1. Resources: documents, orders, shipments, and the nested orders pair
(the report names the nested one `orders` as well). 15 findings, same probes
as B. Middleware: 84 GET (45 unsuffixed paths logged as 404, then 39 slashed
follows). Django `APPEND_SLASH` answers the unsuffixed URL with 301; the
access log shows the 301 and the follow. Status in the middleware log:
200:26, 401:6, 403:3, 404:49.
`compare.txt`: TP=2 FN=6 FP=0 TN=6, Precision 1.00, Recall 0.25 / 0.40.
Same verdicts as B. The literal `{user_id}` list URL 404s with no redirect.

## What is which

Trailing slash on the published spec (testbed URL convention): orders,
documents, shipments, and the nested item are all invisible to auto-detect.
Condition C removes only that and all four are selected. Orders and shipments
then come back FOUND, including shipments, whose body has no `id`.

Still missed after the slash is removed (tool limits):

- Profiles and receipts: no collection GET, so the pairing rule cannot see them.
- Nested orders: the pair is detected, but only `{order_id}` on the fetch path
  is substituted. `{user_id}` is sent literally, the list 404s, and no object
  is tested.
- PUT, PATCH, and POST `/api/invoices/`: every probe calls `http.get` only.
  Both B and C logs are GET-only.
- `/api/v2/orders/{id}/`: no collection GET, so it is never fetched. The
  secure row stays "no alert" because it was not tested.

Documents, once selected, is not a BOLA hit (403). The low `existence_oracle`
is informational. Empty auto-detect plus exit code 0 is a separate tool
behaviour: `fail_on` does not fail a scan that selected nothing.
