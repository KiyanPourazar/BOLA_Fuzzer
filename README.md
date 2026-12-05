# BOLA Fuzzer

Evolutionary **black-box** fuzzer for **Broken Object Level Authorization (BOLA/IDOR)** in REST APIs.

Multi-identity sessions + OpenAPI candidates + response-evidence oracle + genetic search.  
BSc project (AUT) — lab use on **localhost / authorized** targets only.

**Product status:** executable and evaluation-complete → see [`PRODUCT.md`](PRODUCT.md).  
**Thesis numbers:** [`eval/results/THESIS_EVAL_TABLES.md`](eval/results/THESIS_EVAL_TABLES.md).

## Layout
| Path | Role |
|---|---|
| `fuzzer/` | Core CLI (`python -m fuzzer`) — stdlib only |
| `testbed/` | Vulnerable Django shop + ground truth |
| `testbeds/` | FastAPI micro-beds + **shop-hard** |
| `eval/` | Scoring, ablation, AuthProbe fair tables, external four-tool runner |
| `reports/slides/` | `external_evaluation.pptx` (built from live result JSON) |
| `thesis/` | Persian thesis source and `THESIS.docx` |

## Quick start (Django shop)

```bash
# terminal 1 — testbed
cd testbed
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
rm -f db.sqlite3 && python manage.py migrate --run-syncdb && python manage.py seed
python manage.py runserver 127.0.0.1:8000

# terminal 2 — fuzzer (repo root; no pip deps)
python3 -m fuzzer --config fuzzer/config.yaml --mode evo --json-out fuzzer/out/evo_report.json
python3 eval/compare_fuzzer.py --report fuzzer/out/evo_report.json --truth testbed/ground_truth.json
```

Or: `make fuzz-shop` (shop must already be up).

## Any API other than the Django shop

Use `settings.profile: generic`. That profile does not assume shop paths or `alice=1` / `bob=2`. It learns owners from the spec, the two logins, and response differences. Only localhost unless you pass `--i-am-authorized` and `--allow-host`.

```bash
python3 -m fuzzer --config path/to/their-api.yaml --json-out fuzzer/out/report.json
```

A filled-in example (commented) is at the bottom of `fuzzer/config.example.yaml`.

One command, two test accounts, then OK / NOT OK. A run with no finding is not a certificate that the API is safe. Hosts other than localhost need `--i-am-authorized`.

```bash
python3 -m fuzzer.scan --url http://127.0.0.1:5002 --spec http://127.0.0.1:5002/openapi.json \
  --login /users/v1/login --token-path auth_token \
  --user1 name1:pass1 --user2 name2:pass2

python3 -m fuzzer.web
# then open http://127.0.0.1:8876
```

`--profile` overrides the file. If you omit it, `settings.profile` is used, and the shop default stays `testbed`.

Already run live (3 repetitions, same harness) on Juice Shop, VAmPI, crAPI, Damn Vulnerable RESTaurant, and DVAPI. Boards: `eval/results/external/*/LATEST.md`. One command for all four tools:

```bash
python3 eval/external_four.py --target vampi --tools ours --reps 1
```

## CLI cheat sheet

```bash
python3 -m fuzzer --help

# product default
python3 -m fuzzer --config fuzzer/config.yaml --mode evo --json-out out.json

# ablation / hard space
python3 -m fuzzer --mode evo --no-smart-seeds --blind-pool \
  --id-universe-max 100000 --probe-budget 1000 --expected-vuln 2

# baselines
python3 -m fuzzer --mode seed_only|random|brute ...
```

Exit code `1` means findings were reported (scanner-style); `0` means clean run with no findings.

## Reproduce evaluation

```bash
make test-unit
make ready                          # product gate
bash scripts/repro_thesis_numbers.sh

# live suites
make multi                          # FastAPI beds
make hard-pilot                     # quick hard ablation
# python3 eval/run_ablation_stats.py --full   # paper grid (slow)

make fair                           # rebuild AuthProbe fair markdown

# external vulnerable APIs (Docker). Held-out targets must be named.
python3 eval/external_four.py --target juice,vampi,crapi,dvra,dvapi --reps 3
make external-show                 # print the saved boards
make external-slide                # rebuild the PowerPoint from those boards

# live demo for one target (about 1–2 minutes, our fuzzer + AuthProbe)
python3 eval/external_four.py --target dvra --tools ours,authprobe_auto --reps 1
```

Canonical saved results (do not delete):
- Hard ablation: `eval/results/ablation_hard/summary_20261117_151512.json`
- Fair AuthProbe: `eval/results/fair_authprobe/FAIR_AUTHPROBE.md`
- VAmPI: `eval/results/vampi/NOTES.md`

## Results snapshot

| Experiment | Headline |
|---|---|
| Django shop vs AuthProbe | Our evo Recall **1.00** (all methods); AuthProbe configured **0.25** (fair tables split GET vs all) |
| shop-hard ablation (`smart=off`) | **evo ≫ seed_only/random**; vs brute ~**10×** fewer Req→all at Success=1 |
| Multi FastAPI beds | Macro P/R **1.00** on vulnerable beds; secure FP=0 |
| Five public vulnerable APIs, 3 reps | Our fuzzer R=P=**1.00**, FP=0 after heuristic fixes. AuthProbe best R=0.50 (DVRA) or 0.33 (crAPI manual). EvoMaster/RESTler BOLA recall 0 (Metric A) while often reaching the endpoints (Metric B). Held-out *first* runs, before those fixes: DVRA 0.50, DVAPI 0.00. Boards: `eval/results/external/*/LATEST.md` |

## AuthProbe gap scenarios (shop)
| Gap | Example |
|---|---|
| No list | `GET /api/receipts/{id}/`, profiles |
| Nested | `GET /api/users/{user_id}/orders/{order_id}/` |
| Wrapped body | `GET /api/shipments/{id}/` |
| Body id | `POST /api/invoices/` |
| Writes | `PUT/PATCH /api/orders/{id}/` |

## Safety
Default client refuses non-localhost bases. Use only on systems you are authorized to test.
