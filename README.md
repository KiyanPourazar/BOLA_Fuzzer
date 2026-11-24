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
| `eval/` | Scoring, ablation, AuthProbe fair tables, VAmPI notes |
| `reports/` | Weekly / summary notes |
| `thesis/` | Draft text (next phase) |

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
| VAmPI (external) | Confirmed books BOLA `GET /books/v1/{book_title}` |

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
