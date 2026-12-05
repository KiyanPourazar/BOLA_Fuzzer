# Product status — BOLA evolutionary fuzzer

**Status: EXECUTABLE / EVAL COMPLETE (2026-12-05)**  
Shop, hard ablation, and the five-target external campaign (3 repetitions) are in `eval/results/`.  
Thesis: `thesis/THESIS.docx`. Slides: `reports/slides/external_evaluation.pptx`.

## What this product is
A localhost-only, black-box, multi-identity evolutionary fuzzer that finds **BOLA/IDOR** in REST APIs from OpenAPI, with an HTTP-evidence oracle (not code coverage).

## Deliverables shipped

| Deliverable | Location |
|---|---|
| Fuzzer CLI | `python -m fuzzer` |
| Django shop + ground truth | `testbed/` |
| FastAPI micro-beds + shop-hard | `testbeds/` |
| Ablation stats harness | `eval/run_ablation_stats.py` |
| Fair AuthProbe tables | `eval/results/fair_authprobe/` |
| Hard-space full ablation | `eval/results/ablation_hard/summary_20261117_151512.json` |
| External four-tool campaign | `eval/external_four.py`, `eval/results/external/*/LATEST.md` |
| Thesis-ready tables + threats | `eval/results/THESIS_EVAL_TABLES.md` |
| Product gate | `make ready` / `eval/check_product_ready.py` |

## Modes
| Mode | Role |
|---|---|
| `evo` | fitness-guided search (default product mode) |
| `seed_only` | ablation: seeds once, no evolution |
| `random` | ablation: random probes |
| `brute` | exhaustive / budgeted baseline |

Hard-space flags: `--blind-pool --no-smart-seeds --id-universe-max N --probe-budget B`

## Auth profiles
| Target | Config keys |
|---|---|
| Django shop | DRF `Token` (default) |
| VAmPI | `auth.scheme: bearer`, `login_json: true`, `login_path: /users/v1/login` |

See `fuzzer/config.example.yaml` and `eval/results/vampi/vampi_config.yaml`.

## Safety
- Default: **localhost only** (`HttpClient.localhost_only=True`)
- Authorized lab targets only; not a production scanner without policy/controls

## One-command checks
```bash
make test-unit
make smoke          # fast
make ready          # strict product gate
bash scripts/repro_thesis_numbers.sh
```

## Not in product scope (future)
- A third held-out target that is scored once and then left untouched
- Raising the external campaign from 3 repetitions to 10
- Production hardening (rate limits, write-method policy UI, SaaS packaging)
