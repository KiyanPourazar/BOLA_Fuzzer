# Handoff — BOLA evolutionary fuzzer (current)

> Owner speaks Persian; code/commits English. **Product is eval-complete; next phase = thesis prose.**

## One paragraph
Black-box multi-identity evolutionary BOLA fuzzer: OpenAPI → dual sessions → evolve id-like params → confirm leaks with HTTP-evidence oracle. Compared to AuthProbe (coverage), RESTler (not ownership-oracle), EvoMaster (white-box coverage fitness). Advisor: Dr. Zakeri (AUT).

## Product gate
```bash
make ready
# or
python3 eval/check_product_ready.py --strict
```
See `PRODUCT.md`, `README.md`, `eval/results/THESIS_EVAL_TABLES.md`.

## Key paths
| Path | Notes |
|---|---|
| `fuzzer/` | Stdlib CLI — `python -m fuzzer` |
| `testbed/` | Django shop, 16 tests, ground_truth.json |
| `testbeds/` | FastAPI beds + `tb_hard.py` (sparse IDs) |
| `eval/run_ablation_stats.py` | Hard statistical ablation |
| `eval/build_fair_authprobe.py` | Fair AuthProbe tables |
| `eval/results/ablation_hard/summary_20261117_151512.json` | **Canonical H1 numbers** |
| `eval/results/vampi/` | External VAmPI BOLA confirmation |

## Do not redo unless numbers must change
- Full hard ablation (`--full`) — already saved
- Fair AuthProbe baselines — documented + regenerated from shop reports

## Thesis next
Write chapters using tables/threats in `THESIS_EVAL_TABLES.md`. Optional later: crAPI.
