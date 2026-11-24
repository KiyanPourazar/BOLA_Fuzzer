# Notes if you want to publish this

## What is publishable today
The strongest **scientific** claim is **coverage**, not search efficiency on the current toy bed:

| Tool | Recall on 8 planted BOLA cases |
|---|---:|
| AuthProbe (default) | 0.00 |
| AuthProbe (manual resources) | 0.25 |
| This fuzzer | **1.00** (0 FP) |

Hard cases AuthProbe misses (no-list, nested, body id, writes, wrapped body) are the paper story.

## Honest ablation result (easy bed)
With smart seeds + small sequential IDs, `seed_only` / `random` / `brute(early-stop)` also reach Recall=1.  
So **evolution is not what buys Recall here** — ownership-aware multi-identity probing + OpenAPI candidates do.

See `eval/results/paper/ablation_summary.md`.

## What to do before submitting a paper
1. **Harder search experiment** (efficiency claim):
   ```bash
   python -m fuzzer --mode evo --no-smart-seeds --extra-id-max 200 --generations 8 --pop-size 20
   python -m fuzzer --mode random --no-smart-seeds --extra-id-max 200 --generations 8 --pop-size 20
   python -m fuzzer --mode brute --no-smart-seeds --extra-id-max 200 --brute-no-early-stop
   ```
   Expect brute cost to explode; evo/random should find with fewer requests if budget-limited.
2. **Second target**: AuthProbe’s shipped vulnerable demo API (external validity).
3. **Multiple seeds / runs** (mean ± std of requests).
4. **Threat model + ethics** section; localhost / authorized-use only.
5. Do **not** claim “detects all BOLA in the wild”.

## Repro commands
```bash
# coverage vs AuthProbe story
python -m fuzzer --mode evo --json-out fuzzer/out/evo_report.json
python eval/compare_fuzzer.py --report fuzzer/out/evo_report.json

# ablation suite
python eval/run_paper_eval.py
```
