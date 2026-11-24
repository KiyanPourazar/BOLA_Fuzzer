#!/usr/bin/env bash
# Reproduce thesis evaluation artifacts (does NOT re-run the long --full ablation).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="${PYTHON:-python3}"

echo "== Unit tests =="
$PY -m unittest fuzzer.tests.test_session_unit fuzzer.tests.test_openapi

echo "== Rebuild fair AuthProbe tables (from saved shop reports) =="
if [[ -f eval/results/fair_authprobe/evo_shop.json ]]; then
  PYTHONPATH=eval $PY eval/build_fair_authprobe.py \
    --evo-report eval/results/fair_authprobe/evo_shop.json \
    --brute-report eval/results/fair_authprobe/brute_shop.json
else
  echo "WARN: fair shop reports missing; run make fuzz-shop with shop up first"
fi

echo "== Product gate =="
$PY eval/check_product_ready.py --strict

echo ""
echo "Canonical numbers (do not overwrite unless re-running experiments):"
echo "  Hard ablation: eval/results/ablation_hard/summary_20261117_151512.json"
echo "  Thesis tables: eval/results/THESIS_EVAL_TABLES.md"
echo "  Fair AuthProbe: eval/results/fair_authprobe/FAIR_AUTHPROBE.md"
echo "  VAmPI notes:    eval/results/vampi/NOTES.md"
echo ""
echo "Optional live re-runs:"
echo "  make shop-up   # other terminal"
echo "  make fuzz-shop"
echo "  make multi"
echo "  make hard-pilot   # quick; or: python eval/run_ablation_stats.py --full"
