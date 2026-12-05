# Product entrypoints — run from repo root.
PYTHON ?= python3
ROOT := $(shell pwd)

.PHONY: help test-unit shop-seed shop-up fuzz-shop score-shop multi hard-pilot fair vampi-up smoke ready demo-four demo-four-show external external-show

help:
	@echo "BOLA fuzzer — product targets"
	@echo "  make test-unit     unit tests (no server)"
	@echo "  make shop-seed     migrate+seed Django shop"
	@echo "  make shop-up       run Django shop :8000 (blocking)"
	@echo "  make fuzz-shop     evo scan against :8000"
	@echo "  make score-shop    score last shop report vs ground truth"
	@echo "  make multi         FastAPI suite + score all beds"
	@echo "  make hard-pilot    shop-hard statistical ablation (quick)"
	@echo "  make fair          rebuild fair AuthProbe tables (needs shop reports)"
	@echo "  make vampi-up      start VAmPI vulnerable docker :5002"
	@echo "  make demo-four     LIVE run all 4 tools → eval/results/demo_four/LATEST.* (needs Docker)"
	@echo "  make demo-four-show  print last demo board"
	@echo "  make external      LIVE 4-tool run on EXTERNAL targets (Juice Shop, VAmPI, crAPI); REPS=n"
	@echo "  make external-show print last external boards"
	@echo "  make smoke         unit + artifact + CLI checks"
	@echo "  make ready         full product-ready gate"

test-unit:
	$(PYTHON) -m unittest fuzzer.tests.test_session_unit fuzzer.tests.test_openapi

shop-seed:
	cd testbed && ./venv/bin/python manage.py migrate --run-syncdb && ./venv/bin/python manage.py seed

shop-up:
	cd testbed && ./venv/bin/python manage.py runserver 127.0.0.1:8000

fuzz-shop:
	mkdir -p fuzzer/out eval/results/fair_authprobe
	$(PYTHON) -m fuzzer --config fuzzer/config.yaml --mode evo --json-out fuzzer/out/evo_report.json; true
	$(PYTHON) eval/compare_fuzzer.py --report fuzzer/out/evo_report.json --truth testbed/ground_truth.json --json-out fuzzer/out/score.json

score-shop:
	$(PYTHON) eval/compare_fuzzer.py --report fuzzer/out/evo_report.json --truth testbed/ground_truth.json

multi:
	$(PYTHON) eval/run_multi_testbed.py

hard-pilot:
	$(PYTHON) eval/run_ablation_stats.py --n-reps 3 --hard-n 200 --id-max 5000 --budgets 200,1000 --expected-vuln 2

fair:
	PYTHONPATH=eval $(PYTHON) eval/build_fair_authprobe.py \
	  --evo-report eval/results/fair_authprobe/evo_shop.json \
	  --brute-report eval/results/fair_authprobe/brute_shop.json

vampi-up:
	docker rm -f vampi-vuln 2>/dev/null || true
	docker run -d --name vampi-vuln -p 5002:5000 -e vulnerable=1 -e tokentimetolive=7200 erev0s/vampi:latest
	@echo "Wait a few seconds, then: curl http://127.0.0.1:5002/createdb"

demo-four:
	$(PYTHON) eval/demo_four.py --ensure-shop

demo-four-show:
	$(PYTHON) eval/demo_four.py --show

REPS ?= 1
external:
	$(PYTHON) eval/external_four.py --target all --reps $(REPS)

external-show:
	$(PYTHON) eval/external_four.py --target juice,vampi,crapi,dvra,dvapi --show

external-slide:
	.venv-thesis/bin/python scripts/build_external_slide.py

smoke:
	$(PYTHON) eval/check_product_ready.py --smoke

ready:
	$(PYTHON) eval/check_product_ready.py --strict
