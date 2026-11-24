# Micro-testbed suite (FastAPI)

Seven small APIs for multi-target evaluation of the BOLA fuzzer.

| ID | Port | What it stresses |
|---|---:|---|
| `blog` | 8101 | classic path-id + PUT write |
| `bank` | 8102 | nested `account_id`/`transfer_id` |
| `files` | 8103 | **no list** endpoint |
| `tenant` | 8104 | org bypass + body `project_id` |
| `social` | 8105 | wrapped body without echoed id |
| `clinic` | 8106 | medical GET + PATCH |
| `secure` | 8107 | negative control (want 0 FP) |

## Setup
```bash
cd testbeds
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Run all + score
```bash
# from repo root
python eval/run_multi_testbed.py
```

Results: `eval/results/multi/summary.md`
