# Reproducing the AuthProbe baseline

Scans only `http://127.0.0.1:8000`. Do not expose the testbed. Tokens are
written to `eval/my.yaml` (gitignored) and are not printed.

One-time install. Python 3.14.3 worked for both virtualenvs; a 3.11/3.12
fallback was not required. AuthProbe commit `d9cb4bd`.

```bash
# from the repo root
git clone --depth 1 https://github.com/jbarach2012/AuthProbe.git ../tools/AuthProbe
python3.14 -m venv ../tools/AuthProbe/.venv
../tools/AuthProbe/.venv/bin/pip install -e "../tools/AuthProbe[test]"
../tools/AuthProbe/.venv/bin/python -m authprobe.demo

python3.14 -m venv ../tools/bola-testbed-venv
../tools/bola-testbed-venv/bin/pip install -r testbed/requirements.txt
```

One default scan (fresh sqlite under `eval/.runtime/`, then AuthProbe with
`spec: auto` and no `resources:` block). Repeat the same command for another
run; each invocation reseeds, so tokens change and the result directory name
changes.

```bash
python3 eval/run_baseline.py
python3 eval/compare.py \
  --report eval/results/authprobe_<timestamp>/authprobe.json \
  --log eval/results/authprobe_<timestamp>/request_log.jsonl
python3 eval/test_compare.py
```

`run_baseline.py` does the following, in order:

1. Deletes `eval/.runtime/db.sqlite3` and the request log.
2. `DJANGO_SETTINGS_MODULE=runtime_settings` (database and request log stay in `eval/.runtime/`, not in `testbed/`) with `PYTHONDONTWRITEBYTECODE=1`.
3. `manage.py migrate --run-syncdb` and `manage.py seed`. Seed stdout, which contains tokens, goes to `eval/.runtime/seed.log` only.
4. `eval/make_config.py` writes `eval/my.yaml` for `http://127.0.0.1:8000`.
5. Starts `runserver 127.0.0.1:8000 --noreload` with `BOLA_REQUEST_LOG=1`, waits until `/openapi.json` returns 200, then deletes the request log so the readiness probe is not counted.
6. Saves `openapi.json` and `detected_resources.json`, deletes the log again, and runs `authprobe scan --config eval/my.yaml --format console json junit --out <run dir>`.
7. Copies the middleware log to `<run dir>/request_log.jsonl` and refuses to keep the directory if a full token appears in it.

The three recorded default runs are:

- `eval/results/authprobe_20261108_184724/`
- `eval/results/authprobe_20261108_185236/`
- `eval/results/authprobe_20261108_185239/`

Optional manual resources (not part of those three). This replaces
auto-detection; it does not add to it. The fragment has no tokens.

```bash
python3 eval/run_baseline.py --tag manual --resources eval/manual_resources.yaml
```

Recorded as `eval/results/authprobe_20261108_185243_manual/`.

The numbers in `eval/results/baseline.md` come from those directories
(`authprobe.json`, `request_log.jsonl`, `runserver.log`, `compare.txt`).
