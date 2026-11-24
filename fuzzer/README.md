# fuzzer/ — core package

Stdlib-only evolutionary multi-identity BOLA fuzzer.

## Modules
| File | Role |
|---|---|
| `__main__.py` | CLI |
| `config.py` | YAML/JSON config loader |
| `session.py` | Multi-identity login (`Token` or `Bearer`) |
| `client.py` | HTTP + budget + localhost guard |
| `openapi_parser.py` | OpenAPI candidates (`$ref`) |
| `oracle.py` | Fitness + leak confirmation |
| `evolution.py` | Genome / mutate / evolve |
| `engine.py` | Bootstrap → search → metrics report |
| `probe_cross_get.py` | Legacy week-3 orders probe |

## Run
```bash
python -m fuzzer --config fuzzer/config.yaml --json-out fuzzer/out/evo_report.json
python -m fuzzer --legacy-cross-get
```

## Important flags
| Flag | Meaning |
|---|---|
| `--mode evo\|seed_only\|random\|brute` | Search strategy |
| `--no-smart-seeds` | No foreign-ID injection from ownership map |
| `--blind-pool` | Hard search: no foreign listed IDs in pool |
| `--probe-budget N` | Cap probe requests after bootstrap |
| `--id-universe-max N` | Blind random draw upper bound |
| `--expected-vuln K` | Success@budget / Req→all target |

## Auth (config)
```yaml
auth:
  login_path: "/users/v1/login"
  login_json: true
  scheme: bearer   # or token (default)
```

## Tests
```bash
python -m unittest fuzzer.tests.test_session_unit fuzzer.tests.test_openapi
python -m unittest fuzzer.tests.test_cross_get_live   # needs shop runserver
```
