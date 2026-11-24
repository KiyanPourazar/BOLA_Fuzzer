# Independent comparison: our fuzzer vs RESTler vs EvoMaster (BOLA ground truth)

**Date:** 2026-11-24  
**Target:** Django shop `http://127.0.0.1:8000` (8 planted BOLA + 6 secure)  
**Our fuzzer (same day / prior demo):** Recall **1.00** (TP=8 FP=0)

## Fair framing (read this first)

RESTler and EvoMaster are **not** BOLA detectors by design:

| Tool | Designed for |
|---|---|
| RESTler | Stateful sequence fuzzing; checkers for 500s, use-after-free, payload bugs, optional namespace |
| EvoMaster | Evolutionary test generation; black-box coverage / fault oracles |
| **Our fuzzer** | Multi-identity BOLA/IDOR confirmation |

So the claim is **not** “RESTler/EvoMaster are weak tools.”  
The claim is: **on this BOLA ground truth, only our tool reports the planted authorization bugs.**

Two metrics:

- **Metric A (reported BOLA):** tool output explicitly flags authz/BOLA/IDOR on a planted vuln endpoint.  
- **Metric B (triggered):** request log shows HTTP 200 on a **bob-owned seeded id** while using **alice** token (accidental exercise).

## Runs performed today

### EvoMaster (Docker `webfuzzing/evomaster`)
- Mode: black-box REST, 3 minutes, `Authorization: Token <alice>`
- Schema: `http://host.docker.internal:8000/openapi.json`
- Artifacts: `evomaster/stdout.txt`, `generated_tests/`, `evomaster/score.json`
- Result: **22 potential faults** (generic), **0 BOLA reports**
- Metric A Recall = **0.00** | Metric B Recall = **0.00** (502 logged API calls; hit own/new ids, not seeded foreign BOLA ids)

### RESTler (Docker image built from `external/restler-fuzzer` today)
- Compile OpenAPI → grammar OK
- `test` + `fuzz-lean` (~3–5 min effective) with alice token; also dual-token + namespace checker attempt
- Host: `host.docker.internal:8000` (Docker Desktop)
- Artifacts: `restler/work/`, `restler/score_*.json`, logs
- Bug buckets found: **HTTP 500** classes only (`main_driver_500`, `PayloadBodyChecker_500`, …) — **not BOLA**
- Spec coverage stayed **0/17 “fully valid”** largely due to Django **trailing-slash 301** + form-login vs JSON noise (threat to validity)
- Metric A Recall = **0.00** | Metric B Recall = **0.00** (fuzz-lean logged **2299** requests; still no seeded foreign-id BOLA hits scored)

### AuthProbe (re-run 2026-11-23, independent)
- Default: Recall **0.00** | Manual resources: Recall **0.25** (2/8)

### Our evolutionary fuzzer
- Demo / fair shop run: Recall **1.00** (8/8), FP=0

## Summary table (BOLA ground truth)

| Tool | Config | Metric A Recall (reported BOLA) | Metric B Recall (triggered) | Notes |
|---|---|---:|---:|---|
| **Our evo** | dual identity + BOLA oracle | **1.00** | **1.00** | Confirms leaks |
| AuthProbe | manual resources | **0.25** | (n/a here) | Classic GET list+item |
| AuthProbe | default | **0.00** | — | 0 resources selected |
| EvoMaster | BB 3m + alice token | **0.00** | **0.00** | Faults ≠ BOLA |
| RESTler | test + fuzz-lean + auth | **0.00** | **0.00** | 500 buckets ≠ BOLA |

## Allowed thesis sentence

> Against the same planted-BOLA ground truth, our multi-identity evolutionary fuzzer achieved Recall 1.00, while AuthProbe (best manual) reached 0.25 and black-box EvoMaster / RESTler runs reported **no BOLA/IDOR findings** (they surfaced other fault classes such as HTTP 500s).

## Disallowed sentence

> RESTler and EvoMaster are useless / worse tools in general.

## Threats to validity
1. RESTler/EvoMaster time budgets were minutes, not hours.  
2. Django trailing slashes hurt RESTler “valid” coverage.  
3. Single-token default for those tools (we also tried RESTler dual-token namespace; still no BOLA bucket).  
4. Metric A is conservative (requires authz wording); their generic “fault” tests are counted separately as non-BOLA.
