# External evaluation — VAmPI

- timestamp: `20261129_141437`  repetitions: 1  target: `http://127.0.0.1:5002`
- fuzzer source fingerprint (sha256 of fuzzer/*.py): `21921c84891291bd`
- ground truth: `eval/external/ground_truth/vampi.json` (2 vulnerable, 1 secure)
- every number comes from live executions in this run

| Tool | Precision | Recall | TP | FN | FP | HTTP requests | Wall (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **EvoMaster** | n/a | **n/a** | 0.00 | 0.00 | 0.00 | n/a | n/a |

## Per-API results (last repetition)

### EvoMaster
| API | Truth | Status | OK? |
|---|---|---|---|

**ERROR:** EvoMaster produced no tests (exit 1): nnectSocket(PlainConnectionSocketFactory.java:75)
	at org.apache.http.impl.conn.DefaultHttpClientConnectionOperator.connect(DefaultHttpClientConnectionOperator.java:142)
	... 32 common frames omitted


## Notes
- **EvoMaster**: 
- EvoMaster/RESTler are scored with Metric A (explicit BOLA/IDOR wording near a ground-truth path), generous to the baselines: any ground-truth path mentioned within 400 characters counts.
- RESTler supports a single identity; EvoMaster receives both identities through a WFC auth file (multi-user mode with its security phase enabled).

Artifacts: `/Users/kiyan/Documents/bola-fuzzer/eval/results/external/vampi/20261129_141437`
