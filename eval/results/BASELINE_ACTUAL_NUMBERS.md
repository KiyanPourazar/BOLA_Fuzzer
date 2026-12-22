# Actual EvoMaster and RESTler numbers

These numbers come from saved live runs. They are not BOLA recall.
Metric A stays the explicit BOLA/IDOR report. The tools below produced
coverage, reachability, and fault counts even when Metric A was 0.

## Three-repetition campaign, 29 November 2026

| Target | EvoMaster Metric B | EvoMaster potential faults | EvoMaster 2xx endpoints | RESTler Metric B | RESTler coverage | RESTler HTTP 500 buckets |
|---|---:|---:|---:|---:|---:|---:|
| Juice Shop | 3.67 / 5 | 75.7 | 18.0 / 20 | 3 / 5 | 11 / 20 | 2 |
| VAmPI | 1.67 / 2 | 25.3 | 12.7 / 14 | 1 / 2 | 12 / 14 | 0 |
| crAPI | 3 / 3 | 120.3 | 22.3 / 44 | 2 / 3 | 15 / 44 | 4 |
| DVRA | 2 / 2 | 30.7 | 14 / 21 | 1 / 2 | 9 / 21 | 2 |
| DVAPI | 1 / 1 | 44 | 6 / 16 | 1 / 1 | 11 / 16 | 2 |

Sources: `eval/results/external/*/20261129_*/**/evomaster/stdout.txt`,
`**/generated_tests/low-code-index.html`, `**/restler/test_stdout.txt`.
On crAPI, RESTler wrote `Task Test failed` after the engine exited 255, but the
same run still logged 15/44 coverage and 4 HTTP 500 buckets. Those counts are
reported as measured output, and the failed task status is kept.

EvoMaster security codes observed in the saved reports were XSS (301),
unrecognized authentication (305), leaked stack traces (309), and hidden
accessible endpoints (310). Code 306, wrong authorization, did not appear.

## Live re-run, 22 December 2026, EvoMaster budget 180 s

| Target | Our fuzzer HTTP | Our BOLA recall | EvoMaster Metric B | EvoMaster faults | EvoMaster 2xx | RESTler Metric B | RESTler coverage | RESTler 500 buckets |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Juice Shop | 153 | 5/5 labeled | 4/5 | 76 | 19/20 | 3/5 | 11/20 | 2 |
| VAmPI | 60 | 2/2 labeled | 1/2 | 24 | 12/14 | 1/2 | 12/14 | 1 |
| DVAPI | 14 | 1/1 labeled, after earlier repair | 1/1 | 44 | 6/16 | 1/1 | 11/16 | 2 |

Sources: `eval/results/external/juice/20261222_180149`,
`eval/results/external/vampi/20261222_180601`.
Longer EvoMaster time did not produce a wrong-authorization finding on these
two targets. Metric A remained 0.
