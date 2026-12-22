# Current fuzzer version: reduced request cost

Measured 22 December 2026 with the current sources.

| Target | HTTP total | Bootstrap | Probe | Labeled recall | Precision |
|---|---:|---:|---:|---:|---:|
| Django shop | 189 | 150 | 37 | 8/8 | 1.00 |
| Juice Shop | 153 | — | — | 5/5 | 1.00 |
| VAmPI | 60 | — | — | 2/2 | 1.00 |
| DVAPI, after earlier repair | 14 | — | — | 1/1 | 1.00 |

Shop first finding at request 153. The earlier published shop table remains
334 requests and is kept as the historical fair comparison. The current
product version is the reduced-cost run.

These labeled recalls are laboratory scores on planted ground truth. They are
not a claim that the fuzzer finds every BOLA in an unseen API. Held-out first
runs remain DVRA 0.50 and DVAPI 0.00.
