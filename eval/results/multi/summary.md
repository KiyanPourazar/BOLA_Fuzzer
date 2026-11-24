# Multi-testbed evaluation

| Testbed | Title | Precision | Recall | TP | FN | FP | TN | Total req |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| blog | Blog notes BOLA | 1.00 | 1.00 | 2 | 0 | 0 | 2 | 253 |
| bank | Bank nested transfers | 1.00 | 1.00 | 2 | 0 | 0 | 3 | 662 |
| files | Files without list | 1.00 | 1.00 | 1 | 0 | 0 | 1 | 224 |
| tenant | Multi-tenant org bypass | 1.00 | 1.00 | 2 | 0 | 0 | 2 | 234 |
| social | Wrapped DMs | 1.00 | 1.00 | 1 | 0 | 0 | 2 | 241 |
| clinic | Clinic records | 1.00 | 1.00 | 2 | 0 | 0 | 2 | 253 |
| secure | All-secure negative control | n/a | n/a | 0 | 0 | 0 | 3 | 233 |

Macro Recall (vulnerable beds): **1.00**
Macro Precision: **1.00**

Negative control `secure`: FP=0 (want 0).
