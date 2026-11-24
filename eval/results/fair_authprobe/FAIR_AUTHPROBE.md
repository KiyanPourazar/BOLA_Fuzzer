# Fair AuthProbe comparison (Django shop)

Framing: AuthProbe is a strong, low-cost baseline for classic list+item **GET** BOLA.
Our claim is higher coverage on scenarios **outside that focus** (no-list, nested, write, body-id),
not that AuthProbe is a weak tool.

HTTP column = **total** requests to the target (fair cost). For our fuzzer, bootstrap (list/ownership seeding) dominates; probe phase is smaller.

## Table A — GET-only (AuthProbe design scope)

| Tool | TP | FN | FP | Precision | Recall | HTTP total |
|---|---:|---:|---:|---:|---:|---:|
| AuthProbe default (spec:auto) | 0 | 5 | 0 | n/a | 0.00 | 0 |
| AuthProbe configured (manual resources) | 2 | 3 | 0 | 1.00 | 0.40 | 54 |
| Our evo | 5 | 0 | 0 | 1.00 | 1.00 | 334 |
| Our brute | 5 | 0 | 0 | 1.00 | 1.00 | 352 |

## Table B — All methods (our fuzzer scope)

| Tool | TP | FN | FP | Precision | Recall | HTTP total |
|---|---:|---:|---:|---:|---:|---:|
| AuthProbe default (spec:auto) | 0 | 8 | 0 | n/a | 0.00 | 0 |
| AuthProbe configured (manual resources) | 2 | 6 | 0 | 1.00 | 0.25 | 54 |
| Our evo | 8 | 0 | 0 | 1.00 | 1.00 | 334 |
| Our brute | 8 | 0 | 0 | 1.00 | 1.00 | 352 |

## Per-gap story (why Recall differs)

| Gap | AuthProbe configured | Our evo |
|---|---|---|
| Classic list+item GET | FOUND | FOUND |
| No list endpoint | MISSED | FOUND |
| Nested resource | MISSED | FOUND |
| Wrapped body / no echoed id | FOUND (shipments) | FOUND |
| Write verbs (PUT/PATCH) | out of scope | FOUND |
| Body-id (POST invoice) | out of scope | FOUND |
| Trailing-slash OpenAPI (default) | 0 resources | unaffected |

## Notes
- **AuthProbe default (spec:auto):** Trailing-slash OpenAPI → zero resources selected; no /api probes.
- **AuthProbe configured (manual resources):** Found classic list+item GET orders + wrapped shipments; missed no-list/nested/writes/body-id.
- **Our evo:** mode=evo; total=334 (bootstrap=294, probe=38)
- **Our brute:** mode=brute; total=352 (bootstrap=294, probe=56)

## Cost honesty

AuthProbe configured: ~54 API requests, Recall 0.25 (all) / 0.40 (GET).
Our evo: higher total cost (bootstrap ownership seeding + probes) for Recall 1.00.
On the *easy* shop bed, brute also reaches Recall 1.00; evolution’s efficiency claim
is evidenced on shop-hard (see ablation_hard summary), not on this table.

## Allowed thesis sentence

> On scenarios outside AuthProbe’s focus (no-list / nested / write / body-id),
> our multi-identity evolutionary fuzzer achieves higher coverage on this testbed,
> at higher total request cost.

## Disallowed thesis sentence

> AuthProbe is a weak tool.
