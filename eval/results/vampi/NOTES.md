# VAmPI external-target run (2026-11-23)

Target: `erev0s/vampi:latest` vulnerable mode on `http://127.0.0.1:5002`  
(`docker run -e vulnerable=1 -e tokentimetolive=7200 -p 5002:5000`).

## Setup adaptations in our fuzzer
- Bearer JWT login (`auth.scheme=bearer`, `login_json`, path `/users/v1/login`)
- Parse wrapped list key `Books`
- Treat `book_title` as object id; keep string id pools for book ops
- **Do not** call `GET /createdb` during bootstrap (it reseeds titles and invalidates learned IDs)
- Use long JWT TTL (`tokentimetolive=7200`); default ~60s breaks multi-step runs

Config: `eval/results/vampi/vampi_config.yaml`

## Result (evo)
| Metric | Value |
|---|---|
| Confirmed BOLA findings | **1** |
| Endpoint | `GET /books/v1/{book_title}` |
| Example | `name1` → `name2` object `bookTitle70` (fitness 0.95) |
| Bootstrap / probe requests | 228 / 68 |

Report: `evo_report.json`

## Manual sample validation
1. Login `name1` / `name2` via `/users/v1/login` → JWT.
2. `GET /books/v1` shows titles owned by other users.
3. `GET /books/v1/{foreign_title}` with attacker JWT returns `owner` + `secret` while vulnerable=1.
4. Finding matches this known VAmPI BOLA behavior (OWASP API1).

## Honest limits
- No complete ground truth for all VAmPI vulns (SQLi, mass assignment, etc. out of BOLA scope).
- Bootstrap still noisy on username-shaped paths; BOLA evidence here is the books object-level leak.
- This run supports **external validity** for the BOLA probe, not a full VAmPI audit scorecard.

## Thesis sentence
> On the public VAmPI vulnerable image (localhost), the fuzzer confirmed the documented books BOLA (`GET /books/v1/{book_title}`) under multi-identity JWT auth after OpenAPI-driven candidate extraction.
