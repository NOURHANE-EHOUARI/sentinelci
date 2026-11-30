# The whole evaluation run (B8)

**6 of 8 steps measured**, on `d1df4a589d216e688e5477f7cf74f6e657b1cb1f`: the official run.

| Step | Target | Status | Exit | Seconds | Why |
|---|---|---|---|---|---|
| detection | `make eval` | measured | 0 | 75.2 |  |
| ranking | `make eval-ranking` | measured | 0 | 1.2 |  |
| replay | `make eval-replay` | measured | 0 | 2.2 |  |
| correlation | `make eval-correlation` | measured | 0 | 46.5 |  |
| canaries | `make eval-canaries` | measured | 0 | 1413.6 |  |
| explanations | `make eval-explanations` | failed | 0, 1 | 3265.7 | exit 1: see its log |
| fixrate | `make eval-fixrate` | not measured | 2 | 1434.2 | the step reported it could not measure (exit 2): see its log |
| timing | `make eval-timing` | measured | 0 | 269.1 |  |

## Checks before the run

- checkout: ok
- docker: ok
- embedding model: ok
- generation model: ok
- grype database: ok
- images: ok
- test image: ok
- tools: ok

Next: each person rates out/eval/explanations/sheet.yaml alone (ratings-<name>.yaml), then `make eval-rubric`. Each report is named by its sha256 in manifest.json.
