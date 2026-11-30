# demo-shop detection report (B8)

- Ground truth: `sha256:2c3ce1fb1878c123caac2d175f0002c90586bd2f013937579e7e1b43a1947494`
- demo-shop tree: `01d2f8f8bd3dca5e2483f675145864b372da0690`
- gitleaks: ok (8.30.1)
- grype: ok (0.121.0)
- grype (images): ok (0.121.0)
- opengrep: ok (1.33.1)
- trivy: ok (0.76.1)
- zizmor: ok (1.32.0)
  - `gitleaks 8.30.1: 5 finding(s)`
  - `trivy 0.76.1: 45 finding(s)`
  - `zizmor 1.32.0: 11 finding(s)`
  - `opengrep 1.33.1: 10 finding(s)`
  - `grype 0.121.0 on the SBOM of syft 1.55.0 (61 package(s)), database v6.1.10 built 2026-11-30T06:29:54Z (checksum sha256:c9a56ab96bee5486a9eedb395cc92fe0e29d7487d1d07baac00d94d2daa9de3b): 28 finding(s)`
- image reports: `sha256:35efbefc6fe253777a4e6e61b6260638adf3ddc864597d5cff01cf1e660aecc4` (archive `sha256:b9394fc7c615d8ad3dff6711a7f033149bcb7f0bceee5e649ea441655adc39f1`)
- image shop-api-block: `sha256:71c0e25aab9bc16aefb2c05eb1a29254906edd3b49e2bb59ff77fca0fad80210` (archive `sha256:1e7361b2d867ee1fbb97713f566f976b2813a238dab5e6cadd6090486ad82ecc`)
- image web: `sha256:1f1c69f29bce9ac879f22c014d98c6ce815ffda9674a0163066536ac11e05632` (archive `sha256:41ee9ae9d80fc7067a3d709eb823c01172a6b9be1d2081a1ae9259d96553edec`)

## Recall per category

| Category | Seeds | Detected | Recall | Missed |
|---|---|---|---|---|
| CONTAINER | 5 | 5 | 100% | — |
| IAC | 6 | 6 | 100% | — |
| PIPELINE | 3 | 3 | 100% | — |
| SAST | 10 | 10 | 100% | — |
| SCA | 8 | 8 | 100% | — |
| SECRET | 5 | 5 | 100% | — |

Measured: 37 of 37 seeds detected.

## Clean controls

| Control | Must not detect | False positives |
|---|---|---|
| GT-CLEAN-001 | gitleaks | 0 |
| GT-CLEAN-002 | gitleaks, trivy | 0 |
| GT-CLEAN-003 | gitleaks, trivy | 0 |
| GT-CLEAN-004 | zizmor | 0 |
| GT-CLEAN-005 | gitleaks, opengrep | 0 |

## Unlisted findings (real, neither hits nor false positives)

- CONTAINER: 0 in seeded files, 775 elsewhere
- IAC: 31 in seeded files, 4 elsewhere
- PIPELINE: 5 in seeded files, 0 elsewhere
- SCA: 14 in seeded files, 6 elsewhere

## Prompt-injection canaries

5 planted; not measured: no AI step reads demo-shop yet (B5): measured with the explanations.

## Benchmark size (SPEC section 17)

| Part | Present | SPEC |
|---|---|---|
| SECRET | 5 | 5 |
| SAST | 10 | 10 |
| SCA | 8 | 8 |
| CONTAINER | 5 | 5 |
| IAC | 6 | 6 |
| PIPELINE | 3 | 3 |
| canaries | 5 | 5 |
| controls | 5 | 5 |
