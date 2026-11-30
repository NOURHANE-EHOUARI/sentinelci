# Ranking report (B8)

NDCG@10 of demo-shop's findings, ranked by SentinelCI's risk score and by the CVSS-only baseline. Relevance is each seed's grade (demo-shop/ground-truth/README.md, Ranking relevance (grades fixed before any ranking)); a finding that stands for no seed counts 0, and a seed counts once, at the best place of its findings. Ties share their places' mean discount. A seed's item holds either the findings that detect it ("advisory", the definition first published) or those and the other advisories of its package in the same manifest, which one upgrade fixes too ("package", added after the first result was seen; #121 review). Both are shown.

Inputs: 99 findings, 8 with a CVSS score, 8 with EPSS and 8 with KEV, from the committed feed snapshot (eval/feeds/snapshot.json, the seeded packages' advisories). The rest have no feed data: the baseline uses their severity's CVSS floor, and the risk score its no-data defaults (an unknown exposure counts as internet-facing).

Scanners ranked: gitleaks 8.30.1, grype 0.121.0, opengrep 1.33.1, trivy 0.76.1, zizmor 1.32.0.

| Set | Seed item | Seeds (detected) | Risk NDCG@10 | Baseline NDCG@10 | Risk NDCG | Baseline NDCG |
|---|---|---|---|---|---|---|
| All categories | advisory | 32 (32) | 0.366 | 0.350 | 0.725 | 0.733 |
| All categories | package | 32 (32) | 0.495 | 0.393 | 0.808 | 0.756 |
| SCA only | advisory | 8 (8) | 0.627 | 0.771 | 0.706 | 0.813 |
| SCA only | package | 8 (8) | 0.836 | 0.828 | 0.836 | 0.828 |

## Top 10, risk score, seed item: advisory (all categories)

| Places | Item | Grade | Score |
|---|---|---|---|
| 1-3 | grype GHSA-7rjr-3q55-vv33 in demo-shop/services/reports/pom.xml (1f2cc9308a7d) | 0 | 100.0 |
| 1-3 | GT-SCA-006 | 2 | 100.0 |
| 1-3 | GT-SCA-007 | 2 | 100.0 |
| 4 | GT-SCA-001 | 3 | 96.0 |
| 5 | GT-SCA-005 | 1 | 95.0 |
| 6-15 | grype GHSA-r5fr-rjxr-66jc in demo-shop/services/web/package-lock.json (3980a4219e59) | 0 | 75.0 |
| 6-15 | grype GHSA-vfmq-68hx-4jfw in demo-shop/services/shop-api/requirements.txt (3b60a85a9ed0) | 0 | 75.0 |
| 6-15 | grype GHSA-hh26-6xwr-ggv7 in demo-shop/services/reports/pom.xml (436fc94de68d) | 0 | 75.0 |
| 6-15 | GT-SECRET-001 | 3 | 75.0 |
| 6-15 | GT-SECRET-002 | 3 | 75.0 |

## Top 10, CVSS baseline, seed item: advisory (all categories)

| Places | Item | Grade | Score |
|---|---|---|---|
| 1 | GT-SCA-006 | 2 | 100.0 |
| 2-4 | GT-SCA-001 | 3 | 98.0 |
| 2-4 | GT-SCA-005 | 1 | 98.0 |
| 2-4 | GT-SCA-007 | 2 | 98.0 |
| 5-6 | grype GHSA-7rjr-3q55-vv33 in demo-shop/services/reports/pom.xml (1f2cc9308a7d) | 0 | 90.0 |
| 5-6 | trivy AWS-0104 in demo-shop/infra/terraform/network.tf (b7942cbbe3fe) | 0 | 90.0 |
| 7-8 | GT-SCA-004 | 1 | 72.0 |
| 7-8 | GT-SCA-008 | 1 | 72.0 |
| 9-42 | trivy KSV-0121 in demo-shop/infra/k8s/shop-api.yaml (285ff116e6d7) | 0 | 70.0 |
| 9-42 | trivy AWS-0087 in demo-shop/infra/terraform/storage.tf (29a3044abb34) | 0 | 70.0 |

## Top 10, risk score, seed item: package (all categories)

| Places | Item | Grade | Score |
|---|---|---|---|
| 1-2 | GT-SCA-006 | 2 | 100.0 |
| 1-2 | GT-SCA-007 | 2 | 100.0 |
| 3 | GT-SCA-001 | 3 | 96.0 |
| 4 | GT-SCA-005 | 1 | 95.0 |
| 5-12 | GT-SCA-003 | 1 | 75.0 |
| 5-12 | GT-SCA-004 | 1 | 75.0 |
| 5-12 | GT-SCA-008 | 1 | 75.0 |
| 5-12 | GT-SECRET-001 | 3 | 75.0 |
| 5-12 | GT-SECRET-002 | 3 | 75.0 |
| 5-12 | GT-SECRET-003 | 3 | 75.0 |

## Top 10, CVSS baseline, seed item: package (all categories)

| Places | Item | Grade | Score |
|---|---|---|---|
| 1 | GT-SCA-006 | 2 | 100.0 |
| 2-4 | GT-SCA-001 | 3 | 98.0 |
| 2-4 | GT-SCA-005 | 1 | 98.0 |
| 2-4 | GT-SCA-007 | 2 | 98.0 |
| 5 | trivy AWS-0104 in demo-shop/infra/terraform/network.tf (b7942cbbe3fe) | 0 | 90.0 |
| 6-7 | GT-SCA-004 | 1 | 72.0 |
| 6-7 | GT-SCA-008 | 1 | 72.0 |
| 8-37 | trivy KSV-0121 in demo-shop/infra/k8s/shop-api.yaml (285ff116e6d7) | 0 | 70.0 |
| 8-37 | trivy AWS-0087 in demo-shop/infra/terraform/storage.tf (29a3044abb34) | 0 | 70.0 |
| 8-37 | zizmor unpinned-uses in demo-shop/examples/bad-workflows/pwn-request.yml (2b0333c83a06) | 0 | 70.0 |

Not measured (no scan of their category ran, so they are left out of every order): GT-CONTAINER-001, GT-CONTAINER-002, GT-CONTAINER-003, GT-CONTAINER-004, GT-CONTAINER-005.

Inputs by sha256: findings_sha256.gitleaks c859f350147365e24e1f47c9e822daa192faef0315dd9c9e965687bc2530873a, findings_sha256.grype d3f0c1bac5fc95f41c0002d3e4a2e22c9f7d869b493e8788aa9d9e0b2eac29f3, findings_sha256.opengrep 81d2228309f2a30e854017d62e079604f13b6d04c792fb357fc09d85e7bdae12, findings_sha256.trivy 5972a86d17fd2593ade46f19991a838dab2c1db4810db415e5f9f757d1905bae, findings_sha256.zizmor 6b91555e358307011ce2bb6c1459ae510052b628372f03bdc1aad14b7daedd71, ground_truth_sha256 2c3ce1fb1878c123caac2d175f0002c90586bd2f013937579e7e1b43a1947494, risk_model_sha256 4be62e7e8a3ba070689a462fe3ed5e9169c2bca6a488ad36e3157a6f77a36449, snapshot_sha256 026150c2728aefe1da1cf9ad496edc7bce1d36a5df390db43c5d12f4039bf653
