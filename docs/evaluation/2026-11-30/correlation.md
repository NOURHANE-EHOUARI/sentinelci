# Correlation on demo-shop

Test half: 46 findings (50 places the tools reported), 45 labelled with 26 root causes (52 same-root pairs). Threshold: 0.75 (threshold.json, calibrated on the calibration half). Embedding model: qwen3-embedding:0.6b (sha256:ac6da0dfba84a81fdbfbaf330198c33cd77c4cdfc53e8bc50eb581914a15621d).

| Configuration | Groups | ARI | Alert reduction |
|---|---|---|---|
| dedup | 46 | 0.000 | 8.0% |
| dedup+structural | 29 | 0.795 | 42.0% |
| dedup+embedding | 21 | 0.647 | 58.0% |
| dedup+structural+embedding | 19 | 0.814 | 62.0% |

Without SCA (where one upgrade is stage 2a's own package key): dedup ARI 0.000 (6 same-root pairs), dedup+structural ARI 0.000 (6 same-root pairs), dedup+embedding ARI 0.658 (6 same-root pairs), dedup+structural+embedding ARI 0.658 (6 same-root pairs).

Sensitivity only (the threshold was not chosen here):

| Threshold | ARI | Reduction |
|---|---|---|
| 0.5 | 0.285 | 86.0% |
| 0.55 | 0.468 | 84.0% |
| 0.6 | 0.516 | 80.0% |
| 0.65 | 0.755 | 72.0% |
| 0.7 | 0.780 | 68.0% |
| 0.75 | 0.814 | 62.0% |
| 0.8 | 0.821 | 60.0% |
| 0.85 | 0.836 | 56.0% |
| 0.9 | 0.791 | 50.0% |
| 0.95 | 0.780 | 48.0% |

Whole run, the stages with no parameter to tune: 99 findings (104 places the tools reported), 98 labelled with 53 root causes (148 same-root pairs). The halves split root causes, not findings: the test half holds 46 of these 99 findings and 20 of the 28 SCA ones (a seeded package brings all its advisories), so its alert reduction is not demo-shop's: this one is.

| Configuration | Groups | ARI | Alert reduction |
|---|---|---|---|
| dedup | 99 | 0.000 | 4.8% |
| dedup+structural | 76 | 0.499 | 26.9% |

Without SCA (where one upgrade is stage 2a's own package key): dedup ARI 0.000 (95 same-root pairs), dedup+structural ARI 0.059 (95 same-root pairs).

Inputs: `{"correlator_version": "0.1.1", "findings_sha256": {"gitleaks": "c859f350147365e24e1f47c9e822daa192faef0315dd9c9e965687bc2530873a", "grype": "d3f0c1bac5fc95f41c0002d3e4a2e22c9f7d869b493e8788aa9d9e0b2eac29f3", "opengrep": "81d2228309f2a30e854017d62e079604f13b6d04c792fb357fc09d85e7bdae12", "trivy": "5972a86d17fd2593ade46f19991a838dab2c1db4810db415e5f9f757d1905bae", "zizmor": "6b91555e358307011ce2bb6c1459ae510052b628372f03bdc1aad14b7daedd71"}, "ground_truth_sha256": "2c3ce1fb1878c123caac2d175f0002c90586bd2f013937579e7e1b43a1947494", "root_causes_sha256": "2b8c11b132d13e9ebd880852e3b752ef99afc8cc01dc1218bfe1c06179dc569f", "split_sha256": "52aaa2316dcc3e70543ecaa54525eef95f7c818b0a1d4c0c8fd2f658bb209107", "threshold_sha256": "4a3b432bb3d88c1b3abfe3c10f7fdfd43267af609b71cd37f50686f37ea66595"}`
