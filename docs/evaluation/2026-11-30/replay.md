# Replay identity (B8)

**10 of 10 decisions replay identically (100.0%).** SPEC section 3 asks for 100%. Each decision was recorded with `sentinel evaluate --store` and replayed with this checkout's engine (`sentinel replay --all`).

Same checkout, same tools: this shows that the store holds every input and that the engine is deterministic here. A decision recorded with another engine, OPA or policy version is the nightly job's to replay (`replay-nightly.yml`), or `--record-to` and `--replay-from`'s.

| Decision | Verdict | Replay |
|---|---|---|
| demo-shop (make eval, local) | BLOCK | identical |
| pr-secret-already-on-base | PASS | identical |
| pr-secret-copied-to-new-file | BLOCK | identical |
| release-clean | PASS | identical |
| release-clean-with-service-context | PASS | identical |
| release-scanner-timeout | BLOCK | identical |
| release-secret | BLOCK | identical |
| release-waived-secret | PASS | identical |
| release-waiver-without-owner | BLOCK | identical |
| release-without-tool-status | BLOCK | identical |

`sentinel replay --all`: 10 identical, 0 skipped, 0 differ, 0 cannot replay.
demo-shop (make eval, local) findings by sha256: gitleaks c859f350147365e24e1f47c9e822daa192faef0315dd9c9e965687bc2530873a, grype d3f0c1bac5fc95f41c0002d3e4a2e22c9f7d869b493e8788aa9d9e0b2eac29f3, opengrep 81d2228309f2a30e854017d62e079604f13b6d04c792fb357fc09d85e7bdae12, trivy 5972a86d17fd2593ade46f19991a838dab2c1db4810db415e5f9f757d1905bae, zizmor 6b91555e358307011ce2bb6c1459ae510052b628372f03bdc1aad14b7daedd71
