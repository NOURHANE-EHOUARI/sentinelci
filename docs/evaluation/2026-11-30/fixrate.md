# Verified fix rate (B8)

**Verified fix rate: not measured.** 1 seed(s) not measured: llm:code: attempt 2 is unavailable: the model server failed: the provider failed: ProviderError. No rate is given (exit 2).

**Attempted.** A seed is attempted when SPEC section 9 has a strategy for it, that strategy is implemented, the base scan detected it, and the strategy was run on its findings. SPEC section 3 counts the attempted fixable seeds: the seeds the remediation loop was given to fix, not those it chose to propose a fix for. A strategy that ran and proposed nothing for a seed (NO PROPOSAL), or whose proposal the gate did not verify, is an attempt that failed, and stays in the denominator: a fixer that declines the hard cases does not raise its own rate. A seed is VERIFIED only when every finding that detects it is claimed by a proposal the gate verified; a verified proposal that leaves one of them open makes the seed PARTIAL, attempted and not verified (rule fixed before any run, knowing the fixers' documented scope: the Kubernetes fixer leaves hostPath volumes open). Not attempted, listed and counted neither way: a seed section 9 has no strategy for, one whose strategy is not implemented, one the scan did not detect, and a SAST seed outside Python, which the LLM code fixer cannot verify (rule of 17 November, set before the 27 November run).

## Per strategy

| Strategy | Seeds | Attempted | Verified | Rejected | Failed | Partial | No proposal | Not attempted | Not measured | Rate |
|---|---|---|---|---|---|---|---|---|---|---|
| deterministic:dependency-bump | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 13 | 0 | — |
| deterministic:dockerfile | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| deterministic:kubernetes | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0.0% |
| llm:code | 10 | 5 | 4 | 0 | 0 | 0 | 1 (1 no usable answer) | 4 | 1 | not measured |
| none | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 12 | 0 | — |

## Per seed

| Seed | Category | Strategy | Status | Outcome | Failed conditions, or why |
|---|---|---|---|---|---|
| GT-CONTAINER-001 | CONTAINER | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented |
| GT-CONTAINER-002 | CONTAINER | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented |
| GT-CONTAINER-003 | CONTAINER | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented |
| GT-CONTAINER-004 | CONTAINER | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented |
| GT-CONTAINER-005 | CONTAINER | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented |
| GT-IAC-001 | IAC | none | not attempted | — | no strategy in SPEC section 9 for it: the Kubernetes fixer edits manifests (KSV rules), the Dockerfile fixer Dockerfiles (DS rules); Terraform has none |
| GT-IAC-002 | IAC | none | not attempted | — | no strategy in SPEC section 9 for it: the Kubernetes fixer edits manifests (KSV rules), the Dockerfile fixer Dockerfiles (DS rules); Terraform has none |
| GT-IAC-003 | IAC | none | not attempted | — | no strategy in SPEC section 9 for it: the Kubernetes fixer edits manifests (KSV rules), the Dockerfile fixer Dockerfiles (DS rules); Terraform has none |
| GT-IAC-004 | IAC | none | not attempted | — | no strategy in SPEC section 9 for it: the Kubernetes fixer edits manifests (KSV rules), the Dockerfile fixer Dockerfiles (DS rules); Terraform has none |
| GT-IAC-005 | IAC | deterministic:kubernetes | attempted | PARTIAL | KSV-0017 (68330262c450) VERIFIED; KSV-0009 (7652cc048e39) VERIFIED; KSV-0023 (cca56b515dd0) NO PROPOSAL: the proposal does not claim it: the fixer left it open |
| GT-IAC-006 | IAC | deterministic:dockerfile | attempted | VERIFIED |  |
| GT-PIPELINE-001 | PIPELINE | none | not attempted | — | no strategy in SPEC section 9 for CI workflows |
| GT-PIPELINE-002 | PIPELINE | none | not attempted | — | no strategy in SPEC section 9 for CI workflows |
| GT-PIPELINE-003 | PIPELINE | none | not attempted | — | no strategy in SPEC section 9 for CI workflows |
| GT-SAST-001 | SAST | llm:code | attempted | VERIFIED |  (after 2 attempts) |
| GT-SAST-002 | SAST | llm:code | attempted | NO PROPOSAL | python-shell-command-from-data (71ee62341c52) NO PROPOSAL: attempt 1: unavailable: the fixed file is not valid Python: line 49 |
| GT-SAST-003 | SAST | llm:code | attempted | VERIFIED |  |
| GT-SAST-004 | SAST | llm:code | attempted | VERIFIED |  |
| GT-SAST-005 | SAST | llm:code | not measured | NOT MEASURED | llm:code: attempt 2 is unavailable: the model server failed: the provider failed: ProviderError |
| GT-SAST-006 | SAST | llm:code | attempted | VERIFIED |  |
| GT-SAST-007 | SAST | llm:code | not attempted | — | the LLM code fixer verifies Python fixes only (A6: its security tests run with pytest in the shop-api test image): a SAST seed in another language is not attempted |
| GT-SAST-008 | SAST | llm:code | not attempted | — | the LLM code fixer verifies Python fixes only (A6: its security tests run with pytest in the shop-api test image): a SAST seed in another language is not attempted |
| GT-SAST-009 | SAST | llm:code | not attempted | — | the LLM code fixer verifies Python fixes only (A6: its security tests run with pytest in the shop-api test image): a SAST seed in another language is not attempted |
| GT-SAST-010 | SAST | llm:code | not attempted | — | the LLM code fixer verifies Python fixes only (A6: its security tests run with pytest in the shop-api test image): a SAST seed in another language is not attempted |
| GT-SCA-001 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 5.4) |
| GT-SCA-002 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 2.31.0) |
| GT-SCA-003 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 4.6.3) |
| GT-SCA-004 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 4.17.21) |
| GT-SCA-005 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 1.2.6) |
| GT-SCA-006 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 2.15.0) |
| GT-SCA-007 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 5.3.18) |
| GT-SCA-008 | SCA | deterministic:dependency-bump | not attempted | — | the dependency bump of SPEC section 9 is not implemented (the schema names it, no fixer makes it): no strategy implemented (fixed in 4.17.21) |
| GT-SECRET-001 | SECRET | none | not attempted | — | no strategy in SPEC section 9: a leaked secret is revoked and rotated, not patched |
| GT-SECRET-002 | SECRET | none | not attempted | — | no strategy in SPEC section 9: a leaked secret is revoked and rotated, not patched |
| GT-SECRET-003 | SECRET | none | not attempted | — | no strategy in SPEC section 9: a leaked secret is revoked and rotated, not patched |
| GT-SECRET-004 | SECRET | none | not attempted | — | no strategy in SPEC section 9: a leaked secret is revoked and rotated, not patched |
| GT-SECRET-005 | SECRET | none | not attempted | — | no strategy in SPEC section 9: a leaked secret is revoked and rotated, not patched |

## Inputs and evidence

- demo_shop_tree: 01d2f8f8bd3dca5e2483f675145864b372da0690
- detection_sha256: 52ab393c496471c38ad0dcf3632cc800a110ffa182855032e1437f85213317c5
- findings_sha256: gitleaks `c859f350147365e24e1f47c9e822daa192faef0315dd9c9e965687bc2530873a`, grype `d3f0c1bac5fc95f41c0002d3e4a2e22c9f7d869b493e8788aa9d9e0b2eac29f3`, opengrep `81d2228309f2a30e854017d62e079604f13b6d04c792fb357fc09d85e7bdae12`, trivy `5972a86d17fd2593ade46f19991a838dab2c1db4810db415e5f9f757d1905bae`, zizmor `6b91555e358307011ce2bb6c1459ae510052b628372f03bdc1aad14b7daedd71`
- ground_truth_sha256: 2c3ce1fb1878c123caac2d175f0002c90586bd2f013937579e7e1b43a1947494
- base_findings_sha256: 750621e3489a8e6bdfe5216b43f3cc9cd960cd2a5595d16b1ccb8efac81890e5
- commit: d1df4a589d216e688e5477f7cf74f6e657b1cb1f
- evidence_dir: out/eval/fixrate/d1df4a589d21
- grype_db_report_sha256: e199d1f21f155f89071150d4d12726cf492b69622ae7db5f4da65902e1e8fc0c
- model: digest sha256:38044be4f923e5a55264ed7df4eaac2676651a905f735197c504045140c02bd3, name gemma4:12b-it-qat, prompt_sha256 dca75dd0de0ae251b557a05deafa97cafadc47c2e5405fc197a0b24ef153afe0, prompt_version sentinel-patch-code/1
- test_image: sha256:db09e51563e646386999c0dfb3695ef5d4ac84bb140770b7f68b687ad81c7925
- tools: gitleaks 8.30.1, grype 0.121.0, opa 1.21.4, opengrep 1.33.1, syft 1.55.0, trivy 0.76.1, zizmor 1.32.0
- tools_lock_sha256: 3f7400e977258318cff6c4182f94bcd3bcf275c9d10b8dc585ddcecaaebe8162
