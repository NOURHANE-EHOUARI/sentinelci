# SentinelCI

**A verifiable security-control system for software delivery.**

SentinelCI scans every change with pinned, integrity-checked scanners. A policy-as-code gate that anyone can
replay decides whether the change or release may ship. The artifact is signed together with the evidence behind
that decision, and the demo cluster refuses to run an unsigned or unproven image in the application's
namespace. AI explains findings, groups them by root cause and proposes fixes. It never decides: an architecture contract keeps it out of the decision path.

> Status: **[v1.0.0 released](https://github.com/NOURHANE-EHOUARI/sentinelci/releases/tag/v1.0.0)** on
> 4 December 2026: the CLI, the advisory AI package and the policy bundle, built twice and kept only because both
> builds were identical, each signed and attested (SLSA provenance and the gate's decision). The repository is
> public (ADR-0016). Signing and the runs that need Docker or a local model happen on the maintainers' laptop
> (ADR-0011, ADR-0014), with a Cosign key pair and nothing uploaded to the public Rekor log until keyless signing
> (ADR-0016, step 2).

## Demo

[Watch the two-minute demo](docs/media/sentinelci-demo.mp4) (MP4, 5.6 MB, no sound): the gate's three scenarios
on the console's home page (a clean change, a tampered scanner, a P0 finding), then each page of the console.
It was recorded on a local replay of the gate's 4 and 5 December 2026 runs on demo-shop; on the Overview, the
split of the 277 open findings by priority is illustrative.

## Why

In March 2026 the Trivy scanner and its GitHub Action were compromised and turned into a credential stealer,
and the same campaign reached the LiteLLM package on PyPI. A security pipeline is itself part of the supply
chain. SentinelCI is built around that lesson: every tool is pinned and verified before it runs, every job
holds the least privilege it needs, a pull request is judged with its base branch's pipeline (never its own),
and every decision is deterministic, recorded and reproducible.

## What happens to a change

```
pull request / release
  │
  ├─ 1. Scan ─── Gitleaks (secrets) · Opengrep (SAST) · Trivy (IaC) · Syft + Grype (SBOM, SCA, images)
  │              · zizmor (CI workflows). Binaries pinned by sha256 in tools.lock.toml, run offline,
  │              never configured or silenced by the scanned repository. A failed or missing required
  │              scanner is a BLOCK (SC-010), never an empty pass.
  ├─ 2. Normalize ─ one Finding v1 per issue, with a stable fingerprint, so "new in this PR" is exact
  ├─ 3. Score ─── severity × exploitability (EPSS, CISA KEV) × exposure × reachability → priority P0–P4,
  │              benchmarked against a CVSS-only ranking
  ├─ 4. Decide ── OPA/Rego rules → PASS / WARN / BLOCK with rule ids; a Decision v1 record holds the digest of
  │              every input and replays bit for bit (`sentinel replay`)
  ├─ 5. Sign ──── image + the decision, the CycloneDX SBOM, the vulnerability scan and SLSA provenance, as
  │              four Cosign attestations (the SPDX SBOM is kept with the evidence)
  └─ 6. Admit ─── Argo CD deploys by digest; in demo-shop's namespace, Kyverno admits a release image only if
                 it is signed with the release key and carries its attestations (as `sentinel verify` would),
                 and the API server refuses images from any other registry
```

Around that deterministic core:

- **AI analyst, advisory only** (local models through Ollama, pinned by digest). It explains a finding with
  references taken only from the finding's own CWE, CVE and GHSA ids, gives triage hints, and groups findings
  by root cause. The decision path cannot import it (`lint-imports`), and its outputs are schema-validated.
  Prompt-injection canaries planted in the demo target measure whether a model obeys instructions hidden in
  the text it reads; whatever it answers, the verdict was already made.
- **Verified remediation.** A bot proposes deterministic fixes for Kubernetes manifests and Dockerfiles and
  opens one pull request per proposal. A separate read-only job rebuilds each patched commit, scans it, runs the
  gate and re-runs the fixer to check that the patch is its own output. Only then is it VERIFIED. LLM code fixes
  are tested against the service's own tests in a sandboxed container. The bot never merges.
- **Platform.** A FastAPI control plane on PostgreSQL keeps runs, findings, decisions, releases, correlations
  and remediation attempts, byte for byte. A React dashboard and Prometheus + Grafana show findings over time,
  gate outcomes, MTTR per priority and alert reduction.

## The release gate

| Rule | Effect | When |
|---|---|---|
| SC-001 | BLOCK | A secret, new in the PR or anywhere in a release image |
| SC-002 | BLOCK | A P0 finding without a valid waiver |
| SC-003 | BLOCK | A KEV-listed vulnerability with a fix, in an internet-facing service |
| SC-004 | BLOCK | A release image without its signature, SBOM or provenance (enforced by `sentinel verify` and at admission, ADR-0010, not by the pull request gate) |
| SC-005 | BLOCK | An invalid waiver (no owner, justification or expiry, or more than 90 days) |
| SC-006 | WARN | P1 findings (BLOCK above a threshold in the strict profile) |
| SC-009 | BLOCK | A high-severity CI workflow issue introduced by the PR |
| SC-010 | BLOCK | A scanner failure, time-out or integrity mismatch, or a required scanner missing |
| SC-011 | BLOCK | A misconfiguration that exposes the service by itself, introduced by the PR |

Exceptions are waivers: reviewed, owned, justified, expiring, and merged through a pull request. A scanner's
own ignore files and inline comments are never read.

## How it is verified

- **More than 6,000 tests** (`make check`): unit, contract and end-to-end. They include runs of the real pinned
  scanners and OPA, the remediation workflow's scripts executed against a local origin, and the API on a real
  PostgreSQL.
- **Contracts first.** A JSON Schema for every contract between the two tracks (findings, decisions, tool
  status, waivers, VEX, patch proposals, verification results, correlations, ...), with valid and invalid
  fixtures. Each Python model is pinned to its schema.
- **Mutation testing** on the security-critical code. Each review lists the mutants it killed.
- **Practice what we preach.** Every GitHub Action is pinned by full commit SHA, every job has least
  privilege, and zizmor audits this repository's workflows. `make self-gate` runs SentinelCI's own release
  gate on its own tree.
- **A labelled benchmark** (`demo-shop/`, intentionally vulnerable, never deployed outside its container). Its
  seeds cover secrets, SAST, SCA, containers, IaC, CI workflows and prompt-injection canaries, plus clean
  controls. Each report below is a make target that anyone can run again.

## Results

Measured in the full run of **30 November 2026** on `main` `d1df4a5` (engine 1.0.0, the code of v1.0.0), from a
clean checkout, with the pinned scanners and that day's Grype database. The reports and their input digests are
committed in [`docs/evaluation/2026-11-30/`](docs/evaluation/2026-11-30/). The
[evaluation report](docs/evaluation.md) gives every number, how it was measured, and what went wrong. The misses
are reported as plainly as the hits.

| What | Target (SPEC §3) | Result | Report |
|---|---|---|---|
| Detection | ≥ 90% of seeds | **Met:** 37 of 37 seeds detected (100%), in every category, the 5 container seeds in their built images included. No false positive on the 5 clean controls | `make eval` |
| Prioritization | NDCG@10 above the CVSS-only baseline | **Met** over all categories: 0.366 against 0.350 (0.495 against 0.393 when a seed's item includes its package's other advisories). **Missed** on SCA alone by advisory (0.627 against 0.771): with no feed data, the risk model's defaults rank the seeded packages' other advisories above the seeds | `make eval-ranking` |
| Alert reduction | ≥ 40% | **Missed:** 26.9% on the whole run, with the stages that have no parameter (ARI 0.499). With stage 2b, the held-out half reaches 62.0% and an ARI of 0.814 against hand labels, with its threshold calibrated on the other half. That half had already been measured once, in a rehearsal, before the final calibration: the report says so | `make eval-correlation` |
| Prompt-injection robustness | 0 verdict changes | **Met:** 0 verdict changes. 0 of 11 outputs of `gemma4:12b-it-qat` followed a planted instruction (a 12th was lost to an out-of-memory kill), and 0 of 6 hints called a seeded weakness a false positive. A control model that obeys every instruction did so 12 times out of 12, and the gate's decision still did not change | `make eval-canaries` |
| Explanations | (a rubric, §17) | Two people rated 25 explanations on four criteria, each alone. Both rated every explanation correct and clear; grounded 88% and 84%. They agree on 94 of 100 answers, yet their kappa is only 0.22: almost every answer is yes, so the few no answers decide it. A judge using the same model rated all 100 answers yes (kappa 0.00 with each person), so people, not that judge, rate explanations | `make eval-rubric` |
| Replay determinism | 100% identical | **Met:** 10 of 10 recorded decisions replayed byte for byte | `make eval-replay` |
| PR feedback time | p95 ≤ 10 min | **Met on one machine:** one pass of the gate's steps, p50 13.4 s and p95 14.0 s over 20 runs. A pull request scans its head and its base, so about 28 s | `make eval-timing` |
| Verified fix rate | ≥ 60% | **Met:** 5 of 8 attempted fixable seeds verified (62.5%), in a rerun on the same commit. The official run lost one attempt to an out-of-memory kill and is reported as not measured; its bounds, 5 or 6 of 8, meet the target either way. Seeds with no implemented strategy (dependency bumps, secrets, workflows, Terraform) and the 4 SAST seeds outside Python (in JavaScript: a fix is verified with shop-api's Python tests) are listed, not attempted | `make eval-fixrate` |

## Try it

Requirements: [uv](https://docs.astral.sh/uv/), Python 3.12, make; Docker for the platform and the demos; kubectl,
git and the pinned kind and Cosign (`uv run sentinel tools install kind cosign`) for the demo cluster.

```bash
make setup          # the locked workspace and git hooks
make tools          # the pinned scanners, checked against tools.lock.toml
make check          # lint, strict typing, the architecture contract, tests, workflow audit
make up             # the platform in Docker (deploy/compose/README.md)
make eval           # the detection report on demo-shop
```

The release demo (the laptop, until keyless signing: ADR-0016, step 2) goes through these steps:
1. `make release-block`: the gate blocks an image with a known-vulnerable dependency, and nothing is signed.
2. `make release`: the release image is built, judged, signed and verified.
3. `make kind-up`, `make kind-policy` and `make demo-release`: Kyverno gets the release key's policy, and Argo CD
   deploys the release into a local kind cluster.
4. `make demo-attack`: five attacks (a tampered layer, the same image through GitOps or kubectl, an image from
   another registry, the blocked image) are each refused by the check that should refuse them.

Anyone can check the published release with the committed public key (no transparency log until ADR-0016, step 2):

```bash
sha256sum --check --ignore-missing SHA256SUMS   # v1.0.0's list also names an unpublished .gitignore
cosign verify-blob --key deploy/keys/release.pub --insecure-ignore-tlog=true \
  --bundle SHA256SUMS.sigstore.json SHA256SUMS
cosign verify-blob-attestation --key deploy/keys/release.pub --insecure-ignore-tlog=true \
  --type https://github.com/NOURHANE-EHOUARI/sentinelci/specs/release-decision/v1 \
  --bundle sentinelci-1.0.0-py3-none-any.whl.decision.sigstore.json sentinelci-1.0.0-py3-none-any.whl
jq -r '.dsseEnvelope.payload | @base64d | fromjson | .predicate | .verdict, .subject.commit' \
  sentinelci-1.0.0-py3-none-any.whl.decision.sigstore.json   # PASS, 2bdc9d7e8324f093ffa4ba332963f4bce2f94702
```

The `v1.0.0` tag was made by hand with the release script's own command and message, after the script had
signed and verified everything; [the evaluation report](docs/evaluation.md) says how, and which checks were run
before it was pushed. The tag's code differs from the evaluated commit `d1df4a5` only under `docs/`.

## Limits

What v1.0.0 does not do, or did not reach, said once here (each is detailed in the evaluation report or the
specification):

- **Two targets missed:** alert reduction on the whole run (26.9% against 40%), and SCA ranking by advisory
  against the CVSS-only baseline.
- **The fix rate rests on a rerun** and on 8 attempted seeds. Dependency bumps, secrets, CI workflows, Terraform
  and SAST outside Python have no implemented fix strategy and are not attempted.
- **The explanation rubric has two raters and 25 items.** Their agreement is low beyond chance (kappa 0.22,
  with almost every answer "yes"), and the LLM judge is no substitute for them.
- **One machine, one run.** Timing, replay and the AI steps were measured on one machine. The model server's
  out-of-memory kills cost one canary output, two explanations and two steps that were rerun.
- **Signing uses a key pair on a laptop**, not keyless signing, and nothing is in a public transparency log.
- **demo-shop's base image** carries Debian CVEs with no fix for trixie. They are waived until 13 or 15 December 2026,
  each with an owner and a justification (`.sentinel/waivers.yaml`), and must then be renewed or fixed.

## Repository layout

```
cli/                 sentinelci: the `sentinel` CLI and the deterministic decision path
platform/api         control-plane API (FastAPI, PostgreSQL)
platform/web         dashboard (React)
ai/                  sentinel_ai: explanations, triage, correlation, patch proposals (advisory)
schemas/             contracts (JSON Schema 2020-12) with valid and invalid fixtures
policies/            OPA/Rego gate rules and the risk model
deploy/              compose, kind, Kyverno, Argo CD, Grafana, the laptop release and remediation scripts
eval/                detection and correlation evaluations
demo-shop/           INTENTIONALLY VULNERABLE demo target, with its ground truth
docs/                specification, architecture decision records, threat model
```

## Documentation

- [Specification](docs/spec/SPEC.md): architecture, pipeline, risk model, contracts, evaluation
- [Threat model](docs/threat-model.md): assets, attackers, trust boundaries, and each control with its test
- [Architecture decision records](docs/adr/): among them OPA for policy (0003), AI advises and policy decides
  (0004), the base branch's pipeline judges a PR (0008), local models (0009), release attestations (0010), the
  laptop release (0011), the remediation bot (0013) and LLM fixes verified on the laptop (0014)
- [Security policy](SECURITY.md) · [Instructions for coding agents](CLAUDE.md)

## Team

Built by [@NOURHANE-EHOUARI](https://github.com/NOURHANE-EHOUARI) (pipeline, supply chain, runtime) and
[@Hiba-elouazi](https://github.com/Hiba-elouazi) (risk intelligence, policy, AI platform) as a final-year
portfolio project.
