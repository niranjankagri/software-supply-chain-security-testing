# Framework design

How the release pipeline and its checks are built, and why. The measured results are in the
[README](../README.md); every case is listed in [manual-test-cases.md](manual-test-cases.md).

## The system under test

The system under test is a release pipeline. Shipyard, a small WSGI service, is what it ships:

```
app/ ──► docker build ──► image ──┬─► Syft ──► SBOM (CycloneDX, SPDX) ──► Grype ──┐
 (hash-pinned deps,               │                                                ├─► gate ──► push to GHCR ──► attest
  pinned base digest,             └─► Trivy (image) ──────────────────────────────┘     │ blocked:      provenance + SBOM
  non-root, no pip)                                                                      │ nothing is
                                                                                         ▼ pushed       verify (read-only job)
```

| Part | File | What it does |
|---|---|---|
| Service | `app/shipyard/app.py` | Three GET routes on Werkzeug, served by Gunicorn. `/api/version` reports the commit the image was built from |
| Image | `app/Dockerfile` | Base image pinned by digest; `pip install --require-hashes --no-deps`; pip removed from both interpreters; runs as uid 10001 |
| Release pins | `app/requirements.txt` | gunicorn 27.0.1, werkzeug 3.1.9, markupsafe 3.0.4, each with its SHA-256 hashes |
| Vulnerable pins | `app/vulnerable/pins.txt` | gunicorn 21.2.0 (CVE-2024-1135, CVE-2024-6827) and werkzeug 3.0.2 (CVE-2024-34069): test data, excluded from Dependabot |
| Scanners | `scanners/Dockerfile` | Trivy, Syft and Grype pinned by tag and digest, in a file Dependabot updates |
| Policy | `policies/release.toml` | What blocks a release, and the waivers (with end dates) |
| VEX | `policies/vex/assessments.toml`, `shipyard.openvex.json`, `scripts/update_vex.py` | Base-image packages that cannot affect the service, and the OpenVEX statements written from them; applied by the gate |
| CI | `.github/workflows/ci.yml` | Every push and PR, and weekly: lint, types, unit tests, then both images through the real scanners and the gate |
| Admission policy | `policies/admission/require-release-provenance.yaml` | What a protected namespace runs: only images `release.yml` built on main, with signed provenance and SBOM |
| Access and guard | `policies/admission/access.yaml`, `protect-admission-control.yaml` | RBAC for the app team, operators and platform admins; a built-in policy that refuses removing the label, stopping Kyverno or changing the policy to all but platform admins |
| Test cluster | `scripts/admission_cluster.py` | kind, Kyverno (manifest checked by hash), the policy, then RBAC and the guard; ready only when the policy really refuses an image and the guard refuses an operator |
| Release | `.github/workflows/release.yml` | main only: build, gate, push, attest; then a separate read-only job verifies the release |

## The checks

| Layer | Where | Runs |
|---|---|---|
| Unit: adapters, SBOM model, policy, provenance, CLI | `tests/unit/` on `tests/fixtures/` (trimmed real output) | every push and PR |
| Pipeline: real images and scanner output | `tests/pipeline/`, `scripts/scan_images.py` | every push and PR, weekly |
| Gate on both images | `supplychain gate` in `ci.yml` (the vulnerable image must be blocked) | every push and PR, weekly |
| Admission control in a real cluster | `tests/cluster/`, `admission.yml` | every push and PR, weekly; a required check |
| Reproducible build: two builds of one commit compared | `tests/rebuild/`, `reproducible.yml`, `supplychain rebuild` | every push and PR, weekly |
| The published release is that build: pushed byte for byte, rebuilt from source after publishing | `scripts/build_release.sh`, `scripts/publish_release.sh`, `release.yml` (rebuild job), PR rehearsal in `reproducible.yml`, TC-808 | every release; rehearsal on every PR |
| Release verification, positive and negative | `scripts/verify_release.py` in `release.yml` | every release from main |

## Design patterns

| Pattern | Where | Why |
|---|---|---|
| Adapter | `TrivyReport`, `GrypeReport`, `CycloneDxLoader`, `SpdxLoader` | Each tool's JSON becomes `Finding` or `Sbom`; policy and checks never see a tool's layout |
| Factory | `load_report`, `load_sbom` | The format is recognised from the content; an unknown file is refused, never read as "no findings" |
| Strategy | `Rule` objects in the policy | A rule is a small object ("this class, this severity or worse, with a fix"); the policy file combines them |
| Value objects | `Finding`, `Component`, `Attestation`, `TrustedBuilder` | Frozen dataclasses: compared by value, safe to put in sets, easy to build in a test |
| Policy as data | `policies/release.toml` | A security reviewer changes the policy in a diff without reading Python |
| Test data builder | `finding()` in `test_policy.py` | Each test changes only the field it is about |
| Recorded real data | `tests/fixtures/`, `scripts/refresh_fixtures.py` | Unit tests read trimmed real scanner output; a script refreshes it, nothing is written by hand |
| One claim per negative test | `test_provenance.py`, `verify_release.py` | Each negative case changes one thing and expects exactly that thing to be reported |
| Expected-outcome table | `scripts/verify_release.py` | Positive and negative checks in one list; a negative check passes only when verification is refused |

## Decisions

**Two scanners, two databases.** Trivy and Grype use different vulnerability data. The gate merges their findings:
the same advisory counts once, even when one scanner calls it by its CVE id and the other by its GHSA id. The
pipeline checks that each scanner finds the planted advisories on its own (TC-603), so the gate does not depend
on one database being right.

**Each SBOM goes to a scanner that reads it correctly.** Scanning Syft's SBOM with Trivy misses every Debian
advisory in a package whose source package has a different name. Syft writes the source as a purl qualifier
(`upstream=glibc`), and Trivy does not read it. On the release image that is 36 findings instead of 248. So Grype
scans Syft's SBOM, and Trivy scans the image. Trivy's own SBOM gives exactly the image-scan result (TC-606). The gap
is pinned down by a test (TC-607), so a scanner update that changes it is noticed.

**Libraries strict, base image pragmatic.** A HIGH library advisory with a fix blocks the release. The fix is a pin
change. A CRITICAL library advisory blocks even without a fix: waive it with a reason, or replace the library. For
base-image packages, only a CRITICAL with a Debian fix blocks. Most base-image findings have no fix yet, so blocking
on them would block every release for things nobody can change. They stay visible in every report.

**Waivers expire.** A waiver names one advisory in one package, gives a reason and an end date. After that date,
the waiver itself blocks the release. A waiver nothing needs any more is listed for removal.

**Nothing unverified gets published.** The release job runs the SBOM check and the gate before `docker push`, so a
released image has always passed them. It runs on main only. The `main` tag moves last, after the attestations:
whoever pulls it always finds them. The release concurrency group never cancels a run halfway.

**Verify as a consumer, not as the builder.** The verify job has read-only permissions. It checks the signer
workflow, the source ref, the runner type and the commit, not only the repository. `gh attestation verify --repo`
alone accepts an attestation from any workflow of the repository, on any branch. The provenance policy also checks
that the predicate and the signing certificate name the same commit. The certificate comes from Sigstore and
GitHub's OIDC token, so the build cannot write it itself.

**The cluster checks again, with the same rules.** `verify_release.py` proves that a release can be verified; nothing
forces anyone to do it. The admission policy makes the cluster do it for every pod in a protected namespace. A unit
test compares the two, so the cluster cannot end up trusting another signer than the release check (TC-409).

**The policy matches every image, not only ours.** Kyverno skips an image that matches no reference. With our own
package as the pattern, any image from anywhere else would run. The rules cover init containers and `kubectl debug`
containers too, which `images.containers` leaves out.

**The images that must be refused are real.** Changing the policy's expectation until it refuses the release would
be easier, but would not test the policy that is deployed. So each image is published, and differs from a release in
one thing:

| Image | Published by | Only difference |
|---|---|---|
| Unsigned | `admission-fixtures.yml` | no attestation |
| Wrong workflow | `admission-fixtures.yml` on main | the workflow in the certificate |
| Wrong branch | `release.yml` on the branch `admission-fixture/release-from-branch`, its main-only guard removed | the branch in the certificate |
| Wrong repository | Kyverno's public test image | another project's valid provenance |

The branch shows why the guard in `release.yml` is not a security control: anyone who can push a branch can remove it.
The certificate still names the branch, and the cluster reads the certificate.

**A refusal counts only with its reason.** A policy that fails closed also refuses on a timeout or a typo. The tests
read the signer Kyverno found from its message, and the setup waits until the policy has refused an image. Without
that, "the release is admitted" would also pass in a cluster with no policy at all.

**Hash pins and no pip.** `--require-hashes` makes a re-uploaded package with the same version but different bytes
stop the build (TC-610). pip is removed from the runtime image: from the virtual environment, and from the base
image's own interpreter. A mutation check showed that testing `python -m pip` alone only reached the virtual
environment (TC-609).

**The vulnerable image is test data.** Its pins live in `app/vulnerable/pins.txt`, excluded from Dependabot with
`exclude-paths`. An automatic "fix" would quietly turn the negative test into a second release image. Renaming the
file was not enough: Dependabot reads any `.txt` file under `/app`, and its first run opened two pull requests that
upgraded the vulnerable pins.

## What this builds on

- [security-testing-zap](https://github.com/niranjankagri/security-testing-zap): application security testing (DAST)
  of a running app; this repository tests what goes into the artifact and where it was built
- [jenkins-kubernetes-pipeline](https://github.com/niranjankagri/jenkins-kubernetes-pipeline): a pipeline that builds
  and deploys a service; this repository tests the release half: what goes into the image, and proof of where it
  was built
- [rag-chatbot-quality-gate](https://github.com/niranjankagri/rag-chatbot-quality-gate): the gate as configuration
  and planted failures, applied to vulnerabilities instead of answers

## A self-hosted runner for one fixture

The admission policy refuses images built on a self-hosted runner. GitHub writes the runner type into the signed
provenance from its own OIDC token, so no hosted job can fake a self-hosted image: TC-717 needs one real run.

| Step | Who | What |
|---|---|---|
| 1 | Repository owner | Settings > Actions > Runners > New self-hosted runner: copy the registration token (valid one hour) |
| 2 | Owner's machine, Docker running | `python scripts/self_hosted_runner.py` asks for the token (not echoed, not stored) and starts the official runner image, pinned by digest, as an ephemeral runner with the label `shipyard-fixture` |
| 3 | Anyone with write access | `gh workflow run admission-fixture-runner.yml -f runner=self-hosted`, then `-f runner=hosted` |
| 4 | | The runner takes the one job, deregisters itself, the container is removed. Record both digests in `tests/cluster/images.py` |

Why this is safe enough for a public repository: the runner exists for minutes, takes exactly one job, and listens
for a label that only `admission-fixture-runner.yml` uses, a workflow that runs only when started by hand on main. No
pull-request workflow asks for that label. It does use the machine's Docker daemon (to build and push), which is why
it is not left running.
