# Software supply-chain security testing

[![CI](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/ci.yml/badge.svg)](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/ci.yml)
[![Admission control](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/admission.yml/badge.svg)](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/admission.yml)
[![Release](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/release.yml/badge.svg)](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/workflows/release.yml)

Tests a container release pipeline with the questions an auditor or an attacker would ask. Does it know what is
inside the image? Does it refuse an image with known vulnerabilities? Can anyone prove where a published image was
built?

The service being released is Shipyard, a small WSGI app on Werkzeug and Gunicorn. It is built twice: with fixed,
hash-pinned dependencies (the release), and with old pins that carry known HIGH advisories (the vulnerable image).
The pipeline must block the second image and publish the first. The published image must then verify as a consumer
would check it, and tampered or foreign artifacts must be refused. A Kubernetes cluster applies the same rules: it
runs the published image and refuses everything else.

| Question | How it is tested | Cases |
|---|---|---|
| What is in the image? | Syft writes CycloneDX 1.7 and SPDX 2.3 SBOMs. Both are checked against the official schemas, for the minimum elements, against the hash-pinned requirements, and against each other | TC-101 to TC-110, TC-604, TC-605 |
| Does a vulnerable image get through? | Trivy scans the image and Grype scans the SBOM. A policy file decides what blocks a release, and waivers expire. The vulnerable image must be blocked for exactly the planted advisories; the release image must pass | TC-201 to TC-309, TC-601 to TC-603 |
| Can the scanners be trusted? | Each scanner must find the planted advisories on its own. Scanning an SBOM must find what scanning the image finds | TC-603, TC-606, TC-607 |
| Is the image hardened? | Non-root, no pip in either interpreter, and a package whose bytes do not match its hash stops the build | TC-608 to TC-610 |
| Where was it built? | The release workflow attests SLSA build provenance and the SBOM with GitHub artifact attestations (Sigstore). A separate read-only job verifies them. A tampered archive, another workflow, another repository, an image never built here and another commit must all be refused | TC-401 to TC-408, TC-611 to TC-620 |
| Does the cluster refuse what was not built here? | A Kyverno `ImageValidatingPolicy` in a kind cluster verifies the signed provenance and SBOM of every container before a pod is created. Real images without a signature, or signed by another repository, workflow or branch, must be refused. Only platform admins may switch the policy off | TC-409 to TC-412, TC-701 to TC-716 |
| Which findings do not apply? | An OpenVEX document marks base-image findings as not affected, by package, with a justification. The gate applies it; each claim is checked against the released image | TC-310 to TC-317, TC-621 to TC-623 |
| Can anyone rebuild it? | The Dockerfile is built twice from one commit on two runners and compared byte for byte; any difference is named by layer, file and attribute | TC-801 to TC-811 |

Every case is listed in [docs/manual-test-cases.md](docs/manual-test-cases.md), with the steps to repeat it by hand.

## Results

From the first runs on main (14 Dec 2026): CI run
[49258749054](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/runs/49258749054)
and release run
[49258749143](https://github.com/niranjankagri/software-supply-chain-security-testing/actions/runs/49258749143).

| | Result |
|---|---|
| Unit tests (recorded real scanner output, no Docker) | 70 passed, 98% branch coverage, in about 20 s |
| Pipeline tests (real images, real scanners) | 13 passed; the whole job takes about 3 minutes |
| Vulnerable image | **Blocked** by CVE-2024-34069 (Werkzeug 3.0.2), CVE-2024-1135 and CVE-2024-6827 (gunicorn 21.2.0), found by both scanners |
| Release image | **Passed**; 257 base-image findings reported, none blocking (no CRITICAL with a Debian fix) |
| SBOMs | 92 components in each format, the same Python and Debian packages, exactly the 3 pinned Python packages |
| Release verification | 10 of 10: 5 verified as expected, 5 refused as expected |

![CI job summary: the vulnerable image is blocked for three advisories, the release image passes](docs/images/ci-gate-summary.png)

![Release job summary: provenance, SBOM attestation and policy verified; tampered and foreign artifacts refused](docs/images/release-verification-summary.png)

### A finding: Trivy misses advisories when it reads Syft's SBOM

Trivy finds 248 vulnerabilities when it scans the release image. Scanning Syft's SBOM of the same image, it finds
36. Every missed finding is in a Debian package whose source package has another name: `libc6` comes from `glibc`,
`libssl3t64` from `openssl`. Syft records the source package as a purl qualifier
(`pkg:deb/debian/libc6@2.41-12+deb13u5?...&upstream=glibc`). Trivy matches Debian advisories by source package and
does not read that qualifier. Trivy scanning its own SBOM gives exactly the image result.

So the pipeline gives each SBOM to a scanner that reads it correctly: Grype scans Syft's SBOM, and Trivy scans the
image. TC-607 pins the gap down, so a scanner update that changes it is noticed.

### A second finding: Dependabot "fixed" the test image

The vulnerable image's pins were renamed to `app/vulnerable/pins.txt` on the assumption that Dependabot only reads
requirement-style file names. Its first run opened two pull requests upgrading exactly those pins, which would have
turned the negative test into a second release image. The file is now excluded with `exclude-paths` in
`.github/dependabot.yml`.

## Verify the published image yourself

The image is public. With the GitHub CLI:

```
gh attestation verify oci://ghcr.io/niranjankagri/software-supply-chain-security-testing:main \
  --repo niranjankagri/software-supply-chain-security-testing \
  --signer-workflow niranjankagri/software-supply-chain-security-testing/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners

gh attestation verify oci://ghcr.io/niranjankagri/software-supply-chain-security-testing:main \
  --repo niranjankagri/software-supply-chain-security-testing --predicate-type https://cyclonedx.org/bom --format json
```

The first command checks where and how the image was built; the second returns the attested SBOM. `--repo` alone is
not enough: it accepts an attestation from any workflow of the repository, on any branch.

## Admission control: the cluster verifies too

[`policies/admission/require-release-provenance.yaml`](policies/admission/require-release-provenance.yaml) protects
every namespace with the label `supply-chain.shipyard/enforce: "true"`. What the tests deploy, and what the cluster
answers:

| Deployed | Answer |
|---|---|
| The release, by tag | **Runs**; the tag is replaced by the verified digest |
| An unsigned image, even from this repository's own package | Refused: no matching attestations |
| An image attested by another repository | Refused: signed by `kyverno/test-images/.../cosign.yml@refs/heads/main` |
| An image attested by another workflow of this repository | Refused: signed by `admission-fixtures.yml@refs/heads/main` |
| An image `release.yml` built on another branch | Refused: signed by `release.yml@refs/heads/admission-fixture/...` |
| The release with one unsigned sidecar, init container or `kubectl debug` container | Refused |
| A Deployment or CronJob with an unsigned image | Refused when it is created, not when its pods start |
| The release while Kyverno is down | Refused: the policy fails closed |
| The app team removes the namespace label, scales Kyverno to zero or deletes the policy | Forbidden by RBAC |
| An operator with the rights to do the same | Refused by a built-in guard policy; only platform admins may |

```
python scripts/admission_cluster.py up                       # kind + Kyverno + the policy, about 2 minutes
ADMISSION_KUBECONFIG=.kube/admission pytest -m cluster -v    # 37 tests, about 5 minutes
python scripts/admission_cluster.py down
```

### A third finding: a clean shutdown opens the cluster

`failurePolicy: Fail` refuses every pod when Kyverno crashes or cannot be scheduled. Scaled to zero or uninstalled,
Kyverno deletes its webhooks on the way out, and then the cluster admits everything. So whoever may scale that one
deployment can switch the policy off. TC-713 pins this down, so a Kyverno release that changes it is noticed.

So the policy has a guard. [`access.yaml`](policies/admission/access.yaml) gives the app team a Role in its own
namespace only: the label, Kyverno and the policy are out of its reach (TC-714). Operators need wider rights, so
[`protect-admission-control.yaml`](policies/admission/protect-admission-control.yaml), a built-in
`ValidatingAdmissionPolicy` that keeps working while Kyverno is stopped, refuses the seven ways to switch the policy
off for everybody outside `shipyard:platform-admins`, even when RBAC allows them (TC-715). Every case first checks
that RBAC says yes, so it is the guard that refuses. Scaling Kyverno to 2 or adding a label still works, and the
platform admins can still break glass (TC-716).

## VEX: which findings do not affect the image, and why

The release image carries about 270 base-image findings, almost all without a Debian fix. Most of them cannot be
reached at all: they are in packages that ship no code, or only programs that Shipyard never starts.
[`policies/vex/assessments.toml`](policies/vex/assessments.toml) says that once per package, and
`scripts/update_vex.py` writes one OpenVEX statement per reported vulnerability in those packages to
[`policies/vex/shipyard.openvex.json`](policies/vex/shipyard.openvex.json). The gate applies it (`--vex`): such a
finding is listed under "Not affected (VEX)" with its justification, instead of in the counts. On the first run: 51
findings in ten packages.

A VEX file is only as good as its claims, so each one is tested against the released image (TC-621): a "no-code"
package must install no executable, a "programs-only" package no shared library another program could load. TC-316
reads Shipyard's code for any way to start a process, and TC-622 lists the processes of the running container: only
gunicorn. Only `not_affected` takes a finding out; `affected`, `fixed` and `under_investigation` change nothing, and
the vulnerable image is still blocked by exactly the planted advisories with the VEX file applied (TC-623).

## Reproducible build: the same commit, the same image

[`reproducible.yml`](.github/workflows/reproducible.yml) builds `app/Dockerfile` on two runners from the same commit:
pinned BuildKit, `SOURCE_DATE_EPOCH` = the commit's time, no cache, every file timestamp in the layers rewritten to that
time. `supplychain rebuild` compares the two OCI layouts and, when the digests differ, names each difference: layer,
file and attribute (content, timestamp, owner, mode) or config field.

The release is that build. [`scripts/build_release.sh`](scripts/build_release.sh) is the only place the build
settings live; `release.yml` runs it, scans the result, and pushes the OCI layout byte for byte
([`scripts/publish_release.sh`](scripts/publish_release.sh), `skopeo --preserve-digests`, which fails rather than
re-encode). Then its `rebuild` job builds the same commit again on a fresh runner and must get the digest GHCR
serves. On every pull request `reproducible.yml` rehearses the load, push and tag commands against a local registry,
so a change to publishing is tested before the release depends on it (TC-808 checks that the workflows keep it so).

To check a release yourself: check out its commit (`org.opencontainers.image.revision` in the image), run
`scripts/build_release.sh out` with Docker, and compare the printed digest with the one you pulled.

### A fourth finding: every .pyc file differed

The first run was DIFFERENT, and the comparison listed every `.pyc` file in the virtual environment, by content.
pip compiles them at install time, and a `.pyc` header holds the modification time of its source. The rewritten
timestamps hide that in the file's metadata, not inside the bytes. Fixed with `pip install --no-compile`, then
`compileall --invalidation-mode unchecked-hash`: a `.pyc` that depends only on its source.

A second date was waiting where a same-day comparison cannot see it: `useradd` writes the day of the build into
`/etc/shadow`. TC-811 reads the file and requires the field to be empty; the Dockerfile empties it (the account has no
password). Since then both builds give the same digest.

## Run it

```
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"     # bin/ instead of Scripts/ on Linux and macOS
pytest                                                            # unit tests; pipeline tests are skipped
python scripts/scan_images.py                                     # build both images, write reports/ (Docker)
REPORTS_DIR=reports pytest -m pipeline                            # pipeline tests on the real images

supplychain gate --policy policies/release.toml --report reports/vulnerable/trivy-image.json \
  --report reports/vulnerable/grype.json                          # exit 1, blocked
supplychain sbom --requirements app/requirements.txt \
  --sbom reports/release/sbom.cdx.json --sbom reports/release/sbom.spdx.json
```

The first scan downloads the Trivy and Grype databases into Docker volumes (Grype's is about 4 GB unpacked).

## Design

| Pattern | Where | Why |
|---|---|---|
| Adapter | `scanners.py` (Trivy, Grype), `sbom.py` (CycloneDX, SPDX) | Each tool's JSON becomes `Finding` or `Sbom`; the policy and the checks never see a tool's layout |
| Factory | `load_report`, `load_sbom` | The format is recognised from the content; an unknown file is refused, never read as "no findings" |
| Strategy | `Rule` in `policy.py` | Each rule is a small object; `policies/release.toml` combines them |
| Policy as data | `policies/release.toml` | A reviewer changes what blocks a release in a diff, with waivers that expire |
| Value objects | `Finding`, `Component`, `Attestation`, `TrustedBuilder` | Frozen, compared by value, easy to build in a test |
| Recorded real data | `tests/fixtures/`, `scripts/refresh_fixtures.py` | Unit tests read trimmed real output; nothing is written by hand |
| Test data builder | `finding()` in `tests/unit/test_policy.py` | Each test changes only the field it is about |
| One claim per negative case | `test_provenance.py`, `scripts/verify_release.py` | Each case changes one thing and expects exactly that to be reported |

More in [docs/framework-design.md](docs/framework-design.md): the pipeline, the policy and the decisions behind it.

```
app/                    Shipyard: Dockerfile, hash-pinned requirements.txt, vulnerable/pins.txt (test data)
src/supplychain/        model, scanner adapters, SBOM checks, policy, provenance checks, report, CLI
policies/release.toml   what blocks a release
policies/admission/     what a protected namespace may run (Kyverno)
scanners/Dockerfile     Trivy, Syft and Grype pinned by digest (Dependabot keeps them current)
scripts/                scan_images.py, verify_release.py, admission_cluster.py, refresh_fixtures.py
tests/                  unit/ (fixtures), pipeline/ (real images), cluster/ (admission), schemas/ (official SBOM schemas)
.github/workflows/      ci.yml and admission.yml (every push, PR and weekly), release.yml (main: gate, push, attest,
                        verify), admission-fixtures.yml (by hand: images a cluster must refuse)
```

## Mutation checks

Each protection was broken on purpose to confirm that a test notices:

| Broken | Caught by |
|---|---|
| Library rule raised from HIGH to CRITICAL | TC-301, TC-303, TC-501, TC-601 |
| Grype's `binary` packages counted as libraries | TC-206, TC-208 |
| Runner-type check removed from the provenance policy | TC-405 |
| `USER 10001` removed from the Dockerfile | TC-608 |
| pip left in the base image's interpreter | TC-609 (after a fix: at first it checked only the venv's interpreter and passed) |
| Any workflow or branch of this repository accepted by the cluster | TC-704, TC-705 |
| Admission policy limited to our own package | TC-702, TC-703 |
| `pods/ephemeralcontainers` removed from the admission policy | TC-707 |
| Init containers removed from the signature rule | TC-706 (after a fix: at first Kyverno's `required: true` refused the pod, and the test did not look at the reason) |
| `failurePolicy` changed to Ignore | TC-712 |
| Digest no longer written into the pod | TC-701, TC-709 |

## Limits

- **SLSA Build L2, not L3.** The provenance is signed by a hosted build platform. L3 needs the build to run in a
  reusable workflow that the calling repository cannot change.
- **The cluster is only as strict as its platform admins.** They may still switch the policy off (TC-716), and a
  cluster-admin can delete the guard itself: the API server does not run admission policies on admission policies.
  Kyverno's webhook configurations are not guarded for the same reason. Keep cluster-admin to that one group.
- **VEX covers packages, not single CVEs.** The statements say that whole packages cannot reach the service (no
  code, or programs nothing starts), which the pipeline checks. Findings in libraries the service may load (OpenSSL,
  glibc, zlib, ...) would need an analysis per CVE and are still reported, not explained.
- **Rebuilt for linux/amd64 only, with Docker.** The reproducible digest depends on the pinned BuildKit and on
  the base image digest and package hashes; a rebuild with another builder (Podman, kaniko) is not expected to match.
- **Scanner results change daily.** A new advisory can turn the weekly CI run red without a code change; that is
  intended.

## Interview questions

[docs/interview-questions.md](docs/interview-questions.md) ([PDF](docs/interview-questions.pdf)): 42 questions on
SBOMs, scanning and gates, provenance and attestations, and build hardening, answered with this project.

## License

MIT
