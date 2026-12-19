# Software supply-chain security testing: interview questions, answered with this project

Questions that come up in QA lead, SDET and DevSecOps interviews about the release side of security: what is in an
artifact, whether it carries known vulnerabilities, and whether anyone can prove where it was built. Where the project
shows the idea, the answer ends with an **In the project** pointer. Links go to
[github.com/niranjankagri/software-supply-chain-security-testing](https://github.com/niranjankagri/software-supply-chain-security-testing).

Versions: Python 3.13, Trivy 0.77, Syft 1.57, Grype 0.122, CycloneDX 1.7, SPDX 2.3, actions/attest v4, GitHub CLI 2.107,
Kyverno 1.20.

## Contents

1. [SBOMs](#1-sboms) (Q1-Q10)
2. [Vulnerability scanning and the release gate](#2-vulnerability-scanning-and-the-release-gate) (Q11-Q22)
3. [Provenance, signing and attestations](#3-provenance-signing-and-attestations) (Q23-Q34)
4. [Hardening the build](#4-hardening-the-build) (Q35-Q42)

## 1. SBOMs

### Q1. What is an SBOM, and what is it for?

A software bill of materials: a machine-readable list of every component in an artifact, with versions and unique
ids. You use it to answer "are we affected?" when a new advisory comes out, without rebuilding or rescanning every
artifact, and to check licences. It is only useful if it is complete and true, so it has to be tested like any other
output of the build.

**In the project:** Syft writes the SBOMs of both images; `tests/pipeline/test_images.py` (TC-604, TC-605) checks them.

### Q2. CycloneDX or SPDX?

Both are standards, and most tools write both. CycloneDX comes from OWASP and is focused on security: components,
dependencies, vulnerabilities, VEX. SPDX comes from the Linux Foundation and started with licences; it is an ISO
standard (ISO/IEC 5962). Pick what your consumers ask for. If you produce both, test that they describe the same
artifact.

**In the project:** both, from one Syft run; TC-605 compares their Python and Debian packages.

### Q3. What are the minimum elements of an SBOM?

From the US NTIA: per component, the supplier, name, version, a unique identifier and its dependency relationships;
for the document, the author of the SBOM data and a timestamp. In practice, the unique identifier is a package URL
(purl) such as `pkg:pypi/werkzeug@3.1.9`, which scanners use to match advisories.

**In the project:** `sbom.minimum_elements`; TC-104 removes each element in turn and expects it to be named.

### Q4. How do you test that an SBOM is true, not only well-formed?

Compare it with a source of truth that the SBOM tool did not produce. Here, the hash-pinned requirements file:
the SBOM's Python packages must be exactly the pinned ones, at the pinned versions, with nothing missing and
nothing extra. An extra package is as interesting as a missing one: it shows what got into the image unplanned.

**In the project:** `sbom.matches_pins`; TC-107 shows the vulnerable image's SBOM failing against the release pins.

### Q5. Why validate an SBOM against the JSON schema?

Because consumers will. A field in the wrong place is silently ignored by some tools and rejected by others. The
official schemas are versioned; keep a copy in the repository so validation works offline and does not change
underneath you.

**In the project:** `tests/schemas/` (CycloneDX 1.7.2, SPDX 2.3.1); TC-101 and TC-604.

### Q6. Should you generate the SBOM from the source or from the built image?

From the image, if the image is what you ship. A source SBOM lists what you asked for; an image SBOM lists what
arrived, including the base image's operating-system packages and anything a build step added. Here the image SBOM
has the whole Debian userland, more than 80 packages, next to three Python packages.

**In the project:** `scan_images.py` runs Syft on the image; TC-605 expects more than 50 Debian packages.

### Q7. Can you scan an SBOM instead of the image?

Yes, and that is the point of keeping it: a new advisory tomorrow can be checked against yesterday's SBOM. But test
that the scanner reads that SBOM fully. Trivy reading Syft's SBOM misses every Debian advisory in a package whose
source package has another name, because Syft writes the source package as a purl qualifier that Trivy does not
read: 36 findings instead of 248 on the release image.

**In the project:** TC-606 (Trivy's own SBOM gives exactly the image result) and TC-607 (the gap, pinned down).

### Q8. What is VEX?

Vulnerability Exploitability eXchange: a statement from the supplier that an artifact is or is not affected by a
given vulnerability, and why (for example, the vulnerable function is never called). It reduces noise downstream.
CycloneDX and OpenVEX can carry it, and Trivy and Grype can read it.

A claim nobody tests is only an opinion, so check each one against the image it speaks about. A waiver is different:
it accepts a risk that does apply, until a date.

**In the project:** an OpenVEX document (`policies/vex/`) marks base-image findings as not affected, by package, with a
justification. The gate applies it with `--vex` (TC-310 to TC-317); TC-621 checks each claim against the release image,
and TC-623 shows that the vulnerable image is still blocked.

### Q9. Where do you publish the SBOM?

With the artifact, so it cannot be swapped: as an attestation bound to the image digest and signed, not as a loose
file next to it. A consumer then verifies the signature and gets the SBOM of exactly that image.

**In the project:** `release.yml` attests the CycloneDX SBOM to the image digest; TC-612 and TC-613 verify it.

### Q10. How do you keep SBOM test data stable?

Record real tool output once, trim it to what the code reads, and keep the script that did the trimming. Hand-written
fixtures drift from what tools really write. Re-recording is one command when a tool changes its output.

**In the project:** `scripts/refresh_fixtures.py` and `tests/fixtures/README.md`.

## 2. Vulnerability scanning and the release gate

### Q11. Image scanning, dependency scanning, DAST: what is the difference?

Dependency scanning (SCA) checks the libraries you declare against advisory databases. Image scanning also covers
the operating-system packages and anything else in the image. DAST attacks a running application, as OWASP ZAP does.
They find different things; a release pipeline needs the first two, a test environment the third.

**In the project:** Trivy and Grype both cover OS and library packages;
[security-testing-zap](https://github.com/niranjankagri/security-testing-zap) does DAST.

### Q12. Why two scanners?

They use different vulnerability databases and matching rules, and both have gaps. Each scanner should find the
planted vulnerabilities on its own, so the gate does not depend on one database being right. The cost is
reconciling their output: the same advisory can come back as a CVE id from one scanner and a GHSA id from the other.

**In the project:** TC-603 runs each scanner separately; `scanners.merge` counts an advisory once (TC-208).

### Q13. How do you test that a vulnerability gate works?

Plant a known vulnerability and expect the gate to fail for exactly that reason; then remove it and expect a pass.
A gate that has never failed has never been tested. "Exactly" matters: it should fail for the planted advisories,
not for something unrelated that happens to be there.

**In the project:** the vulnerable image pins gunicorn 21.2.0 and werkzeug 3.0.2; TC-601 expects exactly
CVE-2024-1135, CVE-2024-6827 and CVE-2024-34069; TC-602 expects the release image to pass.

### Q14. Do you block on every HIGH?

No. Block on what you can fix. A HIGH in a library with a fixed release is a one-line pin change, so it blocks. Most
base-image findings have no fix from the distribution yet, so blocking on them blocks every release and teaches
people to ignore the gate. Report them, and block when a fix exists for a CRITICAL one.

**In the project:** `policies/release.toml`; TC-303 tests each boundary.

### Q15. How do you handle an accepted risk?

A waiver: one advisory in one package, with a reason, an owner and an end date. When the date passes, the waiver
itself fails the build, so accepted risks get reviewed instead of piling up. Waivers nothing needs any more should be
listed for removal.

**In the project:** `Waiver` in `policy.py`; TC-304 to TC-307 and TC-510.

### Q16. What should a scanner integration do with a report it cannot read?

Fail. If the parser reads an unknown format as "no findings", a renamed field or a scanner upgrade turns the gate
off silently. Recognise the format positively, and refuse anything else.

**In the project:** `load_report` raises `UnknownReportFormatError` (TC-202); an empty policy is refused too (TC-309).

### Q17. Why do scan results change when nothing in the code changed?

The databases change. A new advisory against a pinned version turns a green build red the next day. That is the
gate working. Run the scan on a schedule, not only on pushes, so you find out before the next release does.

**In the project:** `ci.yml` runs weekly as well as on every push and pull request.

### Q18. What is EPSS, and would you use it?

The Exploit Prediction Scoring System: a probability that a CVE is exploited in the next 30 days. CVSS says how bad a
vulnerability would be; EPSS says how likely it is to be used. Together with CISA's Known Exploited Vulnerabilities
list it helps order the work. I would add it to the report first, and only later to the blocking rules.

**In the project:** not used; the rules use severity and fix availability.

### Q19. What does "fixed version" really mean in a scanner report?

The first release in which the advisory's maintainers say it is fixed. Grype distinguishes `fixed`, `not-fixed`,
`wont-fix` and `unknown`; only `fixed` gives you something to upgrade to. A `wont-fix` in a Debian package means the
distribution decided not to fix it in that release.

**In the project:** `GrypeReport` reads only `fixed` as a fix; TC-207.

### Q20. How do you show gate results to people?

Where they already look: the CI job summary, with what blocked the release and why, what was waived until when, and
counts of the rest. A list of 250 findings gets ignored; three blocking lines with a fixed version get fixed.

**In the project:** `report.gate_markdown` writes to `GITHUB_STEP_SUMMARY`.

### Q21. How do you stop automation from "fixing" a deliberately vulnerable test image?

Exclude its dependency file explicitly. Dependabot would upgrade the old pins, the vulnerable image would become a
second release image, and the negative test would fail or, worse, be "fixed" back without anyone asking why.
Giving the file an unusual name is not enough: Dependabot reads any `.txt` file under a configured directory.

**In the project:** the first Dependabot run opened two pull requests upgrading `app/vulnerable/pins.txt`; it is
now excluded with `exclude-paths` in `.github/dependabot.yml`.

### Q22. What is a mutation check, and how did it help here?

Break the protection on purpose and confirm a test fails. Testing `python -m pip` in the image seemed to prove that
pip was removed; with pip left in, the test still passed. `python` was the virtual environment's interpreter, which
never had pip. The base image's own interpreter still had it. The fixed test checks both.

**In the project:** TC-609 checks the venv's and the base image's interpreter.

## 3. Provenance, signing and attestations

### Q23. What is build provenance?

A signed statement of how an artifact was built: which source repository and commit, which build workflow, on what
kind of runner, with which parameters. It lets a consumer check that an artifact came from the expected build, not
from someone's laptop or a compromised fork.

**In the project:** `actions/attest` writes SLSA provenance for the image and the evidence archive.

### Q24. What is SLSA?

Supply-chain Levels for Software Artifacts, an OpenSSF framework. The Build track has levels: L1, provenance exists;
L2, it is signed by a hosted build platform; L3, the build platform is hardened so one build cannot influence another
build or forge its provenance. GitHub artifact attestations on hosted runners give Build L2; L3 needs the build to run
in a reusable workflow that the calling repository cannot change.

**In the project:** L2; the README names what L3 would need.

### Q25. What is an in-toto statement?

The envelope format for attestations: a list of subjects (artifact names and digests) and a predicate (the claim),
with a predicate type URI. SLSA provenance is one predicate type, an SBOM another. The statement is signed, so the
claim is bound to exactly those digests.

**In the project:** `Attestation.from_verification` reads subjects and predicate; TC-408 tells SBOM and provenance apart.

### Q26. How does keyless signing with Sigstore work?

The workflow gets an OIDC token from GitHub, proving which repository, workflow and ref it is. Sigstore's certificate
authority (Fulcio) issues a short-lived certificate for that identity, the attestation is signed with it, and the
signature is recorded in a public transparency log (Rekor). There is no long-lived key to steal. Verification checks
the certificate chain, the identity in the certificate and the log entry.

**In the project:** the verification output's `certificate` block holds that identity; `provenance.py` checks it.

### Q27. Is `gh attestation verify --repo owner/name` enough?

No. It proves the attestation was signed by some workflow of that repository, on any branch and any trigger. A
workflow on a feature branch could sign an artifact too. Also require the signer workflow, the source ref and
GitHub-hosted runners, and check the commit if you know it.

**In the project:** `verify_release.py` uses `--signer-workflow`, `--source-ref` and `--deny-self-hosted-runners`;
the provenance policy checks the commit (TC-611, TC-613).

### Q28. Why check both the predicate and the certificate?

The predicate is written by the build; the certificate's identity comes from Sigstore and GitHub's OIDC token. If
they disagree about the commit or the workflow, something is wrong. A predicate cannot be edited after signing
without breaking the signature, but checking both makes the rule explicit and catches tooling bugs.

**In the project:** TC-404 and TC-407.

### Q29. How do you test attestation verification?

With negative cases, each changing one thing: a tampered artifact, the wrong repository, the wrong signer workflow, an
artifact that was never attested, the wrong commit. Each must be refused. If a negative case is accepted, the
verification is weaker than you think.

**In the project:** TC-616 to TC-620 in the release workflow's verify job.

### Q30. Why does the verify job run separately from the build job?

To be a consumer, not the producer. It has read-only permissions and only the artifact and its published
attestations, which is what anyone else would have. A check inside the build job could pass because of something
only the build job can see.

**In the project:** the `verify` job in `release.yml`: `contents: read`, `packages: read`, `attestations: read`.

### Q31. What permissions does attesting need in GitHub Actions?

`id-token: write` for the OIDC token, `attestations: write` to store the attestation, and `packages: write` to push
the image and the attestation to GHCR. With `actions/attest` v4 and pushing to the registry, also
`artifact-metadata: write` for the storage record. Give them to the release job only, never workflow-wide.

**In the project:** `release.yml`, job-level permissions.

### Q32. Where is the attestation stored?

In GitHub's attestations API for the repository, and with `push-to-registry` also in the registry next to the image,
as an OCI referrer. Registry storage lets consumers verify without access to GitHub's API.

**In the project:** TC-614 verifies with `--bundle-from-oci`.

### Q33. What do you attest besides the image?

Anything a consumer downloads: binaries, archives, the SBOM itself. Here the release evidence archive (SBOMs, scan
reports and the policy) has its own provenance, so an auditor can check that the evidence came from the same build.

**In the project:** `release-evidence.tar.gz`; TC-615 verifies it, TC-616 flips one bit and expects a refusal.

### Q34. How would you enforce provenance at deploy time?

With an admission controller that verifies before a pod starts: Kyverno or the Sigstore policy-controller in
Kubernetes, with the same rules (signer workflow, ref, repository). Verification only in CI protects nothing if
the cluster runs unverified images. Three things are easy to miss. An image the policy does not match is skipped, not
refused. Init containers and `kubectl debug` containers need to be covered explicitly. And the policy must fail
closed when the verifier is down.

**In the project:** a Kyverno `ImageValidatingPolicy` (`policies/admission/`), tested in a kind cluster: the release
runs, and unsigned images or images from another repository, workflow or branch are refused (TC-701 to TC-713).
RBAC and a built-in guard policy keep everyone but platform admins from removing the namespace label, stopping
Kyverno or changing the policy (TC-714 to TC-716). An image built on a self-hosted runner is refused by the runner
rule, while the same workflow's image from a hosted runner is admitted (TC-717).

## 4. Hardening the build

### Q35. Tag or digest?

Digest. A tag can be moved to another image at any time, so `python:3.13-slim` today and next week are different
images. Pin by digest, keep the tag next to it for readability, and let Dependabot propose new digests as reviewed
pull requests.

**In the project:** `app/Dockerfile` and `scanners/Dockerfile` pin by tag and digest.

### Q36. What does `pip install --require-hashes` protect against?

A package on the index replaced with different bytes under the same version, and a mirror or proxy serving something
else. pip refuses any file whose hash is not listed. Every dependency must be pinned with hashes, including the
transitive ones, so nothing arrives unpinned.

**In the project:** `app/requirements.txt`; TC-610 changes gunicorn's hashes and expects the build to fail.

### Q37. Why change every hash of a package in that test, not one?

A package usually has several files (a wheel and an sdist), each with its own hash, and pip accepts a file that
matches any listed hash. Changing only one hash would still let the other file install, so the test would prove
nothing.

**In the project:** TC-610 changes both gunicorn hashes.

### Q38. What are dependency confusion and typosquatting?

Dependency confusion: an attacker publishes a package with the name of your internal package on the public index, and
an installer picks the public one. Typosquatting: a package named like a popular one (`requets`). Defences: one
index, or explicit per-package index configuration; hash pins; SBOM review of new names; and checks that the SBOM
contains only planned packages.

**In the project:** hash pins plus TC-106 (an unplanned package in the SBOM fails the check).

### Q39. What else goes into a hardened runtime image?

Only what the service needs to run: no compilers, no package managers, no shell if you can avoid it. Run as a
non-root user. Pin the base image. Fewer packages means fewer findings and less for an attacker to use.

**In the project:** multi-stage build, pip removed, uid 10001 (TC-608, TC-609).

### Q40. How do you keep pinned versions from going stale?

Automated update pull requests (Dependabot or Renovate) for every pin: libraries, base image digests, scanner images
and CI actions. Each update runs the full pipeline, so a new version that breaks the build or brings a new finding
is caught before merge.

**In the project:** `.github/dependabot.yml` covers pip, both Dockerfiles and the actions.

### Q41. What is OpenSSF Scorecard?

An automated check of a repository's security practices: branch protection, pinned dependencies, token permissions,
signed releases, dangerous workflow patterns and more. It is a quick way to audit a repository you depend on, or your
own.

**In the project:** not run; several of its checks (pinned dependencies, token permissions) are designed in.

### Q42. What would you add next to this pipeline?

SLSA Build L3 with a reusable release workflow; EPSS and CISA KEV in the gate report; and a VEX analysis per CVE for the
libraries the service does load (OpenSSL, glibc, zlib), where a statement for the whole package would not be true.

Reproducible builds were on this list and are done: two runners build the same commit and the results are compared byte
for byte, and after each release a fresh runner rebuilds it and must get the published digest.

**In the project:** L3 and the VEX scope are listed under "Limits" in the README; the rebuild is
`reproducible.yml` and the `rebuild` job of `release.yml` (TC-801 to TC-811).
