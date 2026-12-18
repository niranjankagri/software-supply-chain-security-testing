# Manual test cases

Every case the tests run, in plain language, with the steps to repeat it by hand. `tests/unit/test_docs.py` fails
when a case id is in the code but not here, or here but not in the code.

Setup for the manual steps: `pip install -e ".[dev]"`, Docker running, `python scripts/scan_images.py` (writes
`reports/release/` and `reports/vulnerable/`).

## Shipyard, the service being released (TC-0xx)

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-001 | Health | `GET /health` | 200 `{"status": "ok"}` |
| TC-002 | Version names the build commit | Build with `--build-arg SHIPYARD_COMMIT=abc123`; `GET /api/version` | `{"version": "1.0.0", "commit": "abc123"}` |
| TC-003 | Release notes | `GET /api/releases` | A list whose first entry is version 1.0.0 |
| TC-004 | Errors are JSON | `GET /nope`; `POST /health` | 404 `{"error": "Not found"}`; 405 `{"error": "Method Not Allowed"}` |

## SBOMs (TC-1xx)

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-101 | Valid against the official schemas | Validate Syft's CycloneDX against `bom-1.7.schema.json`, SPDX against `spdx-2.3.schema.json` | No errors |
| TC-102 | Both formats read the same | Load both SBOMs of the release image | Same Python packages (gunicorn 27.0.1, markupsafe 3.0.4, werkzeug 3.1.9) and the same Debian packages |
| TC-103 | Minimum elements present | Check timestamp, author or tool, subject, components with name, version and purl, relationships | Nothing missing |
| TC-104 | Each missing element is reported | Remove the timestamp, the tools, one purl, the relationships, the components; one at a time | Each removal is named |
| TC-105 | Pins read from a hashed file | Read `app/requirements.txt` and `app/vulnerable/pins.txt` | Name and version of every pin; hash and comment lines ignored |
| TC-106 | SBOM matches the release pins | Compare the release SBOM with `app/requirements.txt` | No difference |
| TC-107 | Another build does not match | Compare the vulnerable image's SBOM with the release pins | gunicorn and werkzeug at other versions; packaging not pinned |
| TC-108 | A missing package is reported | Remove markupsafe from the SBOM | "markupsafe==3.0.4 is pinned but not in the SBOM" |
| TC-109 | Names compare like pip | Pins spelled `MarkupSafe`, `Werkzeug`, `Gunicorn` | Match the SBOM's lowercase names |
| TC-110 | Unknown document refused | Load a JSON file that is neither CycloneDX nor SPDX | Error, not an empty SBOM |

## Scanner reports (TC-2xx)

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-201 | Adapter chosen from the content | Load a Trivy and a Grype report without saying which | The right adapter for each |
| TC-202 | Unknown report refused | Load a JSON file from another tool | Error: reading it as "no findings" would pass any image |
| TC-203 | Trivy finds the planted advisories | Trivy on the vulnerable image | HIGH library findings are exactly CVE-2024-1135, CVE-2024-6827, CVE-2024-34069, with fixed versions |
| TC-204 | Grype finds them by GHSA id | Grype on the vulnerable image's SBOM | The same three advisories, named by GHSA id with the CVE as related |
| TC-205 | Empty target read as none | Trivy on the release image (its Python target has `"Vulnerabilities": null`) | No library findings, base-image findings still read |
| TC-206 | Interpreter counts as base image | Grype on the release image | The `python` (binary) findings are base-image, not library |
| TC-207 | Fix state per scanner | Both reports of the vulnerable image | Findings with and without a fix; Grype's `not-fixed` and `wont-fix` count as no fix |
| TC-208 | One advisory counted once | Merge Trivy and Grype for the vulnerable image | 9 library advisories, not 18 |
| TC-209 | Severity words | `HIGH`, `High`, `Negligible`, empty, unknown | HIGH, HIGH, LOW, UNKNOWN, UNKNOWN |

## Release policy (TC-3xx)

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-301 | Vulnerable image blocked | Gate both reports of the vulnerable image with `policies/release.toml` | Blocked by exactly the three planted advisories |
| TC-302 | Remediated image passes | Gate the release image's reports | Passed; base-image findings listed as reported |
| TC-303 | Policy boundaries | One finding per row of the boundary table in `test_policy.py` | HIGH library with fix blocks; MEDIUM or no fix does not; CRITICAL library blocks without a fix; base image blocks only on CRITICAL with a fix |
| TC-304 | A waiver lets one finding through | Waive CVE-2024-1135 in gunicorn | That one is waived with its reason; the other two still block |
| TC-305 | Waiver matches alias and package | Waive by GHSA id; waive the right CVE in the wrong package | The GHSA waiver applies; the wrong-package waiver is listed as unused |
| TC-306 | An expired waiver blocks | Waiver that ended yesterday | The finding blocks again, and the expired waiver is reported on its own |
| TC-307 | Valid through the last day | Waiver ending today | Still applies |
| TC-308 | Policy file with waivers | Load a TOML policy with a rule and a waiver | Rule and waiver read; the date is a date |
| TC-309 | A policy without rules refused | Load an empty policy file | Error: an empty policy would pass every image |
| TC-310 | VEX takes out exactly its finding | `not_affected` for CVE-1 in `mount`, under a policy that blocks every base-image finding | CVE-1 in `mount` is not affected; CVE-2 in `mount` and CVE-1 in `libmount1` still block |
| TC-311 | Other VEX statuses change nothing | The same statement as `affected`, `fixed`, `under_investigation` | The finding still blocks |
| TC-312 | VEX matching | Statement by GHSA id; a Debian statement against a Python library of the same name; a PyPI statement | Alias matches; the library is not covered; the PyPI statement covers the library |
| TC-313 | Invalid OpenVEX refused | Wrong `@context`, no or unknown justification, no impact statement, `affected` without action, unknown status, no package, no timestamp | Each refused with the reason |
| TC-314 | Writing the document | Findings in an assessed package (twice, from both scanners), an unassessed package and a library | One statement per vulnerability in the assessed package, sorted; the same findings in another order give the same statements |
| TC-315 | The repository's VEX file | Read `policies/vex/shipyard.openvex.json` against `assessments.toml` | Every statement is `not_affected` for the Shipyard image, in an assessed Debian package, with that assessment's justification and impact |
| TC-316 | Shipyard starts no program | Read `app/shipyard/*.py` | No `subprocess`, `pty` or `multiprocessing`; no `os.system`, `os.exec*`, `os.spawn*`, `os.popen`, `os.fork` |
| TC-317 | Gate command with `--vex` | Gate a CRITICAL base-image finding with a fix, without and with a VEX file; then with a broken VEX file | Blocked, then passed with "Not affected (VEX)"; the broken file is refused |

## Provenance (TC-4xx)

On real `gh attestation verify` output for a GitHub CLI release; each negative case changes one claim.

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-401 | A real attestation passes | Check against cli/cli, `deployment.yml`, `refs/heads/trunk`, its digest and commit | No problems |
| TC-402 | Claims read from the predicate | Read workflow, commit, runner type and run URL | As in the attestation |
| TC-403 | Unnamed artifact refused | Check with a digest the attestation does not name | "does not name an artifact with digest" |
| TC-404 | Built anywhere else refused | Expect another repository, workflow or branch | That claim is reported, and the signing certificate disagrees too |
| TC-405 | Self-hosted runner refused | Change the runner type to self-hosted | Only that is reported |
| TC-406 | Another commit refused | Expect a different commit | "built from commit ..., expected ..." |
| TC-407 | Predicate and certificate agree | Change the commit in the predicate only | The disagreement is reported |
| TC-408 | SBOM attestation is not provenance | Check an SBOM attestation as provenance | Wrong predicate type; the SBOM is found as an SBOM |
| TC-409 | Cluster and release verification agree | Compare the admission policy's identity and attestation types with `verify_release.py` and `TrustedBuilder` | The same signer (exact, no pattern), runner type and predicate types |
| TC-410 | The admission policy fails closed | Read the policy | Deny; `failurePolicy: Fail`; every image; pods and ephemeral containers; all three kinds of containers in every rule |
| TC-411 | The guard covers every switch-off | Read `protect-admission-control.yaml` | Built-in policy, `failurePolicy: Fail`, Deny binding; namespaces, deployments, `deployments/scale` and image policies on UPDATE and DELETE; only platform admins and the Kyverno and kube-system service accounts let through; the label and policy name match the image policy |
| TC-412 | The app team's role stays in its namespace | Read `access.yaml` | A Role in `shipyard` for `shipyard:deployers`; no namespaces, no image policies, no `*` |

## Command line (TC-5xx)

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-501 | Gate blocks the vulnerable image | `supplychain gate` with both vulnerable reports | Exit 1; the job summary lists the blocking advisories |
| TC-502 | Gate passes the release image | `supplychain gate` with both release reports | Exit 0; scanners named; base-image counts in a table |
| TC-503 | SBOM check passes | `supplychain sbom` with both release SBOMs | Exit 0 |
| TC-504 | SBOM formats disagree | SPDX changed to werkzeug 3.1.8 | Exit 1; the pin difference and the format difference are named |
| TC-505 | Provenance check passes | `supplychain provenance` on the GitHub CLI fixture | Exit 0; the summary names the signing workflow |
| TC-506 | Another workflow | Same with `--workflow .github/workflows/ci.yml` | Exit 1, the workflow named |
| TC-507 | SBOM attestation required | Same with `--requirements` | Exit 1: the release has no SBOM attestation |
| TC-508 | Nothing verified | An empty verification list | Exit 1 |
| TC-509 | Outside Actions | No `GITHUB_STEP_SUMMARY` | Printed only |
| TC-510 | Waivers in the summary | Gate with all three advisories waived and one unused waiver | Exit 0; reasons and end dates shown; the unused waiver listed for removal |
| TC-511 | This document matches the code | Compare the case ids here with the test names and `verify_release.py` | The same list both ways |

## Pipeline on the real images (TC-601 to TC-610, TC-621 to TC-623)

`REPORTS_DIR=reports pytest -m pipeline`, after `python scripts/scan_images.py`.

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-601 | Vulnerable image blocked | Gate the fresh scans of the vulnerable image | Blocked by exactly the three planted advisories |
| TC-602 | Release image passes | Gate the fresh scans of the release image | Passed |
| TC-603 | Each scanner on its own | Trivy (image) and Grype (SBOM), each separately | Both find the three advisories in the vulnerable image, none in the release image |
| TC-604 | Release SBOMs valid, complete and true | Both formats of the release image | Schema-valid, minimum elements present, exactly the pinned packages |
| TC-605 | CycloneDX and SPDX agree | Compare both formats | Same Python and Debian packages; more than 50 Debian packages |
| TC-606 | Trivy's own SBOM is enough | Trivy on its own SBOM vs Trivy on the image | The same findings, for both images |
| TC-607 | Trivy on Syft's SBOM | Trivy on Syft's SBOM vs Trivy on the image | Missed findings are only in Debian packages with an `upstream=` source qualifier; library findings all found |
| TC-608 | Container serves, non-root | Run the release image; `GET /api/version`; `id -u` | Version 1.0.0; uid 10001 |
| TC-609 | No pip in the image | `python -m pip` with the venv's and the base image's interpreter | "No module named pip" for both |
| TC-610 | Hash mismatch stops the build | Build with gunicorn's hashes changed | Build fails: "DO NOT MATCH THE HASHES" |
| TC-621 | Each VEX assessment is true | For every package in `assessments.toml`, list its files in the release image (`/var/lib/dpkg/info/*.list`) | Installed; "no-code" packages have no ELF or executable file; "programs-only" packages have programs and no shared library in a linker directory. Control: `libc6` shows `libc.so.6` as a shared library |
| TC-622 | Only gunicorn runs | Start the release, call every route, list `/proc/*/cmdline` | At least three processes (arbiter and two workers), all gunicorn |
| TC-623 | VEX on the real reports | Gate the release and the vulnerable image with the VEX file | Release passes with base-image findings marked not affected (no library); the vulnerable image is still blocked by exactly the planted advisories |

## Release verification (TC-611 to TC-620)

Run by the `verify` job of `release.yml` after each release from main (`scripts/verify_release.py`). The negative
cases pass only when verification is refused.

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-611 | Image provenance | `gh attestation verify oci://IMAGE@DIGEST` with signer workflow `release.yml`, source ref main, no self-hosted runners | Verified |
| TC-612 | Image SBOM attestation | Same, `--predicate-type https://cyclonedx.org/bom` | Verified |
| TC-613 | Provenance policy | `supplychain provenance` with the expected commit and `--requirements` | Passed; the attested SBOM lists exactly the release pins |
| TC-614 | Attestation from the registry | Same as TC-611 with `--bundle-from-oci` | Verified |
| TC-615 | Evidence archive | Verify `release-evidence.tar.gz` | Verified |
| TC-616 | Tampered evidence | Flip one bit in the archive, verify | Refused |
| TC-617 | Wrong signer workflow | Require `ci.yml` as the signer | Refused |
| TC-618 | Wrong repository | Verify the image against cli/cli | Refused |
| TC-619 | Never built here | Verify the official Python base image against this repository | Refused |
| TC-620 | Wrong commit | Provenance policy expecting commit 000... | Refused |

## Admission control in a cluster (TC-701 to TC-716)

Run by `admission.yml` on every push, every PR and weekly (`tests/cluster/`). By hand, with Docker, kind and kubectl:
`python scripts/admission_cluster.py up`, then `export KUBECONFIG=.kube/admission`. The namespace `shipyard` is
protected, `playground` is not. The images are listed in `tests/cluster/images.py`. "Refused" always means: by this
policy, for the expected reason; a timeout does not count.

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-701 | The attested release runs | `kubectl -n shipyard run release --image=IMAGE:main`; read the pod's image | Running; the tag was replaced by the verified digest, and that digest is what runs |
| TC-702 | Unsigned image | Run the unsigned image from this repository's own package, then the official Python base image | Both refused: "no matching attestations" |
| TC-703 | Wrong repository | Run Kyverno's attested test image | Refused; the message names `kyverno/test-images` as the signer |
| TC-704 | Wrong workflow | Run the image attested by `admission-fixtures.yml` on main | Refused; the message names that workflow |
| TC-705 | Wrong source branch | Run the image `release.yml` built on another branch | Refused; the message names that branch |
| TC-706 | One bad container in a pod | The release with an unsigned sidecar, then with an unsigned init container | Both refused |
| TC-707 | kubectl debug | `kubectl -n shipyard debug release --image=UNSIGNED` | Refused; the pod has no ephemeral container |
| TC-708 | Image swap | `kubectl -n shipyard set image pod/release app=UNSIGNED` | Refused; the pod keeps its image |
| TC-709 | Workloads | Create a Deployment and a CronJob with the unsigned image, then with the release | Refused at creation, not only their pods; the release is admitted |
| TC-710 | Control group | Run the unsigned image in `playground` | Admitted: it is the policy that refuses, nothing else |
| TC-711 | Runner and SBOM rules | Apply a copy of the policy that expects a self-hosted runner, then one that expects an SPDX document | Each refuses the release, with that rule's message |
| TC-712 | Kyverno outage | Make Kyverno unschedulable; run the release | Refused: "failed calling webhook" |
| TC-713 | Kyverno scaled to zero | As a platform admin: `kubectl -n kyverno scale deploy kyverno-admission-controller --replicas=0`; run the unsigned image | **Admitted**: Kyverno removes its webhooks when it is shut down. Why TC-714 to TC-716 exist |
| TC-717 | Self-hosted runner | Apply a copy of the policy that trusts `admission-fixture-runner.yml`; run its self-hosted image, then its hosted image | Self-hosted refused by the runner rule (not the signature rule); hosted admitted (both images built by the same workflow, pinned in `images.py`) |
| TC-714 | The app team cannot switch the policy off | As `shipyard:deployers` (`--as-group`), each with `--dry-run=server`: remove the label, set it to false, scale Kyverno to 0, delete Kyverno or its namespace, set the policy to Audit, delete it. Then run the release in `shipyard` and in `playground` | All seven forbidden by RBAC; the release is admitted in `shipyard`, forbidden in `playground` |
| TC-715 | An operator is stopped by the guard | As `shipyard:cluster-operators`: `kubectl auth can-i` each change, then the same seven changes. Then scale Kyverno to 2, add another label, protect `playground` | RBAC says yes; the guard refuses all seven; the three ordinary changes are admitted |
| TC-716 | Break glass | As `shipyard:platform-admins`: remove the label, scale Kyverno to 0, set the policy to Audit. As kind's own admin: remove the label | Admitted for the platform admin; kind's admin (a cluster-admin outside the group) is refused |

## Reproducible build (TC-801 to TC-811)

TC-801 to TC-807 compare small OCI layouts the tests write (`tests/unit/test_reproducible.py`). TC-810 is run by
`reproducible.yml` on every push, every PR and weekly: the release Dockerfile is built on two runners from the same
commit (pinned BuildKit, `SOURCE_DATE_EPOCH` = commit time, no cache, `rewrite-timestamp=true`). By hand:
`supplychain rebuild build-1 build-2` on two `docker buildx build --output type=oci,tar=false` layouts.

| ID | Case | Steps | Expected |
|---|---|---|---|
| TC-801 | Identical builds | Compare two layouts with the same files and config | IDENTICAL, no differences listed |
| TC-802 | One timestamp | One file one minute later in build 2 | Only `layer 2: opt/app/main.py (mtime)`; the unchanged base layer is not listed |
| TC-803 | Content and extra files | Changed content, a file missing, a file added | Each named, with size and content for the changed one |
| TC-804 | Image config | Another `created` time, the same files | `created` named; no layer differences |
| TC-805 | Same files, other bytes | Another owner name in the tar headers | Still DIFFERENT: "same files and metadata, different bytes" |
| TC-806 | Multi-platform index | A layout with two manifests | Refused: compare one platform at a time |
| TC-807 | Command | `supplychain rebuild` on identical, then on different builds | Exit 0, then exit 1 with "DIFFERENT" in the summary |
| TC-808 | The release is the reproducible build | Read the `run:` commands of `release.yml` and `reproducible.yml` | Both build with `scripts/build_release.sh`; the release has a rebuild job, no `docker build` or `docker push`, pushes and tags with `publish_release.sh` (both `skopeo copy` lines keep digests); the PR rehearsal runs load, push and tag |
| TC-810 | The release Dockerfile | Build twice on two runners; compare | The same manifest digest; the release's own files are in the image |
| TC-811 | No date of the build day | Read the image config and `/etc/shadow` of the build | `created` is the commit time; the user's last password change is empty (useradd wrote the day of the build) |
