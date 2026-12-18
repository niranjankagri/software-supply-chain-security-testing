"""The images the cluster tests deploy. Everything a cluster must refuse is real and published, pinned by digest."""

from __future__ import annotations

REPOSITORY = "niranjankagri/software-supply-chain-security-testing"
PACKAGE = f"ghcr.io/{REPOSITORY}"
SIGNER = f"https://github.com/{REPOSITORY}/.github/workflows"

# What release.yml published last, by tag on purpose: the cluster has to turn the tag into the verified digest
RELEASE = f"{PACKAGE}:main"

# Published by .github/workflows/admission-fixtures.yml. The content is the release's, so only the signature differs
UNSIGNED = f"{PACKAGE}@sha256:83bf4c4920293d0354684e20a00d98df5a1f0149106b7634b56fb97dfdeda9b4"
OTHER_WORKFLOW = f"{PACKAGE}@sha256:2395cfdb59054b25644ca20b753d2c7ba095441062ca9a85353c03327f04811b"
OTHER_WORKFLOW_SIGNER = f"{SIGNER}/admission-fixtures.yml@refs/heads/main"

# Published by release.yml itself on the branch admission-fixture/release-from-branch (docs/framework-design.md)
OTHER_BRANCH = f"{PACKAGE}@sha256:fe4a9f8533f2dc7c7a6e63a018077b515e2fb2ecec12c0a5892b7ef821b38cd7"
OTHER_BRANCH_SIGNER = f"{SIGNER}/release.yml@refs/heads/admission-fixture/release-from-branch"

# Kyverno's public test image: a valid GitHub build provenance, from another repository
OTHER_REPOSITORY = (
    "ghcr.io/kyverno/test-images/cosign@sha256:d83c5ae586a555ce51bcd693529193548a34b0242ef07e8415b95da3e1302371"
)
OTHER_REPOSITORY_SIGNER = "https://github.com/kyverno/test-images/.github/workflows/cosign.yml@refs/heads/main"

# The official image the release is built on (app/Dockerfile): well known, and still never built here
BASE_IMAGE = "docker.io/library/python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"

# Published by .github/workflows/admission-fixture-runner.yml: the same workflow, once on a GitHub-hosted runner and
# once on a self-hosted one, so only the runner type in the signed provenance differs (TC-717). Published 18 Dec 2026:
# runs 50241523266 (hosted) and 50244085849 (an ephemeral runner, scripts/self_hosted_runner.py).
RUNNER_FIXTURE_SIGNER = f"{SIGNER}/admission-fixture-runner.yml@refs/heads/main"
RUNNER_HOSTED: str | None = f"{PACKAGE}@sha256:4abecff64aaad0c53535566d6337fe2703d4ababef171ad05ebe333adc889fb3"
RUNNER_SELF_HOSTED: str | None = f"{PACKAGE}@sha256:ecdb62871796f42a6607c51dd52c7c9699c3368e7d0335ff600f712806741fce"
