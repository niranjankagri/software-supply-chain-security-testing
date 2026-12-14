"""Provenance policy on top of `gh attestation verify`: right repository, workflow, ref, runner, commit and digest.

The fixture is real `gh attestation verify --format json` output for a public GitHub CLI release (see
tests/fixtures/README.md); each negative test changes one claim and expects exactly that claim to be reported.
The release workflow runs the same checks on this repository's own attestations (TC-6xx).
"""

from __future__ import annotations

import copy

import pytest

from supplychain.provenance import (
    CYCLONEDX_BOM,
    SLSA_PROVENANCE_V1,
    Attestation,
    TrustedBuilder,
    attested_sbom,
    check_provenance,
    parse_verification,
)
from tests.conftest import fixture_path, load_json

GH_CLI = TrustedBuilder(repository="cli/cli", workflow_path=".github/workflows/deployment.yml", ref="refs/heads/trunk")


@pytest.fixture
def verification():
    return copy.deepcopy(load_json(fixture_path("verification-gh-cli.json")))


@pytest.fixture
def attestation(verification):
    return parse_verification(verification)[0]


def digest_of(attestation, suffix="linux_amd64.tar.gz"):
    return next(d for name, d in attestation.subjects.items() if name.endswith(suffix))


def commit_of(attestation):
    return attestation.certificate["sourceRepositoryDigest"]


def test_tc_401_a_real_release_attestation_passes(attestation):
    assert attestation.predicate_type == SLSA_PROVENANCE_V1
    assert check_provenance(attestation, GH_CLI, digest=digest_of(attestation), commit=commit_of(attestation)) == []


def test_tc_402_claims_are_read_from_the_predicate(attestation):
    assert attestation.workflow == {
        "path": ".github/workflows/deployment.yml",
        "ref": "refs/heads/trunk",
        "repository": "https://github.com/cli/cli",
    }
    assert attestation.source_commit == commit_of(attestation)
    assert attestation.runner_environment == "github-hosted"
    assert attestation.run_url.startswith("https://github.com/cli/cli/actions/runs/")


def test_tc_403_an_artifact_the_attestation_does_not_name_is_refused(attestation):
    problems = check_provenance(attestation, GH_CLI, digest="0" * 64, commit=None)
    assert problems == [f"the attestation does not name an artifact with digest sha256:{'0' * 64}"]


@pytest.mark.parametrize(
    ("builder", "expected"),
    [
        (
            TrustedBuilder("someone/fork", ".github/workflows/deployment.yml", "refs/heads/trunk"),
            "built from https://github.com/cli/cli",
        ),
        (
            TrustedBuilder("cli/cli", ".github/workflows/other.yml", "refs/heads/trunk"),
            "built by workflow .github/workflows/deployment.yml",
        ),
        (
            TrustedBuilder("cli/cli", ".github/workflows/deployment.yml", "refs/heads/main"),
            "built from ref refs/heads/trunk",
        ),
    ],
    ids=["other-repository", "other-workflow", "other-branch"],
)
def test_tc_404_a_build_from_anywhere_else_is_refused(attestation, builder, expected):
    problems = check_provenance(attestation, builder, digest=digest_of(attestation), commit=None)
    assert any(p.startswith(expected) for p in problems), problems
    # and the signing certificate disagrees too: a predicate cannot be edited to match without breaking the signature
    assert any(p.startswith("signed by") for p in problems)


def test_tc_405_a_self_hosted_runner_is_refused(verification):
    verification[0]["verificationResult"]["statement"]["predicate"]["buildDefinition"]["internalParameters"]["github"][
        "runner_environment"
    ] = "self-hosted"
    attestation = parse_verification(verification)[0]
    problems = check_provenance(attestation, GH_CLI, digest=digest_of(attestation), commit=None)
    assert problems == ["built on a self-hosted runner, not github-hosted"]


def test_tc_406_a_build_from_another_commit_is_refused(attestation):
    problems = check_provenance(attestation, GH_CLI, digest=digest_of(attestation), commit="f" * 40)
    assert problems == [f"built from commit {commit_of(attestation)}, expected {'f' * 40}"]


def test_tc_407_predicate_and_certificate_must_name_the_same_commit(verification):
    dependency = verification[0]["verificationResult"]["statement"]["predicate"]["buildDefinition"][
        "resolvedDependencies"
    ][0]
    dependency["digest"]["gitCommit"] = "e" * 40
    attestation = parse_verification(verification)[0]
    problems = check_provenance(attestation, GH_CLI, digest=digest_of(attestation), commit=None)
    assert problems == [f"the predicate names commit {'e' * 40}, the certificate {commit_of(attestation)}"]


def test_tc_408_an_sbom_attestation_is_not_provenance(attestation):
    sbom_attestation = Attestation(
        CYCLONEDX_BOM, attestation.subjects, {"bomFormat": "CycloneDX"}, attestation.certificate
    )
    problems = check_provenance(sbom_attestation, GH_CLI, digest=digest_of(attestation), commit=None)
    assert problems[0] == f"predicate type is {CYCLONEDX_BOM}, not SLSA provenance v1"
    assert attested_sbom([attestation, sbom_attestation]) == {"bomFormat": "CycloneDX"}
    assert attested_sbom([attestation]) is None
