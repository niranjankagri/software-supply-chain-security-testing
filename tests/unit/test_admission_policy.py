"""The admission policy says the same as the release verification, and fails closed. No cluster needed."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from supplychain.provenance import CYCLONEDX_BOM, SLSA_PROVENANCE_V1, TrustedBuilder

ROOT = Path(__file__).parents[2]
POLICY = yaml.safe_load(
    (ROOT / "policies" / "admission" / "require-release-provenance.yaml").read_text(encoding="utf-8")
)
SPEC = POLICY["spec"]


def test_tc_409_the_cluster_trusts_the_same_builder_as_the_release_verification():
    verify_release = (ROOT / "scripts" / "verify_release.py").read_text(encoding="utf-8")
    workflow = re.search(r'^WORKFLOW = "(.+)"$', verify_release, re.MULTILINE)
    assert workflow
    builder = TrustedBuilder("niranjankagri/software-supply-chain-security-testing", workflow.group(1))

    [attestor] = SPEC["attestors"]
    [identity] = attestor["cosign"]["keyless"]["identities"]
    # Exact values: a pattern here could match another branch or workflow
    assert identity == {"issuer": "https://token.actions.githubusercontent.com", "subject": builder.signer_uri}
    assert [a["intoto"]["type"] for a in SPEC["attestations"]] == [SLSA_PROVENANCE_V1, CYCLONEDX_BOM]
    assert f"runner_environment == '{builder.runner_environment}'" in SPEC["validations"][1]["expression"]


def test_tc_410_the_policy_fails_closed_and_covers_every_way_to_add_a_container():
    assert SPEC["validationActions"] == ["Deny"]
    assert SPEC["failurePolicy"] == "Fail"
    assert SPEC["matchImageReferences"] == [{"glob": "*"}]
    assert SPEC["validationConfigurations"] == {"mutateDigest": True, "verifyDigest": True, "required": True}
    [rule] = SPEC["matchConstraints"]["resourceRules"]
    assert set(rule["operations"]) == {"CREATE", "UPDATE"}
    assert set(rule["resources"]) == {"pods", "pods/ephemeralcontainers"}
    [variable] = SPEC["variables"]
    for kind in ("containers", "initContainers", "ephemeralContainers"):
        assert f"images.{kind}" in variable["expression"]
    assert all("variables.allImages.all(" in v["expression"] for v in SPEC["validations"])
