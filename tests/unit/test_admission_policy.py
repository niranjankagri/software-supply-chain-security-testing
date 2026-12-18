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


def load_all(name: str) -> list[dict]:
    path = ROOT / "policies" / "admission" / name
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def test_tc_411_the_guard_covers_every_way_to_switch_the_policy_off_and_fails_closed():
    guard, binding = load_all("protect-admission-control.yaml")
    spec = guard["spec"]
    assert guard["kind"] == "ValidatingAdmissionPolicy"  # built in: keeps working while Kyverno is stopped
    assert spec["failurePolicy"] == "Fail"
    assert binding["spec"] == {"policyName": guard["metadata"]["name"], "validationActions": ["Deny"]}
    covered = {
        r: set(rule["operations"]) for rule in spec["matchConstraints"]["resourceRules"] for r in rule["resources"]
    }
    expected = {"namespaces", "deployments", "deployments/scale", "imagevalidatingpolicies"}
    assert covered == dict.fromkeys(expected, {"UPDATE", "DELETE"})
    # The only people let through: platform admins, and the system's own controllers
    conditions = " ".join(c["expression"] for c in spec["matchConditions"])
    assert "'shipyard:platform-admins' in request.userInfo.groups" in conditions
    assert set(re.findall(r"system:serviceaccount:[a-z-]+:", conditions)) == {
        "system:serviceaccount:kyverno:",
        "system:serviceaccount:kube-system:",
    }
    variables = {v["name"]: v["expression"] for v in spec["variables"]}
    assert "'supply-chain.shipyard/enforce'" in variables["label"]
    assert "require-release-provenance" in variables["isImagePolicy"]
    assert POLICY["metadata"]["name"] == "require-release-provenance"
    assert POLICY["spec"]["matchConstraints"]["namespaceSelector"] == {
        "matchLabels": {"supply-chain.shipyard/enforce": "true"}
    }


def test_tc_412_the_app_team_role_stays_in_its_namespace():
    role, binding, *_ = load_all("access.yaml")
    assert (role["kind"], role["metadata"]["namespace"]) == ("Role", "shipyard")  # a Role, not a ClusterRole
    assert binding["subjects"] == [
        {"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "shipyard:deployers"}
    ]
    granted = {(g, r) for rule in role["rules"] for g in rule["apiGroups"] for r in rule["resources"]}
    for forbidden in [("", "namespaces"), ("policies.kyverno.io", "imagevalidatingpolicies"), ("*", "*")]:
        assert forbidden not in granted
    assert all("*" not in rule["verbs"] for rule in role["rules"])
