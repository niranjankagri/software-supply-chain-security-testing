"""Admission control: a cluster that runs only what release.yml built on main.

Run after  python scripts/admission_cluster.py up  with ADMISSION_KUBECONFIG=.kube/admission; skipped without it.
The last two tests stop Kyverno and start it again, so the file runs in order. From TC-714 on, people from
policies/admission/access.yaml are impersonated; Kyverno is stopped as a platform admin, the only one allowed to.
"""

from __future__ import annotations

import copy
import json
import os
import re
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from tests.cluster import images
from tests.cluster.cluster import APP_TEAM, OPERATOR, PLATFORM_ADMIN, Cluster, Person, cron_job, deployment, pod

ROOT = Path(__file__).parents[2]
POLICY = ROOT / "policies" / "admission" / "require-release-provenance.yaml"
KUBECONFIG = os.environ.get("ADMISSION_KUBECONFIG")
PROTECTED, UNPROTECTED = "shipyard", "playground"
KYVERNO = ("-n", "kyverno")
CONTROLLER = "deployment/kyverno-admission-controller"

pytestmark = [
    pytest.mark.cluster,
    pytest.mark.skipif(KUBECONFIG is None, reason="ADMISSION_KUBECONFIG is not set: run scripts/admission_cluster.py"),
]


@pytest.fixture(scope="module")
def cluster() -> Cluster:
    assert KUBECONFIG is not None
    return Cluster(str(Path(KUBECONFIG).resolve()))


@pytest.fixture(scope="module")
def release_pod(cluster: Cluster) -> Iterator[str]:
    """The release image running in the protected namespace."""
    name = "release"
    answer = cluster.create(pod(name, images.RELEASE), PROTECTED)
    assert answer.admitted, answer.message
    cluster.wait_ready(name, PROTECTED)
    yield name
    cluster.kubectl("-n", PROTECTED, "delete", "pod", name, "--now")


# --- The release image gets in ------------------------------------------------------------------------------------


def test_tc_701_the_attested_release_is_admitted_and_runs_as_the_verified_digest(cluster, release_pod):
    running = cluster.get("pod", release_pod, PROTECTED)
    image = running["spec"]["containers"][0]["image"]
    # Deployed by tag; Kyverno wrote the digest it verified into the pod, so moving the tag changes nothing
    digest = re.fullmatch(re.escape(images.RELEASE) + r"@(sha256:[0-9a-f]{64})", image)
    assert digest, image
    assert running["status"]["containerStatuses"][0]["imageID"].endswith(digest.group(1))


# --- Everything else stays out, for the right reason --------------------------------------------------------------


@pytest.mark.parametrize("image", [images.UNSIGNED, images.BASE_IMAGE], ids=["own-package", "base-image"])
def test_tc_702_an_unsigned_image_is_refused(cluster, image):
    answer = cluster.create(pod("unsigned", image), PROTECTED)
    assert answer.refused_by(), answer
    assert "no matching attestations" in answer.message
    assert answer.signer_found is None


def refused_for_its_signer(cluster: Cluster, image: str, signer: str) -> None:
    answer = cluster.create(pod("foreign", image), PROTECTED)
    assert answer.refused_by(), answer
    assert answer.signer_found == signer  # the signature was read and is valid; only the identity is wrong


def test_tc_703_an_image_attested_by_another_repository_is_refused(cluster):
    refused_for_its_signer(cluster, images.OTHER_REPOSITORY, images.OTHER_REPOSITORY_SIGNER)


def test_tc_704_an_image_attested_by_another_workflow_is_refused(cluster):
    # Same repository, same branch: `gh attestation verify --repo` alone would accept it
    refused_for_its_signer(cluster, images.OTHER_WORKFLOW, images.OTHER_WORKFLOW_SIGNER)


def test_tc_705_a_release_from_another_branch_is_refused(cluster):
    # Same repository, same workflow file; anyone who can push a branch can produce this one
    refused_for_its_signer(cluster, images.OTHER_BRANCH, images.OTHER_BRANCH_SIGNER)


# --- The side doors: other ways to get a container into the namespace ---------------------------------------------


@pytest.mark.parametrize("place", ["sidecar", "init"])
def test_tc_706_one_unsigned_container_next_to_the_release_is_enough_to_refuse(cluster, place):
    answer = cluster.create(pod("mixed", images.RELEASE, **{place: images.UNSIGNED}), PROTECTED)
    assert answer.refused_by(), answer
    # By the signature rule. `required: true` would refuse it too ("is not verified"), but only as a second net: a
    # mutation check that dropped init containers from the rule passed until this line asked for the reason
    assert "no matching attestations" in answer.message


def test_tc_707_kubectl_debug_cannot_add_an_unsigned_container(cluster, release_pod):
    answer = cluster.ask("-n", PROTECTED, "debug", release_pod, f"--image={images.UNSIGNED}", "--container=debug")
    assert answer.refused_by(), answer
    assert "ephemeralContainers" not in cluster.get("pod", release_pod, PROTECTED)["spec"]


def test_tc_708_the_image_of_a_running_pod_cannot_be_swapped(cluster, release_pod):
    before = cluster.get("pod", release_pod, PROTECTED)["spec"]["containers"][0]["image"]
    answer = cluster.ask("-n", PROTECTED, "set", "image", f"pod/{release_pod}", f"app={images.UNSIGNED}")
    assert answer.refused_by(), answer
    assert cluster.get("pod", release_pod, PROTECTED)["spec"]["containers"][0]["image"] == before


@pytest.mark.parametrize("workload", [deployment, cron_job])
def test_tc_709_a_workload_is_refused_when_it_is_created_not_when_its_pods_start(cluster, workload):
    # Refusing only the pods would leave a Deployment with zero replicas and a message nobody reads
    answer = cluster.create(workload("unsigned", images.UNSIGNED), PROTECTED)
    assert answer.refused_by(), answer
    assert cluster.create(workload("release", images.RELEASE), PROTECTED, dry_run=True).admitted


# --- The tests themselves: is it really the policy that refuses, and does every rule count? -----------------------


def test_tc_710_the_same_unsigned_image_is_admitted_without_the_namespace_label(cluster):
    answer = cluster.create(pod("unsigned", images.UNSIGNED), UNPROTECTED, dry_run=True)
    assert answer.admitted, answer.message


@pytest.mark.parametrize("rule", ["runner", "sbom"])
def test_tc_711_the_runner_and_sbom_rules_each_refuse_on_their_own(cluster, rule):
    """The release image against a copy of the policy with one expectation changed: only that rule may refuse it."""
    policy = changed_policy(rule)
    name, message = policy["metadata"]["name"], policy["spec"]["validations"][{"runner": 1, "sbom": 2}[rule]]["message"]
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": {"rule": rule}}}
    cluster.kubectl("apply", "-f", "-", stdin=json.dumps(namespace))
    cluster.kubectl("apply", "-f", "-", stdin=json.dumps(policy))
    try:
        for _ in range(20):  # admitted until Kyverno has registered the new policy
            answer = cluster.create(pod("release", images.RELEASE), name, dry_run=True)
            if not answer.admitted:
                break
            time.sleep(3)
        assert answer.refused_by(name), answer
        assert message in answer.message
    finally:
        cluster.kubectl("delete", "imagevalidatingpolicy", name)
        cluster.kubectl("delete", "namespace", name, "--wait=false")


@pytest.mark.skipif(
    images.RUNNER_SELF_HOSTED is None or images.RUNNER_HOSTED is None,
    reason="admission-fixture-runner.yml has not been run on both runner types yet (tests/cluster/images.py)",
)
def test_tc_717_an_image_built_on_a_self_hosted_runner_is_refused_by_the_runner_rule_alone(cluster):
    """The release policy, trusting the fixture workflow instead of release.yml: both fixture images pass the
    signature and SBOM rules, so the runner rule is the only one that can tell them apart."""
    assert images.RUNNER_HOSTED is not None and images.RUNNER_SELF_HOSTED is not None
    policy = copy.deepcopy(yaml.safe_load(POLICY.read_text(encoding="utf-8")))
    name = policy["metadata"]["name"] = "runner-fixture"
    spec = policy["spec"]
    spec["matchConstraints"]["namespaceSelector"] = {"matchLabels": {"rule": name}}
    [identity] = spec["attestors"][0]["cosign"]["keyless"]["identities"]
    identity["subject"] = images.RUNNER_FIXTURE_SIGNER
    messages = [v["message"] for v in spec["validations"]]
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": {"rule": name}}}
    cluster.kubectl("apply", "-f", "-", stdin=json.dumps(namespace))
    cluster.kubectl("apply", "-f", "-", stdin=json.dumps(policy))
    try:
        for _ in range(20):  # admitted until Kyverno has registered the new policy
            refused = cluster.create(pod("self-hosted", images.RUNNER_SELF_HOSTED), name, dry_run=True)
            if not refused.admitted:
                break
            time.sleep(3)
        assert refused.refused_by(name), refused
        assert messages[1] in refused.message  # the runner rule
        assert messages[0] not in refused.message  # the signature rule, checked first, held: right signer
        # Control: the same workflow on a GitHub-hosted runner passes every rule of the same policy, SBOM included
        hosted = cluster.create(pod("hosted", images.RUNNER_HOSTED), name, dry_run=True)
        assert hosted.admitted, hosted.message
    finally:
        cluster.kubectl("delete", "imagevalidatingpolicy", name)
        cluster.kubectl("delete", "namespace", name, "--wait=false")


def changed_policy(rule: str) -> dict:
    policy = copy.deepcopy(yaml.safe_load(POLICY.read_text(encoding="utf-8")))
    policy["metadata"]["name"] = f"changed-{rule}"
    spec = policy["spec"]
    spec["matchConstraints"]["namespaceSelector"] = {"matchLabels": {"rule": rule}}
    if rule == "runner":
        before = spec["validations"][1]["expression"]
        spec["validations"][1]["expression"] = before.replace("'github-hosted'", "'self-hosted'")
        assert spec["validations"][1]["expression"] != before
    else:
        # The release attests a CycloneDX SBOM, no SPDX document
        assert spec["attestations"][1]["name"] == "sbom"
        spec["attestations"][1]["intoto"]["type"] = "https://spdx.dev/Document"
    return policy


# --- Switching the policy off: who may? ---------------------------------------------------------------------------

LABEL = "supply-chain.shipyard/enforce"
# Each one switches the image policy off without checking a single image. All are dry runs: nothing changes
SWITCH_OFFS = {
    "remove-label": ("label", "namespace", PROTECTED, f"{LABEL}-"),
    "label-false": ("label", "namespace", PROTECTED, f"{LABEL}=false", "--overwrite"),
    "scale-kyverno-to-zero": (*KYVERNO, "scale", CONTROLLER, "--replicas=0"),
    "delete-kyverno": (*KYVERNO, "delete", CONTROLLER),
    "delete-kyverno-namespace": ("delete", "namespace", "kyverno"),
    "policy-to-audit": (
        "patch", "imagevalidatingpolicy", "require-release-provenance", "--type=merge",
        '--patch={"spec": {"validationActions": ["Audit"]}}',
    ),
    "delete-policy": ("delete", "imagevalidatingpolicy", "require-release-provenance"),
}  # fmt: skip


def attempt(cluster: Cluster, person: Person, change: str):
    return cluster.ask(*person.args, *SWITCH_OFFS[change], "--dry-run=server")


@pytest.mark.parametrize("change", SWITCH_OFFS)
def test_tc_714_the_app_team_cannot_switch_the_policy_off(cluster, change):
    # RBAC: the app team's role covers its own namespace only, so the request never reaches admission
    answer = attempt(cluster, APP_TEAM, change)
    assert answer.forbidden_by_rbac(APP_TEAM), answer


def test_tc_714_the_app_team_can_still_deploy_the_release(cluster):
    # Control: the role is not simply empty, and it ends at its own namespace
    # Not "release": the release_pod fixture may still be running under that name
    run = ("run", "release-by-app-team", f"--image={images.RELEASE}", "--dry-run=server")
    as_app_team = cluster.ask(*APP_TEAM.args, "-n", PROTECTED, *run)
    assert as_app_team.admitted, as_app_team.message
    elsewhere = cluster.ask(*APP_TEAM.args, "-n", UNPROTECTED, *run)
    assert elsewhere.forbidden_by_rbac(APP_TEAM), elsewhere


@pytest.mark.parametrize("change", SWITCH_OFFS)
def test_tc_715_an_operator_whom_rbac_allows_is_stopped_by_the_guard(cluster, change):
    verb_and_resource = {
        "remove-label": ("patch", "namespaces"),
        "label-false": ("patch", "namespaces"),
        "scale-kyverno-to-zero": ("patch", "deployments", "--subresource=scale", "-n", "kyverno"),
        "delete-kyverno": ("delete", "deployments", "-n", "kyverno"),
        "delete-kyverno-namespace": ("delete", "namespaces"),
        "policy-to-audit": ("patch", "imagevalidatingpolicies.policies.kyverno.io"),
        "delete-policy": ("delete", "imagevalidatingpolicies.policies.kyverno.io"),
    }[change]
    can_i = cluster.kubectl(*OPERATOR.args, "auth", "can-i", *verb_and_resource, check=False)
    assert can_i.stdout.strip() == "yes", f"RBAC must allow it, or the guard is not what is tested: {can_i.stdout}"
    answer = attempt(cluster, OPERATOR, change)
    assert answer.refused_by_guard, answer


def test_tc_715_the_guard_lets_operators_do_their_job(cluster):
    """Control: the guard refuses switching the policy off, not every change to these objects."""
    allowed = [
        (*KYVERNO, "scale", CONTROLLER, "--replicas=2"),
        ("label", "namespace", PROTECTED, "team=shipyard"),
        ("label", "namespace", UNPROTECTED, f"{LABEL}=true"),  # switching protection on is fine
    ]
    for command in allowed:
        answer = cluster.ask(*OPERATOR.args, *command, "--dry-run=server")
        assert answer.admitted, f"{command}: {answer.message}"


@pytest.mark.parametrize("change", ["remove-label", "scale-kyverno-to-zero", "policy-to-audit"])
def test_tc_716_a_platform_admin_can_still_switch_it_off(cluster, change):
    # Break glass: an upgrade or an incident must stay possible, by the one group that is trusted with it
    answer = attempt(cluster, PLATFORM_ADMIN, change)
    assert answer.admitted, answer.message


def test_tc_716_the_test_clusters_own_admin_is_no_exception(cluster):
    # kind's kubeconfig user is a cluster-admin, but not in shipyard:platform-admins
    result = cluster.kubectl(*SWITCH_OFFS["remove-label"], "--dry-run=server", check=False)
    assert result.returncode != 0
    assert "protect-admission-control" in result.stderr


# --- When Kyverno is not there ------------------------------------------------------------------------------------


@pytest.fixture
def kyverno_restored(cluster: Cluster) -> Iterator[None]:
    yield
    remove_selector = [{"op": "replace", "path": "/spec/template/spec/nodeSelector", "value": None}]
    as_admin = PLATFORM_ADMIN.args
    cluster.kubectl(*as_admin, *KYVERNO, "patch", CONTROLLER, "--type=json", f"--patch={json.dumps(remove_selector)}")
    cluster.kubectl(*as_admin, *KYVERNO, "scale", CONTROLLER, "--replicas=1")
    cluster.kubectl(*KYVERNO, "rollout", "status", CONTROLLER, "--timeout=180s")
    for _ in range(40):  # the rollout ends before the webhooks are registered again
        if cluster.create(pod("canary", images.UNSIGNED), PROTECTED, dry_run=True).refused_by():
            return
        time.sleep(3)
    raise AssertionError("the policy does not refuse anything after Kyverno came back")


def stop_kyverno(cluster: Cluster, how: dict) -> None:
    patch = f"--patch={json.dumps({'spec': how})}"
    cluster.kubectl(*PLATFORM_ADMIN.args, *KYVERNO, "patch", CONTROLLER, "--type=merge", patch)
    for _ in range(40):
        pods = json.loads(
            cluster.kubectl(
                *KYVERNO, "get", "pods", "-l", "app.kubernetes.io/component=admission-controller", "-o", "json"
            ).stdout
        )["items"]
        if not any(p["status"]["phase"] == "Running" for p in pods):
            return
        time.sleep(3)
    raise AssertionError("Kyverno's admission controller is still running")


def test_tc_712_a_kyverno_outage_refuses_even_the_release_image(cluster, kyverno_restored):
    # The controller cannot be scheduled any more: what a lost node or a crash looks like to the cluster
    unschedulable = {"template": {"spec": {"nodeSelector": {"no-such": "node"}}}}
    stop_kyverno(cluster, {"strategy": {"type": "Recreate", "rollingUpdate": None}, **unschedulable})
    result = cluster.kubectl("-n", PROTECTED, "run", "outage", f"--image={images.RELEASE}", check=False)
    assert result.returncode != 0
    assert "failed calling webhook" in result.stderr


def test_tc_713_scaling_kyverno_to_zero_opens_the_cluster(cluster, kyverno_restored):
    """Why TC-714 to TC-716 exist, pinned down so a Kyverno release that changes it is noticed.

    Scaled to zero (or uninstalled), Kyverno deletes its webhooks on the way out, and failurePolicy: Fail has nothing
    left to fail. Only a platform admin may do it now (stop_kyverno impersonates one); TC-715 shows an operator cannot.
    """
    stop_kyverno(cluster, {"replicas": 0})
    for _ in range(10):  # the webhooks go a moment after the pod
        result = cluster.kubectl(
            "-n", PROTECTED, "run", "open", f"--image={images.UNSIGNED}", "--dry-run=server", check=False
        )
        if result.returncode == 0:
            return
        time.sleep(3)
    pytest.fail(f"the unsigned image is refused now: {result.stderr}. Good news: update the docs")
