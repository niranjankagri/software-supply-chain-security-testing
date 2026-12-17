"""Admission control: a cluster that runs only what release.yml built on main.

Run after  python scripts/admission_cluster.py up  with ADMISSION_KUBECONFIG=.kube/admission; skipped without it.
The last two tests stop Kyverno and start it again, so the file runs in order.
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
from tests.cluster.cluster import Cluster, cron_job, deployment, pod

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


# --- When Kyverno is not there ------------------------------------------------------------------------------------


@pytest.fixture
def kyverno_restored(cluster: Cluster) -> Iterator[None]:
    yield
    remove_selector = [{"op": "replace", "path": "/spec/template/spec/nodeSelector", "value": None}]
    cluster.kubectl(*KYVERNO, "patch", CONTROLLER, "--type=json", f"--patch={json.dumps(remove_selector)}")
    cluster.kubectl(*KYVERNO, "scale", CONTROLLER, "--replicas=1")
    cluster.kubectl(*KYVERNO, "rollout", "status", CONTROLLER, "--timeout=180s")
    for _ in range(40):  # the rollout ends before the webhooks are registered again
        if cluster.create(pod("canary", images.UNSIGNED), PROTECTED, dry_run=True).refused_by():
            return
        time.sleep(3)
    raise AssertionError("the policy does not refuse anything after Kyverno came back")


def stop_kyverno(cluster: Cluster, how: dict) -> None:
    cluster.kubectl(*KYVERNO, "patch", CONTROLLER, "--type=merge", f"--patch={json.dumps({'spec': how})}")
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
    """A known gap, pinned down so a Kyverno release that changes it is noticed.

    Scaled to zero (or uninstalled), Kyverno deletes its webhooks on the way out, and failurePolicy: Fail has nothing
    left to fail. Whoever may scale that deployment can switch the policy off: that right needs the same care as the
    policy itself.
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
