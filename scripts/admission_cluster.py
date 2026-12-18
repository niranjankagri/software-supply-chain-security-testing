"""Creates a local cluster that admits only images this repository's release workflow built, for the cluster tests.

    python scripts/admission_cluster.py up      # kind cluster, Kyverno, the policy, two namespaces, RBAC, the guard
    ADMISSION_KUBECONFIG=.kube/admission pytest -m cluster -v
    python scripts/admission_cluster.py down

Needs Docker, kind and kubectl. `up` ends only when the policy really refuses an image: while Kyverno starts, and
whenever the policy is missing, a cluster admits everything, and then "the release image is admitted" proves nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLUSTER = "shipyard-admission"
KUBECONFIG = ROOT / ".kube" / "admission"
POLICY = ROOT / "policies" / "admission" / "require-release-provenance.yaml"
POLICY_NAME = "require-release-provenance"
# Who may change what (RBAC), and the built-in policy that keeps everybody but platform admins from switching it off
ACCESS = ROOT / "policies" / "admission" / "access.yaml"
GUARD = ROOT / "policies" / "admission" / "protect-admission-control.yaml"

# Update the node image together with kind (its release notes list the digests), and Kyverno's version with its hash
NODE_IMAGE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
KYVERNO = "v1.20.0"
KYVERNO_SHA256 = "a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e"

PROTECTED = "shipyard"  # carries the label the policy selects
UNPROTECTED = "playground"  # the same cluster without the label: the control group
CANARY = "registry.k8s.io/pause:3.10"  # a well-known image this repository never built


def run(*command: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "KUBECONFIG": str(KUBECONFIG)}
    return subprocess.run(command, env=env, text=True, check=check, capture_output=capture)


def kyverno_manifest() -> Path:
    """Kyverno's install manifest, downloaded once and only used when its hash is the recorded one."""
    path = ROOT / ".kube" / f"kyverno-{KYVERNO}.yaml"
    if not path.exists():
        url = f"https://github.com/kyverno/kyverno/releases/download/{KYVERNO}/install.yaml"
        with urllib.request.urlopen(url, timeout=60) as response:
            path.write_bytes(response.read())
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != KYVERNO_SHA256:
        path.unlink()
        raise SystemExit(f"Kyverno {KYVERNO}: the manifest's sha256 is {actual}, expected {KYVERNO_SHA256}")
    return path


def wait_until(what: str, ready, seconds: int = 180) -> None:
    deadline = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > deadline:
            raise SystemExit(f"Not after {seconds} s: {what}")
        time.sleep(3)
    print(f"Ready: {what}", flush=True)


def policy_applied() -> bool:
    # Kyverno's own webhook checks the policy, and needs some seconds after the rollout before it listens
    return run("kubectl", "apply", "-f", str(POLICY), check=False, capture=True).returncode == 0


def enforcing() -> bool:
    """The policy refuses an image it must refuse (a dry run: nothing is created)."""
    command = ["kubectl", "-n", PROTECTED, "run", "canary", f"--image={CANARY}", "--dry-run=server"]
    result = run(*command, check=False, capture=True)
    return result.returncode != 0 and f"Policy {POLICY_NAME} failed" in result.stderr


def guarded() -> bool:
    """An operator, whom RBAC allows to edit namespaces, cannot take the label off (a dry run: nothing changes)."""
    command = ["kubectl", "label", "namespace", PROTECTED, "supply-chain.shipyard/enforce-", "--dry-run=server"]
    command += ["--as=operator", "--as-group=shipyard:cluster-operators"]
    result = run(*command, check=False, capture=True)
    return result.returncode != 0 and "ValidatingAdmissionPolicy 'protect-admission-control'" in result.stderr


def up() -> None:
    KUBECONFIG.parent.mkdir(exist_ok=True)
    manifest = kyverno_manifest()
    run("kind", "create", "cluster", "--name", CLUSTER, "--image", NODE_IMAGE, "--wait", "180s")
    # create, not apply: the CRDs are too large for apply's last-applied annotation
    run("kubectl", "create", "-f", str(manifest), capture=True)
    run("kubectl", "-n", "kyverno", "rollout", "status", "deployment", "--timeout=300s")
    for namespace in (PROTECTED, UNPROTECTED):
        run("kubectl", "create", "namespace", namespace)
    run("kubectl", "label", "namespace", PROTECTED, "supply-chain.shipyard/enforce=true")
    wait_until("the policy is installed", policy_applied)
    wait_until("the policy refuses a foreign image", enforcing)
    # Last: from here on, the label and Kyverno can only be changed as a platform admin (the tests impersonate one)
    run("kubectl", "apply", "-f", str(ACCESS), "-f", str(GUARD), capture=True)
    wait_until("the guard refuses to take the namespace label off", guarded)
    print(f"\nRun the tests with ADMISSION_KUBECONFIG={KUBECONFIG.relative_to(ROOT).as_posix()} pytest -m cluster -v")


def down() -> None:
    run("kind", "delete", "cluster", "--name", CLUSTER)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["up", "down"])
    {"up": up, "down": down}[parser.parse_args().action]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
