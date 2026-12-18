"""A small client for the test cluster: deploys things with kubectl and reads Kyverno's answer."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any

POLICY_NAME = "require-release-provenance"
GUARD_NAME = "protect-admission-control"


@dataclass(frozen=True)
class Person:
    """Someone from policies/admission/access.yaml. The test cluster's admin acts as them by impersonation."""

    user: str
    group: str

    @property
    def args(self) -> tuple[str, str]:
        return f"--as={self.user}", f"--as-group={self.group}"


APP_TEAM = Person("app-team", "shipyard:deployers")
OPERATOR = Person("operator", "shipyard:cluster-operators")
PLATFORM_ADMIN = Person("platform-admin", "shipyard:platform-admins")


@dataclass(frozen=True)
class Answer:
    """What the API server said to a request."""

    admitted: bool
    message: str

    def refused_by(self, policy: str = POLICY_NAME) -> bool:
        """Refused by this policy's decision, not by a typo, a timeout or a webhook that cannot be reached."""
        return not self.admitted and f"Policy {policy} failed" in self.message

    def forbidden_by_rbac(self, person: Person) -> bool:
        """Refused by RBAC: the API server never got as far as admission."""
        return not self.admitted and f'User "{person.user}" cannot' in self.message

    @property
    def refused_by_guard(self) -> bool:
        """Refused by protect-admission-control.yaml, the built-in policy that guards the image policy."""
        return not self.admitted and f"ValidatingAdmissionPolicy '{GUARD_NAME}'" in self.message

    @property
    def signer_found(self) -> str | None:
        """The identity in the image's certificate, when Kyverno found a valid signature by somebody else."""
        found = re.search(r'got "([^"]+)"', self.message)
        return found.group(1) if found else None


class Cluster:
    def __init__(self, kubeconfig: str) -> None:
        self._env = {**os.environ, "KUBECONFIG": kubeconfig}

    def kubectl(self, *args: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(["kubectl", *args], env=self._env, input=stdin, capture_output=True, text=True)
        if check and result.returncode != 0:
            raise AssertionError(f"kubectl {' '.join(args)}: {result.stderr.strip()}")
        return result

    def ask(self, *args: str, stdin: str | None = None) -> Answer:
        """Sends a request that the policy decides on. A slow registry or Sigstore call is asked again: the webhook
        fails closed, so a timeout refuses the request too, but it is no decision about the image."""
        for attempt in range(4):
            result = self.kubectl(*args, stdin=stdin, check=False)
            answer = Answer(result.returncode == 0, result.stderr.strip())
            undecided = "failed calling webhook" in answer.message or "context deadline exceeded" in answer.message
            if not undecided:
                break
            time.sleep(5 * (attempt + 1))
        return answer

    def create(self, resource: dict[str, Any], namespace: str, *, dry_run: bool = False) -> Answer:
        extra = ["--dry-run=server"] if dry_run else []
        return self.ask("-n", namespace, "create", "-f", "-", *extra, stdin=json.dumps(resource))

    def get(self, kind: str, name: str, namespace: str) -> dict[str, Any]:
        return json.loads(self.kubectl("-n", namespace, "get", kind, name, "-o", "json").stdout)

    def wait_ready(self, name: str, namespace: str) -> None:
        self.kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=120s")


# --- Builders: the smallest valid resources, each test changes only what it is about -------------------------------


def container(image: str, name: str = "app", **extra: Any) -> dict[str, Any]:
    return {"name": name, "image": image, **extra}


def pod_spec(image: str, *, sidecar: str | None = None, init: str | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {"containers": [container(image)]}
    if sidecar:
        spec["containers"].append(container(sidecar, "sidecar"))
    if init:
        spec["initContainers"] = [container(init, "init")]
    return spec


def pod(name: str, image: str, **spec: Any) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": pod_spec(image, **spec)}


def deployment(name: str, image: str) -> dict[str, Any]:
    labels = {"app": name}
    template = {"metadata": {"labels": labels}, "spec": pod_spec(image)}
    spec = {"selector": {"matchLabels": labels}, "template": template}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name}, "spec": spec}


def cron_job(name: str, image: str) -> dict[str, Any]:
    job = {"spec": {"template": {"spec": {**pod_spec(image), "restartPolicy": "Never"}}}}
    spec = {"schedule": "0 3 * * *", "jobTemplate": job}
    return {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": name}, "spec": spec}
