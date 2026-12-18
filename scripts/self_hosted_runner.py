"""Starts a throwaway self-hosted GitHub Actions runner for one job of admission-fixture-runner.yml, then it is gone.

    # 1. In the repository: Settings > Actions > Runners > New self-hosted runner, copy the token from the
    #    ./config.sh line (valid for one hour). Do not paste it into a file.
    # 2. With Docker running:
    python scripts/self_hosted_runner.py            # asks for the token, without echoing it
    # 3. Start the workflow:  gh workflow run admission-fixture-runner.yml -f runner=self-hosted

The runner is ephemeral: it takes one job, deregisters itself and the container is removed. It listens only for
the label shipyard-fixture, which only that workflow asks for. It talks to the Docker daemon of this machine (to build
and push the image), so run it only for this one job and watch it finish.
"""

from __future__ import annotations

import getpass
import os
import subprocess
import sys

REPOSITORY = "niranjankagri/software-supply-chain-security-testing"
# Update the version and its digest together (GitHub's actions/runner releases; the image is on ghcr.io)
RUNNER_IMAGE = (
    "ghcr.io/actions/actions-runner:2.339.1@sha256:c42d2486c3e48af611257202bf1616cceaa916d5b56d5a1c84a5a138d206e84f"
)
LABEL = "shipyard-fixture"


def main() -> int:
    token = os.environ.get("RUNNER_TOKEN") or getpass.getpass("Runner registration token: ")
    if not token.strip():
        print("No token given.", file=sys.stderr)
        return 1
    script = (
        f'./config.sh --url https://github.com/{REPOSITORY} --token "$RUNNER_TOKEN" --name {LABEL} '
        f"--labels {LABEL} --ephemeral --unattended --disableupdate && ./run.sh"
    )
    command = [
        "docker", "run", "--rm", "--name", LABEL,
        # root inside the container: the Docker socket of Docker Desktop belongs to root
        "--user", "root", "--env", "RUNNER_ALLOW_RUNASROOT=1",
        "--env", "RUNNER_TOKEN",  # passed from this process's environment, never on the command line
        "--volume", "/var/run/docker.sock:/var/run/docker.sock",
        RUNNER_IMAGE, "bash", "-c", script,
    ]  # fmt: skip
    return subprocess.run(command, env={**os.environ, "RUNNER_TOKEN": token.strip()}).returncode


if __name__ == "__main__":
    sys.exit(main())
