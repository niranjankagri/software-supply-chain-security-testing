"""Verifies a published release the way a consumer would, then checks that tampered or foreign artifacts are refused.

    python scripts/verify_release.py --image ghcr.io/OWNER/REPO --digest sha256:... --commit SHA \
        --evidence release-evidence.tar.gz --repo OWNER/REPO

Needs the GitHub CLI (`gh`, logged in or with GH_TOKEN) and, for a private package, `docker login ghcr.io`.
Every check has an expected outcome; the negative ones pass only when verification is refused. Exits 1 when any
check does not behave as expected, and writes the table to the GitHub job summary.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from supplychain.cli import main as supplychain

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/release.yml"
CYCLONEDX = "https://cyclonedx.org/bom"
# An image this repository never built: the official Python base image it builds on (pinned in app/Dockerfile)
FOREIGN_IMAGE = "oci://docker.io/library/python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"


@dataclass(frozen=True)
class Check:
    case: str  # the test case id in docs/manual-test-cases.md
    title: str
    expect_trusted: bool
    run: Callable[[], bool]  # True: verification succeeded


def gh_verify(subject: str, repo: str, *extra: str, output: Path | None = None) -> bool:
    command = ["gh", "attestation", "verify", subject, "--repo", repo, "--format", "json", *extra]
    result = subprocess.run(command, capture_output=True, text=True)
    if output is not None and result.returncode == 0:
        output.write_text(result.stdout, encoding="utf-8")
    if result.returncode != 0:
        print(f"  gh: {(result.stderr or result.stdout).strip().splitlines()[-1:]}")
    return result.returncode == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True, help="ghcr.io/owner/repo (no tag)")
    parser.add_argument("--digest", required=True, help="sha256:...")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--evidence", type=Path, required=True, help="the attested release-evidence archive")
    parser.add_argument("--repo", required=True, help="owner/name")
    args = parser.parse_args()

    image = f"oci://{args.image}@{args.digest}"
    work = Path(tempfile.mkdtemp(prefix="verify-"))
    provenance, sbom, combined = work / "provenance.json", work / "sbom.json", work / "combined.json"
    signer = f"{args.repo}/{WORKFLOW}"
    pinned = ("--signer-workflow", signer, "--source-ref", "refs/heads/main", "--deny-self-hosted-runners")

    def policy(*extra: str, in_summary: bool = True) -> bool:
        """Our provenance policy on what gh verified (TC-613, TC-620)."""
        both = json.loads(provenance.read_text(encoding="utf-8")) + json.loads(sbom.read_text(encoding="utf-8"))
        combined.write_text(json.dumps(both), encoding="utf-8")
        base = ["provenance", "--verification", str(combined), "--repo", args.repo, "--workflow", WORKFLOW]
        # An expected failure stays out of the job summary: the table below reports it
        summary = os.environ.pop("GITHUB_STEP_SUMMARY", None) if not in_summary else None
        try:
            return supplychain([*base, "--digest", args.digest, *extra]) == 0
        finally:
            if summary is not None:
                os.environ["GITHUB_STEP_SUMMARY"] = summary

    def tampered_evidence() -> bool:
        copy = work / args.evidence.name
        shutil.copyfile(args.evidence, copy)
        data = bytearray(copy.read_bytes())
        data[len(data) // 2] ^= 0x01  # one bit in the middle of the archive
        copy.write_bytes(bytes(data))
        return gh_verify(str(copy), args.repo)

    checks = [
        Check(
            "TC-611",
            "Image provenance: signed by release.yml on main, GitHub-hosted runner",
            True,
            lambda: gh_verify(image, args.repo, *pinned, output=provenance),
        ),
        Check(
            "TC-612",
            "Image SBOM attestation (CycloneDX)",
            True,
            lambda: gh_verify(image, args.repo, "--predicate-type", CYCLONEDX, output=sbom),
        ),
        Check(
            "TC-613",
            "Provenance policy: workflow, ref, runner, commit, digest; attested SBOM matches the pins",
            True,
            lambda: policy("--commit", args.commit, "--requirements", str(ROOT / "app" / "requirements.txt")),
        ),
        Check(
            "TC-614",
            "Attestation read from the registry instead of the GitHub API",
            True,
            lambda: gh_verify(image, args.repo, "--bundle-from-oci", *pinned),
        ),
        Check(
            "TC-615",
            "Release evidence archive provenance",
            True,
            lambda: gh_verify(str(args.evidence), args.repo, *pinned),
        ),
        Check("TC-616", "Evidence archive with one bit changed", False, tampered_evidence),
        Check(
            "TC-617",
            "Image signed by another workflow (ci.yml) is required",
            False,
            lambda: gh_verify(image, args.repo, "--signer-workflow", f"{args.repo}/.github/workflows/ci.yml"),
        ),
        Check("TC-618", "Image claimed by another repository", False, lambda: gh_verify(image, "cli/cli")),
        Check(
            "TC-619",
            "An image this repository never built (the base image)",
            False,
            lambda: gh_verify(FOREIGN_IMAGE, args.repo),
        ),
        Check(
            "TC-620",
            "Provenance policy expecting another commit",
            False,
            lambda: policy("--commit", "0" * 40, in_summary=False),
        ),
    ]

    rows, failures = [], 0
    for check in checks:
        print(f"{check.case} {check.title}", flush=True)
        trusted = check.run()
        ok = trusted == check.expect_trusted
        failures += not ok
        expected, actual = ("verified" if check.expect_trusted else "refused"), ("verified" if trusted else "refused")
        rows.append(f"| {check.case} | {check.title} | {expected} | {actual} | {'PASS' if ok else 'FAIL'} |")

    table = "\n".join(
        [
            f"## Release verification: {'PASSED' if not failures else 'FAILED'}",
            "",
            f"Image `{args.image}@{args.digest}`, commit `{args.commit}`",
            "",
            "| Case | Check | Expected | Actual | Result |",
            "|---|---|---|---|---|",
            *rows,
            "",
        ]
    )
    print(table)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(table + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
