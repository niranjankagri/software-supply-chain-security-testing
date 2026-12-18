"""Command line for the release pipeline: ``supplychain gate | sbom | provenance | rebuild``.

Every command prints its findings, appends Markdown to the GitHub job summary when run in Actions, and exits 1 when
the release must stop, so a workflow step fails exactly when a check fails.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from supplychain import provenance, reproducible, sbom, vex
from supplychain.policy import Policy
from supplychain.report import gate_markdown
from supplychain.scanners import load_report, merge

PASSED, BLOCKED = 0, 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="supplychain", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    gate = commands.add_parser("gate", help="block a release whose scan reports break the policy")
    gate.add_argument("--report", type=Path, action="append", required=True, help="Trivy or Grype JSON (repeatable)")
    gate.add_argument("--policy", type=Path, required=True)
    gate.add_argument("--title", default="Vulnerability gate")
    gate.add_argument("--today", type=date.fromisoformat, default=None, help="evaluate waivers on this date")
    gate.add_argument("--vex", type=Path, action="append", default=[], help="OpenVEX document (repeatable)")

    check = commands.add_parser("sbom", help="check SBOMs for completeness and against the pinned requirements")
    check.add_argument("--sbom", type=Path, action="append", required=True, help="CycloneDX or SPDX JSON (repeatable)")
    check.add_argument("--requirements", type=Path, required=True)

    verify = commands.add_parser("provenance", help="check verified attestations against the trusted builder")
    verify.add_argument("--verification", type=Path, required=True, help="gh attestation verify --format json")
    verify.add_argument("--repo", required=True, help="owner/name the release must come from")
    verify.add_argument("--workflow", required=True, help="e.g. .github/workflows/release.yml")
    verify.add_argument("--ref", default="refs/heads/main")
    verify.add_argument("--digest", required=True, help="the artifact's sha256 digest (with or without sha256:)")
    verify.add_argument("--commit", default=None, help="the commit the artifact must be built from")
    verify.add_argument("--requirements", type=Path, default=None, help="also check an attested SBOM against these")

    rebuild = commands.add_parser("rebuild", help="compare two builds of the same commit, file by file")
    rebuild.add_argument("first", type=Path, help="OCI layout of build 1 (buildx --output type=oci,tar=false)")
    rebuild.add_argument("second", type=Path, help="OCI layout of build 2")

    args = parser.parse_args(argv)
    handler = {"gate": _gate, "sbom": _sbom, "provenance": _provenance, "rebuild": _rebuild}[args.command]
    return handler(args)


def _gate(args: argparse.Namespace) -> int:
    reports = [load_report(path) for path in args.report]
    findings = merge([report.findings() for report in reports])
    statements = [statement for path in args.vex for statement in vex.load(path)]
    result = Policy.from_toml(args.policy).evaluate(findings, today=args.today or date.today(), vex=statements)
    _emit(gate_markdown(args.title, result, sorted({report.scanner for report in reports})))
    return PASSED if result.passed else BLOCKED


def _sbom(args: argparse.Namespace) -> int:
    documents = [sbom.load_sbom(path) for path in args.sbom]
    pins = sbom.read_pins(args.requirements)
    problems = []
    for document in documents:
        problems += [f"{document.format}: {p}" for p in sbom.minimum_elements(document)]
        problems += [f"{document.format}: {p}" for p in sbom.matches_pins(document, pins)]
    # Two formats of the same image must describe the same packages, OS packages included
    for other in documents[1:]:
        for ecosystem in ("pypi", "deb"):
            problems += sbom.same_packages(documents[0], other, ecosystem)
    lines = [f"## SBOM check: {'PASSED' if not problems else 'FAILED'}", ""]
    for document in documents:
        lines.append(
            f"- {document.format} for `{document.subject}`: {len(document.components)} components, "
            f"Python packages {document.package_versions('pypi')}"
        )
    lines += [""] + [f"- {p}" for p in problems]
    _emit("\n".join(lines) + "\n")
    return PASSED if not problems else BLOCKED


def _provenance(args: argparse.Namespace) -> int:
    attestations = provenance.parse_verification(json.loads(args.verification.read_text(encoding="utf-8")))
    builder = provenance.TrustedBuilder(repository=args.repo, workflow_path=args.workflow, ref=args.ref)
    digest = args.digest.removeprefix("sha256:")
    candidates = [a for a in attestations if a.predicate_type == provenance.SLSA_PROVENANCE_V1]
    problems = [] if candidates else ["no SLSA provenance attestation was verified"]
    # Trusted when at least one provenance attestation passes every check; otherwise report the first one's problems
    results = [provenance.check_provenance(a, builder, digest=digest, commit=args.commit) for a in candidates]
    if results and all(results):
        problems += results[0]
    if args.requirements is not None:
        attested = provenance.attested_sbom(attestations)
        if attested is None:
            problems.append("no CycloneDX SBOM attestation was verified")
        else:
            document = sbom.CycloneDxLoader.load(attested)
            problems += sbom.matches_pins(document, sbom.read_pins(args.requirements))
    trusted = next((a for a, r in zip(candidates, results, strict=True) if not r), None)
    lines = [f"## Provenance check: {'PASSED' if not problems else 'FAILED'}", ""]
    if trusted is not None:
        lines += [
            f"- Artifact `sha256:{digest}`",
            f"- Built by `{trusted.certificate.get('buildSignerURI')}`",
            f"- From commit `{trusted.certificate.get('sourceRepositoryDigest')}`, run {trusted.run_url}",
        ]
    lines += [f"- {p}" for p in problems]
    _emit("\n".join(lines) + "\n")
    return PASSED if not problems else BLOCKED


def _rebuild(args: argparse.Namespace) -> int:
    comparison = reproducible.compare(reproducible.read_image(args.first), reproducible.read_image(args.second))
    _emit(comparison.markdown())
    return PASSED if comparison.identical else BLOCKED


def _emit(markdown: str) -> None:
    """Prints the result, and adds it to the job summary page when running in GitHub Actions."""
    print(markdown)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as file:
            file.write(markdown + "\n")


if __name__ == "__main__":
    sys.exit(main())
