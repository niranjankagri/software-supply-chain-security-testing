"""Build provenance: what an attestation claims, and whether that matches how a release must be built.

``gh attestation verify`` checks the cryptography: the Sigstore signature, the certificate chain, the transparency
log entry, and (with ``--repo``) that the signing workflow belongs to the repository. By default it accepts an
attestation signed by *any* workflow of the repository, on *any* branch. This module adds the release policy on
top: the artifact must come from the release workflow, on main, on a GitHub-hosted runner, at the expected commit.

Input: the JSON ``gh attestation verify --format json`` prints (a list of verified attestations).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
CYCLONEDX_BOM = "https://cyclonedx.org/bom"


@dataclass(frozen=True)
class TrustedBuilder:
    """How a release must be built: which repository, workflow file and git ref, on which kind of runner."""

    repository: str  # owner/name
    workflow_path: str  # .github/workflows/release.yml
    ref: str = "refs/heads/main"
    runner_environment: str = "github-hosted"  # a self-hosted runner could be anyone's machine

    @property
    def repository_url(self) -> str:
        return f"https://github.com/{self.repository}"

    @property
    def signer_uri(self) -> str:
        """The identity Sigstore's certificate carries for this workflow at this ref."""
        return f"{self.repository_url}/{self.workflow_path}@{self.ref}"


@dataclass(frozen=True)
class Attestation:
    """One verified attestation: the signed statement's claims and the signing certificate's identity."""

    predicate_type: str
    subjects: dict[str, str]  # subject name -> sha256 hex digest
    predicate: dict[str, Any]
    certificate: dict[str, Any]

    @classmethod
    def from_verification(cls, item: dict[str, Any]) -> Attestation:
        result = item["verificationResult"]
        statement = result["statement"]
        return cls(
            predicate_type=statement.get("predicateType", ""),
            subjects={s["name"]: s.get("digest", {}).get("sha256", "") for s in statement.get("subject", [])},
            predicate=statement.get("predicate") or {},
            certificate=(result.get("signature") or {}).get("certificate") or {},
        )

    # --- claims inside the SLSA provenance predicate (written by the build, signed with the certificate) ---------

    @property
    def workflow(self) -> dict[str, Any]:
        workflow = self.predicate.get("buildDefinition", {}).get("externalParameters", {}).get("workflow", {})
        return dict(workflow)

    @property
    def source_commit(self) -> str | None:
        dependencies = self.predicate.get("buildDefinition", {}).get("resolvedDependencies") or []
        commits = [str(d["digest"]["gitCommit"]) for d in dependencies if "gitCommit" in d.get("digest", {})]
        return commits[0] if commits else None

    @property
    def runner_environment(self) -> str | None:
        github = self.predicate.get("buildDefinition", {}).get("internalParameters", {}).get("github", {})
        return _text(github.get("runner_environment"))

    @property
    def run_url(self) -> str | None:
        return _text(self.predicate.get("runDetails", {}).get("metadata", {}).get("invocationId"))


def parse_verification(data: list[dict[str, Any]]) -> list[Attestation]:
    """The attestations in ``gh attestation verify --format json`` output."""
    return [Attestation.from_verification(item) for item in data]


def check_provenance(
    attestation: Attestation, builder: TrustedBuilder, *, digest: str, commit: str | None
) -> list[str]:
    """Problems with one provenance attestation for an artifact with this sha256 digest; empty means trusted.

    Checks both the predicate (what the build says about itself) and the certificate (what Sigstore vouched for
    when it signed), and that the two agree.
    """
    problems = []
    if attestation.predicate_type != SLSA_PROVENANCE_V1:
        problems.append(f"predicate type is {attestation.predicate_type}, not SLSA provenance v1")
    if digest not in attestation.subjects.values():
        problems.append(f"the attestation does not name an artifact with digest sha256:{digest}")

    workflow = attestation.workflow
    if workflow.get("repository") != builder.repository_url:
        problems.append(f"built from {workflow.get('repository')}, not {builder.repository_url}")
    if workflow.get("path") != builder.workflow_path:
        problems.append(f"built by workflow {workflow.get('path')}, not {builder.workflow_path}")
    if workflow.get("ref") != builder.ref:
        problems.append(f"built from ref {workflow.get('ref')}, not {builder.ref}")
    if attestation.runner_environment != builder.runner_environment:
        problems.append(f"built on a {attestation.runner_environment} runner, not {builder.runner_environment}")

    # The certificate is issued by Sigstore from GitHub's OIDC token: the build cannot write these values itself
    signer = attestation.certificate.get("buildSignerURI")
    if signer != builder.signer_uri:
        problems.append(f"signed by {signer}, not {builder.signer_uri}")
    certified_commit = attestation.certificate.get("sourceRepositoryDigest")
    if attestation.source_commit != certified_commit:
        problems.append(f"the predicate names commit {attestation.source_commit}, the certificate {certified_commit}")
    if commit is not None and certified_commit != commit:
        problems.append(f"built from commit {certified_commit}, expected {commit}")
    return problems


def _text(value: Any) -> str | None:
    return None if value is None else str(value)


def attested_sbom(attestations: list[Attestation]) -> dict[str, Any] | None:
    """The CycloneDX SBOM carried by an SBOM attestation (its predicate is the SBOM document itself)."""
    return next((a.predicate for a in attestations if a.predicate_type == CYCLONEDX_BOM), None)
