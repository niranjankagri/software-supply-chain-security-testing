"""VEX: which reported vulnerabilities do not affect the image, and why, in OpenVEX (https://openvex.dev).

A waiver says "affected, and we accept it until a date". A VEX statement says "not affected", with one of OpenVEX's
fixed justifications and a sentence a reviewer can check. The gate takes a finding with a matching ``not_affected``
statement out of the blocking and reported lists and shows it under its justification; every other status
(``affected``, ``fixed``, ``under_investigation``) changes nothing, so a VEX file can only explain, never hide.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from supplychain.model import Finding, PackageClass, normalise_name

CONTEXT = "https://openvex.dev/ns/v0.2.0"
STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


@dataclass(frozen=True)
class Statement:
    vulnerability: str
    product: str
    package: str  # the subcomponent's purl name, e.g. "mount" for pkg:deb/debian/mount
    ecosystem: str  # the subcomponent's purl type: "deb" for a base-image package, "pypi" for a library
    status: str
    justification: str | None
    impact: str | None

    def covers(self, finding: Finding) -> bool:
        """The same vulnerability (by any of its ids) in the same package of the same kind."""
        kind = PackageClass.BASE_IMAGE if self.ecosystem == "deb" else PackageClass.LIBRARY
        return (
            self.vulnerability in finding.ids
            and normalise_name(self.package) == normalise_name(finding.package)
            and finding.package_class is kind
        )


def _purl_name(purl: str) -> tuple[str, str]:
    """``pkg:deb/debian/mount?arch=amd64`` -> ("deb", "mount")."""
    if not purl.startswith("pkg:"):
        raise ValueError(f"not a package URL: {purl}")
    path = purl[4:].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0]
    kind, _, rest = path.partition("/")
    return kind, unquote(rest.rsplit("/", 1)[-1])


def parse(document: dict[str, Any], source: str = "VEX document") -> list[Statement]:
    """Reads an OpenVEX document; a statement OpenVEX would reject is refused here too, with its position."""
    if document.get("@context") != CONTEXT:
        raise ValueError(f"{source}: @context must be {CONTEXT}")
    for key in ("@id", "author", "timestamp", "statements"):
        if not document.get(key):
            raise ValueError(f"{source}: missing {key}")
    statements = []
    for number, item in enumerate(document["statements"], start=1):
        where = f"{source}, statement {number}"
        status = item.get("status")
        if status not in STATUSES:
            raise ValueError(f"{where}: status {status!r} is not one of {sorted(STATUSES)}")
        justification, impact = item.get("justification"), item.get("impact_statement")
        if status == "not_affected":
            # OpenVEX asks for one of the two; a reviewer needs both: the category and the reason in words
            if justification not in JUSTIFICATIONS:
                raise ValueError(f"{where}: not_affected needs a justification from {sorted(JUSTIFICATIONS)}")
            if not impact:
                raise ValueError(f"{where}: not_affected needs an impact_statement that says why")
        if status == "affected" and not item.get("action_statement"):
            raise ValueError(f"{where}: affected needs an action_statement")
        vulnerability = item.get("vulnerability", {}).get("name")
        if not vulnerability:
            raise ValueError(f"{where}: missing vulnerability.name")
        for product in item.get("products", []):
            subcomponents = product.get("subcomponents") or []
            if not subcomponents:
                raise ValueError(f"{where}: name the package (subcomponents), not only the image")
            for sub in subcomponents:
                ecosystem, package = _purl_name(sub["@id"])
                statements.append(
                    Statement(vulnerability, product["@id"], package, ecosystem, status, justification, impact)
                )
        if not item.get("products"):
            raise ValueError(f"{where}: missing products")
    return statements


def load(path: Path) -> list[Statement]:
    return parse(json.loads(path.read_text(encoding="utf-8")), str(path))


def not_affected(finding: Finding, statements: list[Statement]) -> Statement | None:
    return next((s for s in statements if s.status == "not_affected" and s.covers(finding)), None)


# --- Writing the document: one statement per reported vulnerability in an assessed package ------------------------

REPOSITORY = "niranjankagri/software-supply-chain-security-testing"
PRODUCT = f"pkg:oci/software-supply-chain-security-testing?repository_url=ghcr.io/{REPOSITORY}"
DOCUMENT_ID = f"https://github.com/{REPOSITORY}/blob/main/policies/vex/shipyard.openvex.json"
EVIDENCE = {"no-code", "programs-only"}


@dataclass(frozen=True)
class Assessment:
    """Why one base-image package cannot affect the service, whatever the vulnerability (assessments.toml)."""

    name: str
    evidence: str  # how the pipeline tests check it against the image: "no-code" or "programs-only"
    justification: str
    impact: str


def load_assessments(path: Path) -> list[Assessment]:
    assessments = [Assessment(**item) for item in tomllib.loads(path.read_text(encoding="utf-8"))["packages"]]
    for a in assessments:
        if a.evidence not in EVIDENCE or a.justification not in JUSTIFICATIONS or not a.impact:
            raise ValueError(f"{path}: {a.name}: evidence {sorted(EVIDENCE)}, an OpenVEX justification and an impact")
    return assessments


def document(
    assessments: list[Assessment], findings: Iterable[Finding], timestamp: str, version: int
) -> dict[str, Any]:
    """The OpenVEX document for these findings. Sorted and without per-statement times, so the same findings give
    the same statements, and a rerun changes nothing."""
    by_name = {normalise_name(a.name): a for a in assessments}
    pairs = {
        (finding.package, finding.vulnerability_id)
        for finding in findings
        if finding.package_class is PackageClass.BASE_IMAGE and normalise_name(finding.package) in by_name
    }
    statements = []
    for package, vulnerability in sorted(pairs):
        a = by_name[normalise_name(package)]
        statements.append(
            {
                "vulnerability": {"name": vulnerability},
                "products": [{"@id": PRODUCT, "subcomponents": [{"@id": f"pkg:deb/debian/{package}"}]}],
                "status": "not_affected",
                "justification": a.justification,
                "impact_statement": a.impact,
            }
        )
    return {
        "@context": CONTEXT,
        "@id": DOCUMENT_ID,
        "author": REPOSITORY,
        "timestamp": timestamp,
        "version": version,
        "statements": statements,
    }
