"""Adapters from scanner reports (Trivy JSON, Grype JSON) to Finding objects.

Each adapter knows one tool's layout; ``load_report`` recognises which tool wrote a file. The rest of the code
(policy, gate, comparisons) only sees ``Finding``. Two scanners are used on purpose: they use different
vulnerability databases, so the pipeline tests can check that both find the planted vulnerabilities (TC-506)
instead of trusting one tool.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol

from supplychain.model import Finding, PackageClass, Severity, normalise_name

# Grype's artifact types that the base image brings: OS packages, and "binary" (Grype finds the Python interpreter
# itself by looking at the executable). Everything else is an application library.
_BASE_IMAGE_TYPES = frozenset({"deb", "rpm", "apk", "alpm", "portage", "binary"})


class UnknownReportFormatError(ValueError):
    """The file is JSON, but neither a Trivy nor a Grype report."""


class ScannerReport(Protocol):
    """What every adapter offers: the tool's name and its findings."""

    scanner: str

    def findings(self) -> list[Finding]: ...


class TrivyReport:
    """Trivy's JSON report (``trivy image|sbom --format json``): Results[] per target, each with a Class."""

    scanner = "trivy"

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    @staticmethod
    def recognises(data: dict[str, Any]) -> bool:
        return "SchemaVersion" in data and "Results" in data

    def findings(self) -> list[Finding]:
        found: list[Finding] = []
        for result in self._data.get("Results") or []:
            # "os-pkgs": Debian packages; "lang-pkgs": Python packages (and other languages)
            package_class = PackageClass.BASE_IMAGE if result.get("Class") == "os-pkgs" else PackageClass.LIBRARY
            # Trivy writes null, not [], for a target without vulnerabilities
            for vulnerability in result.get("Vulnerabilities") or []:
                found.append(
                    Finding(
                        vulnerability_id=vulnerability["VulnerabilityID"],
                        package=vulnerability["PkgName"],
                        installed_version=vulnerability["InstalledVersion"],
                        fixed_version=vulnerability.get("FixedVersion") or None,
                        severity=Severity.parse(vulnerability.get("Severity")),
                        package_class=package_class,
                        scanner=self.scanner,
                        aliases=frozenset(vulnerability.get("VendorIDs") or ()),
                    )
                )
        return _unique(found)


class GrypeReport:
    """Grype's JSON report (``grype ... -o json``): matches[], each a vulnerability on an artifact."""

    scanner = "grype"

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    @staticmethod
    def recognises(data: dict[str, Any]) -> bool:
        return "matches" in data and data.get("descriptor", {}).get("name") == "grype"

    def findings(self) -> list[Finding]:
        found: list[Finding] = []
        for match in self._data.get("matches") or []:
            vulnerability = match["vulnerability"]
            artifact = match["artifact"]
            fix = vulnerability.get("fix") or {}
            # Only a "fixed" state means a fixed release exists; "not-fixed", "wont-fix" and "unknown" do not
            fixed = ", ".join(fix.get("versions") or []) if fix.get("state") == "fixed" else ""
            # Grype often reports the GHSA id and lists the CVE under relatedVulnerabilities: keep both
            related = frozenset(item["id"] for item in match.get("relatedVulnerabilities") or [])
            found.append(
                Finding(
                    vulnerability_id=vulnerability["id"],
                    package=artifact["name"],
                    installed_version=artifact["version"],
                    fixed_version=fixed or None,
                    severity=Severity.parse(vulnerability.get("severity")),
                    package_class=PackageClass.BASE_IMAGE
                    if artifact.get("type") in _BASE_IMAGE_TYPES
                    else PackageClass.LIBRARY,
                    scanner=self.scanner,
                    aliases=related - {vulnerability["id"]},
                )
            )
        return _unique(found)


# The adapters load_report tries, in order (Factory: the caller never names the tool)
_ADAPTERS: tuple[type[TrivyReport] | type[GrypeReport], ...] = (TrivyReport, GrypeReport)


def load_report(path: Path) -> ScannerReport:
    """Reads a scanner report and returns the adapter for the tool that wrote it."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for adapter in _ADAPTERS:
        if adapter.recognises(data):
            return adapter(data)
    raise UnknownReportFormatError(f"{path}: not a Trivy or Grype JSON report")


def merge(reports: list[list[Finding]]) -> list[Finding]:
    """One finding per advisory and package version across scanners.

    Trivy may call an advisory CVE-2024-1135 where Grype calls it GHSA-w3h3-4rj7-4ph4; both list the other id as an
    alias, so findings whose ids overlap on the same package version are one finding. The first report wins.
    """
    merged: list[Finding] = []
    for finding in (f for report in reports for f in report):
        same_package = (normalise_name(finding.package), finding.installed_version)
        if not any(
            (normalise_name(kept.package), kept.installed_version) == same_package and kept.ids & finding.ids
            for kept in merged
        ):
            merged.append(finding)
    return sorted(merged, key=lambda f: (-f.severity, f.package, f.vulnerability_id))


def _unique(findings: list[Finding]) -> list[Finding]:
    """One finding per vulnerability and package version: a package seen in two places is reported once."""
    seen: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        seen.setdefault((finding.vulnerability_id, finding.package, finding.installed_version), finding)
    return sorted(seen.values(), key=lambda f: (-f.severity, f.package, f.vulnerability_id))
