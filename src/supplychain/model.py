"""The value objects every other module works with: a vulnerability finding and an SBOM component.

Scanner reports (Trivy, Grype) and SBOM formats (CycloneDX, SPDX) are turned into these by adapters, so the policy
and the checks never depend on one tool's JSON layout. Swapping a scanner means writing one adapter, nothing else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum


class Severity(IntEnum):
    """Ordered, so a rule can say "HIGH or worse" as ``severity >= Severity.HIGH``."""

    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, text: str | None) -> Severity:
        """Reads a severity as the scanners write it ("HIGH", "High", "Negligible"); anything else is UNKNOWN."""
        name = (text or "").strip().upper()
        if name == "NEGLIGIBLE":  # Grype's word for what Trivy calls LOW
            return cls.LOW
        return cls.__members__.get(name, cls.UNKNOWN)


class PackageClass(StrEnum):
    """Where a vulnerable package comes from; the policy treats the two differently."""

    BASE_IMAGE = "base-image"  # came with the base image: Debian packages and the Python interpreter
    LIBRARY = "library"  # an application dependency (the Python packages from requirements.txt)


@dataclass(frozen=True)
class Finding:
    """One vulnerability in one installed package, as one scanner reported it."""

    vulnerability_id: str  # e.g. CVE-2024-34069 (or a GHSA id when no CVE exists)
    package: str
    installed_version: str
    fixed_version: str | None  # None: no fixed release exists yet
    severity: Severity
    package_class: PackageClass
    scanner: str  # "trivy" or "grype"
    aliases: frozenset[str] = field(default_factory=frozenset)  # other ids for the same advisory

    @property
    def has_fix(self) -> bool:
        return bool(self.fixed_version)

    @property
    def ids(self) -> frozenset[str]:
        """Every id this finding is known by; two scanners agree when their ids overlap."""
        return self.aliases | {self.vulnerability_id}

    def describe(self) -> str:
        fix = f"fixed in {self.fixed_version}" if self.fixed_version else "no fix yet"
        return (
            f"{self.vulnerability_id} {self.severity.name} in {self.package} {self.installed_version} "
            f"({self.package_class}, {fix})"
        )


@dataclass(frozen=True)
class Component:
    """One package an SBOM lists."""

    name: str
    version: str
    purl: str | None  # package URL, the component's unique id, e.g. pkg:pypi/werkzeug@3.1.9
    ecosystem: str | None = None  # the purl type: "pypi", "deb", ...
    licenses: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str | None, str, str]:
        """Identity for comparisons between SBOMs: ecosystem, normalised name, version."""
        return (self.ecosystem, normalise_name(self.name), self.version)


def normalise_name(name: str) -> str:
    """Python package names compare case-insensitively, with any run of - _ . as one "-" (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()
