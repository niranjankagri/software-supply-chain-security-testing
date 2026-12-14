"""SBOMs (CycloneDX and SPDX JSON) as one ``Sbom`` object, and the checks the release pipeline runs on them.

An SBOM is only useful if it is complete and true, so the checks ask concrete questions:
- does it have the minimum elements (who made it, when, a unique id per component, dependency relationships)?
- does it list exactly the Python packages requirements.txt pins, at the pinned versions, and nothing else?
- do the CycloneDX and the SPDX document of the same image describe the same application packages?
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from supplychain.model import Component, normalise_name

# A requirements line "name==version" (hash lines and comments are skipped)
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")
_PURL_TYPE = re.compile(r"^pkg:([a-z0-9.+-]+)/")


class UnknownSbomFormatError(ValueError):
    """The file is JSON, but neither CycloneDX nor SPDX."""


@dataclass(frozen=True)
class Sbom:
    """What the checks need from an SBOM, whatever its format."""

    format: str  # "CycloneDX 1.7", "SPDX-2.3"
    subject: str  # what the SBOM describes, e.g. the image name
    created: str | None  # timestamp
    authors: tuple[str, ...]  # the tool(s) or organisation that wrote it
    components: tuple[Component, ...]
    relationship_count: int  # dependency relationships between components

    def packages(self, ecosystem: str) -> list[Component]:
        """The components of one ecosystem ("pypi", "deb"), sorted by name."""
        return sorted((c for c in self.components if c.ecosystem == ecosystem), key=lambda c: normalise_name(c.name))

    def package_versions(self, ecosystem: str) -> dict[str, str]:
        return {normalise_name(c.name): c.version for c in self.packages(ecosystem)}


class SbomLoader(Protocol):
    @staticmethod
    def recognises(data: dict[str, Any]) -> bool: ...

    @staticmethod
    def load(data: dict[str, Any]) -> Sbom: ...


class CycloneDxLoader:
    @staticmethod
    def recognises(data: dict[str, Any]) -> bool:
        return data.get("bomFormat") == "CycloneDX"

    @staticmethod
    def load(data: dict[str, Any]) -> Sbom:
        metadata = data.get("metadata") or {}
        tools = metadata.get("tools") or {}
        # CycloneDX 1.5+ writes tools as {"components": [...]}; older versions as a plain list
        tool_list = tools.get("components", []) if isinstance(tools, dict) else tools
        authors = tuple(f"{t.get('name')} {t.get('version', '')}".strip() for t in tool_list)
        authors += tuple(a.get("name", "") for a in metadata.get("authors") or [])
        components = tuple(
            Component(
                name=item.get("name", ""),
                version=item.get("version", ""),
                purl=item.get("purl"),
                ecosystem=_ecosystem(item.get("purl")),
                licenses=tuple(_cyclonedx_licenses(item)),
            )
            for item in data.get("components") or []
            if item.get("type") != "file"  # Syft can list files too; the checks are about packages
        )
        relationships = sum(len(d.get("dependsOn") or []) for d in data.get("dependencies") or [])
        subject = (metadata.get("component") or {}).get("name", "")
        return Sbom(
            format=f"CycloneDX {data.get('specVersion')}",
            subject=subject,
            created=metadata.get("timestamp"),
            authors=tuple(a for a in authors if a),
            components=components,
            relationship_count=relationships,
        )


class SpdxLoader:
    @staticmethod
    def recognises(data: dict[str, Any]) -> bool:
        return str(data.get("spdxVersion", "")).startswith("SPDX-")

    @staticmethod
    def load(data: dict[str, Any]) -> Sbom:
        creation = data.get("creationInfo") or {}
        components = []
        for package in data.get("packages") or []:
            purl = next(
                (
                    ref["referenceLocator"]
                    for ref in package.get("externalRefs") or []
                    if ref.get("referenceType") == "purl"
                ),
                None,
            )
            declared = package.get("licenseDeclared")
            components.append(
                Component(
                    name=package.get("name", ""),
                    version=package.get("versionInfo", ""),
                    purl=purl,
                    ecosystem=_ecosystem(purl),
                    licenses=(declared,) if declared and declared != "NOASSERTION" else (),
                )
            )
        relationships = sum(
            1 for r in data.get("relationships") or [] if r.get("relationshipType") in {"DEPENDS_ON", "DEPENDENCY_OF"}
        )
        return Sbom(
            format=str(data.get("spdxVersion")),
            subject=data.get("name", ""),
            created=creation.get("created"),
            authors=tuple(creation.get("creators") or ()),
            components=tuple(components),
            relationship_count=relationships,
        )


_LOADERS: tuple[type[SbomLoader], ...] = (CycloneDxLoader, SpdxLoader)


def load_sbom(path: Path) -> Sbom:
    """Reads a CycloneDX or SPDX JSON SBOM (Factory: the format is recognised from the content)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for loader in _LOADERS:
        if loader.recognises(data):
            return loader.load(data)
    raise UnknownSbomFormatError(f"{path}: not a CycloneDX or SPDX JSON document")


def read_pins(requirements: Path) -> dict[str, str]:
    """The name==version pins of a requirements file, names normalised (PEP 503)."""
    pins = {}
    for line in requirements.read_text(encoding="utf-8").splitlines():
        match = _PIN.match(line)
        if match:
            pins[normalise_name(match.group(1))] = match.group(2)
    return pins


# --- Checks: each returns a list of problems; an empty list means the check passed ---------------------------------


def minimum_elements(sbom: Sbom) -> list[str]:
    """The minimum elements of an SBOM (NTIA): author, timestamp, and per component a name, a version and a unique
    id (purl), plus dependency relationships. Operating-system components without a purl are allowed: Syft lists the
    OS itself that way."""
    problems = []
    if not sbom.created:
        problems.append("no timestamp")
    if not sbom.authors:
        problems.append("no author or tool")
    if not sbom.subject:
        problems.append("does not name what it describes")
    if not sbom.components:
        problems.append("lists no components")
    for component in sbom.components:
        if not component.name or not component.version:
            problems.append(f"component without name or version: {component}")
        elif component.purl is None and component.ecosystem is None and not _is_operating_system(component):
            problems.append(f"{component.name} {component.version} has no package URL")
    if sbom.relationship_count == 0:
        problems.append("no dependency relationships")
    return problems


def matches_pins(sbom: Sbom, pins: dict[str, str]) -> list[str]:
    """The SBOM's Python packages are exactly the pinned ones: none missing, none at another version, none extra."""
    listed = sbom.package_versions("pypi")
    problems = []
    for name, version in sorted(pins.items()):
        if name not in listed:
            problems.append(f"{name}=={version} is pinned but not in the SBOM")
        elif listed[name] != version:
            problems.append(f"{name} is pinned at {version} but the SBOM lists {listed[name]}")
    problems += [
        f"{name} {version} is in the SBOM but not pinned"
        for name, version in sorted(listed.items())
        if name not in pins
    ]
    return problems


def same_packages(first: Sbom, second: Sbom, ecosystem: str) -> list[str]:
    """Two SBOMs of the same artifact (e.g. CycloneDX and SPDX) list the same packages of one ecosystem."""
    a, b = first.package_versions(ecosystem), second.package_versions(ecosystem)
    problems = [f"only in {first.format}: {n} {v}" for n, v in sorted(a.items()) if b.get(n) != v]
    problems += [f"only in {second.format}: {n} {v}" for n, v in sorted(b.items()) if a.get(n) != v]
    return problems


def _ecosystem(purl: str | None) -> str | None:
    match = _PURL_TYPE.match(purl or "")
    return match.group(1) if match else None


def _cyclonedx_licenses(item: dict[str, Any]) -> list[str]:
    names = []
    for entry in item.get("licenses") or []:
        if "expression" in entry:
            names.append(entry["expression"])
        else:
            license_ = entry.get("license") or {}
            names.append(license_.get("id") or license_.get("name") or "")
    return [n for n in names if n]


def _is_operating_system(component: Component) -> bool:
    # Syft lists the distribution itself ("debian 13.8") as a component without a purl
    return component.name.lower() in {"debian", "ubuntu", "alpine", "wolfi", "rhel", "centos"}
