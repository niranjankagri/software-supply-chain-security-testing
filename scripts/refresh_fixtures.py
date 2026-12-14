"""Rebuilds tests/fixtures from real scanner output, trimmed to a reviewable size.

The unit tests run on these fixtures, so they need no Docker and no network. Each fixture is real output from
scripts/scan_images.py (or `gh attestation verify`), cut down to a few representative entries:

    python scripts/scan_images.py && python scripts/refresh_fixtures.py

Trimming keeps the structure the adapters read and drops long text (descriptions, references, CVSS vectors).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
# Debian packages kept in the SBOM fixtures: a library, a tool, and one whose source package has another name
KEEP_DEBIAN = {"libc6", "openssl", "tar"}
# A real, public release with a provenance attestation, used for the provenance fixture (see tests/fixtures/README.md)
GH_RELEASE = ("cli/cli", "v2.107.0", "gh_2.107.0_linux_amd64.tar.gz")


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def save(name: str, data: Any) -> None:
    (FIXTURES / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print("wrote", name)


def pick_examples(items: list[Any], kind: Any) -> list[Any]:
    """The first item of each kind (sorted input, so the choice is stable between refreshes)."""
    chosen: dict[Any, Any] = {}
    for item in items:
        chosen.setdefault(kind(item), item)
    return list(chosen.values())


def trim_trivy(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    for result in report.get("Results") or []:
        vulnerabilities = sorted(
            result.get("Vulnerabilities") or [], key=lambda v: (v["PkgName"], v["VulnerabilityID"])
        )
        if result.get("Class") == "os-pkgs":  # keep one of each severity/fix combination
            vulnerabilities = pick_examples(vulnerabilities, lambda v: (v["Severity"], bool(v.get("FixedVersion"))))
        kept = [
            {
                k: v
                for k, v in vulnerability.items()
                if k not in {"Description", "References", "CVSS", "Layer", "DataSource"}
            }
            for vulnerability in vulnerabilities
        ]
        # "Packages" (every installed package, ~260 KB) is not read by the adapter
        rest = {k: v for k, v in result.items() if k not in {"Vulnerabilities", "Packages"}}
        results.append({**rest, "Vulnerabilities": kept or None})
    return {
        "SchemaVersion": report["SchemaVersion"],
        "Trivy": report.get("Trivy"),
        "ArtifactName": report.get("ArtifactName"),
        "ArtifactType": report.get("ArtifactType"),
        "Results": results,
    }


def trim_grype(report: dict[str, Any]) -> dict[str, Any]:
    matches = sorted(
        report["matches"], key=lambda m: (m["artifact"]["type"], m["artifact"]["name"], m["vulnerability"]["id"])
    )
    libraries = [m for m in matches if m["artifact"]["type"] == "python"]
    others = pick_examples(
        [m for m in matches if m["artifact"]["type"] != "python"],
        lambda m: (m["artifact"]["type"], m["vulnerability"]["severity"], m["vulnerability"]["fix"]["state"]),
    )
    trimmed = []
    for match in libraries + others:
        vulnerability = {k: match["vulnerability"].get(k) for k in ("id", "dataSource", "namespace", "severity", "fix")}
        artifact = {k: match["artifact"].get(k) for k in ("id", "name", "version", "type", "language", "purl")}
        related = [
            {k: r.get(k) for k in ("id", "dataSource", "namespace", "severity")}
            for r in match.get("relatedVulnerabilities") or []
        ]
        trimmed.append({"vulnerability": vulnerability, "relatedVulnerabilities": related, "artifact": artifact})
    return {"matches": trimmed, "descriptor": {k: report["descriptor"].get(k) for k in ("name", "version")}}


def keep_component(name: str, purl: str | None) -> bool:
    return (purl or "").startswith("pkg:pypi/") or name in KEEP_DEBIAN


def trim_cyclonedx(bom: dict[str, Any]) -> dict[str, Any]:
    components = []
    for component in bom["components"]:
        if component.get("type") == "operating-system" or keep_component(component["name"], component.get("purl")):
            components.append({k: v for k, v in component.items() if k not in {"properties", "cpe"}})
    refs = {c["bom-ref"] for c in components}
    dependencies = [
        {"ref": d["ref"], "dependsOn": [r for r in d.get("dependsOn", []) if r in refs]}
        for d in bom.get("dependencies", [])
        if d["ref"] in refs
    ]
    metadata = {k: v for k, v in bom["metadata"].items() if k != "properties"}
    return {
        **{k: v for k, v in bom.items() if k not in {"components", "dependencies", "metadata"}},
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }


def trim_spdx(document: dict[str, Any]) -> dict[str, Any]:
    packages = []
    for package in document["packages"]:
        purl = next(
            (r["referenceLocator"] for r in package.get("externalRefs", []) if r["referenceType"] == "purl"), None
        )
        if keep_component(package["name"], purl) or package["SPDXID"] == "SPDXRef-DocumentRoot-Image-shipyard":
            refs = [r for r in package.get("externalRefs", []) if r["referenceType"] == "purl"]
            packages.append({**package, "externalRefs": refs} if refs else package)
    ids = {p["SPDXID"] for p in packages} | {"SPDXRef-DOCUMENT"}
    relationships = [
        r for r in document["relationships"] if r["spdxElementId"] in ids and r["relatedSpdxElement"] in ids
    ]
    used_licenses = json.dumps(packages)
    extracted = [x for x in document.get("hasExtractedLicensingInfos", []) if x["licenseId"] in used_licenses]
    trimmed = {
        k: v
        for k, v in document.items()
        if k not in {"packages", "files", "relationships", "hasExtractedLicensingInfos"}
    }
    return {**trimmed, "packages": packages, "relationships": relationships, "hasExtractedLicensingInfos": extracted}


def gh_verification() -> list[dict[str, Any]]:
    """`gh attestation verify` output for a real cli/cli release, its subject list cut to two artifacts."""
    repo, tag, asset = GH_RELEASE
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["gh", "release", "download", tag, "-R", repo, "-p", asset, "-D", folder], check=True)
        output = subprocess.run(
            ["gh", "attestation", "verify", str(Path(folder) / asset), "-R", repo, "--format", "json"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    data = json.loads(output)
    for item in data:
        statement = item["verificationResult"]["statement"]
        statement["subject"] = [
            s for s in statement["subject"] if s["name"].endswith(("linux_amd64.tar.gz", "linux_arm64.tar.gz"))
        ]
        item.pop("attestation")  # the signed Sigstore bundle (large); the checks read the verified result
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--skip-gh", action="store_true", help="keep the existing provenance fixture")
    args = parser.parse_args()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name in ("release", "vulnerable"):
        folder = args.reports / name
        save(f"trivy-{name}.json", trim_trivy(load(folder / "trivy-image.json")))
        save(f"grype-{name}.json", trim_grype(load(folder / "grype.json")))
        save(f"sbom-{name}.cdx.json", trim_cyclonedx(load(folder / "sbom.cdx.json")))
        save(f"sbom-{name}.spdx.json", trim_spdx(load(folder / "sbom.spdx.json")))
    if not args.skip_gh:
        save("verification-gh-cli.json", gh_verification())


if __name__ == "__main__":
    main()
