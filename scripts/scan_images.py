"""Builds Shipyard's images and writes every SBOM and scan report the checks read.

Used the same way locally and in CI (only Docker is needed; the scanners run as their pinned container images):

    python scripts/scan_images.py                      # build shipyard:release and shipyard:vulnerable, scan both
    python scripts/scan_images.py --no-build --pull --image release=ghcr.io/owner/repo@sha256:...   # a pushed image

For each image NAME it writes REPORTS/NAME/:
    sbom.cdx.json, sbom.spdx.json   Syft's SBOMs (CycloneDX 1.7 and SPDX 2.3) - the SBOM that gets attested
    grype.json                      Grype's scan of Syft's CycloneDX SBOM
    trivy-image.json                Trivy's scan of the image itself
    trivy-sbom.cdx.json             Trivy's own CycloneDX SBOM of the image
    trivy-own-sbom.json             Trivy's scan of its own SBOM (must equal the image scan)
    trivy-syft-sbom.json            Trivy's scan of Syft's SBOM (the interoperability check, see README)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNER_PINS = ROOT / "scanners" / "Dockerfile"

# What `--image` defaults to: the two images this script builds from app/Dockerfile
BUILDS = {
    "release": "requirements.txt",
    "vulnerable": "vulnerable/pins.txt",
}

# Scanner databases live in Docker volumes: kept between runs, and much faster than a folder mounted from Windows
TRIVY_CACHE = "supplychain-trivy-cache:/root/.cache/trivy"
GRYPE_CACHE = "supplychain-grype-cache:/root/.cache/grype"
DOCKER_SOCKET = "/var/run/docker.sock:/var/run/docker.sock"


def scanner_images() -> dict[str, str]:
    """trivy/syft/grype -> pinned image, from the FROM ... AS name lines of scanners/Dockerfile."""
    pins = dict(
        (alias, image)
        for image, alias in re.findall(r"^FROM\s+(\S+)\s+AS\s+(\w+)\s*$", SCANNER_PINS.read_text(), re.MULTILINE)
    )
    missing = {"trivy", "syft", "grype"} - pins.keys()
    if missing:
        raise SystemExit(f"{SCANNER_PINS}: no pinned image for {', '.join(sorted(missing))}")
    return pins


def run(*command: str) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True)


def docker_run(image: str, reports: Path, *args: str, volumes: tuple[str, ...] = ()) -> None:
    """Runs a scanner container with the reports folder mounted at /reports."""
    mounts = [arg for volume in (*volumes, f"{reports.resolve()}:/reports") for arg in ("--volume", volume)]
    run("docker", "run", "--rm", *mounts, image, *args)


def build(commit: str) -> None:
    for name, requirements in BUILDS.items():
        run(
            "docker",
            "build",
            "--quiet",
            "--file",
            str(ROOT / "app" / "Dockerfile"),
            "--build-arg",
            f"REQUIREMENTS={requirements}",
            "--build-arg",
            f"SHIPYARD_COMMIT={commit}",
            "--tag",
            f"shipyard:{name}",
            str(ROOT),
        )


def scan(name: str, image: str, reports: Path, scanners: dict[str, str]) -> None:
    out = reports / name
    out.mkdir(parents=True, exist_ok=True)
    at = f"/reports/{name}"
    trivy = (scanners["trivy"],)
    docker_run(
        scanners["syft"],
        reports,
        f"docker:{image}",
        "--quiet",
        "--output",
        f"cyclonedx-json={at}/sbom.cdx.json",
        "--output",
        f"spdx-json={at}/sbom.spdx.json",
        volumes=(DOCKER_SOCKET,),
    )
    docker_run(
        scanners["grype"],
        reports,
        f"sbom:{at}/sbom.cdx.json",
        "--quiet",
        "--output",
        "json",
        "--file",
        f"{at}/grype.json",
        volumes=(GRYPE_CACHE,),
    )
    for args in (
        ("image", "--format", "json", "--output", f"{at}/trivy-image.json", image),
        ("image", "--format", "cyclonedx", "--output", f"{at}/trivy-sbom.cdx.json", image),
    ):
        docker_run(*trivy, reports, args[0], "--quiet", *args[1:], volumes=(DOCKER_SOCKET, TRIVY_CACHE))
    for sbom, output in (("trivy-sbom.cdx.json", "trivy-own-sbom.json"), ("sbom.cdx.json", "trivy-syft-sbom.json")):
        docker_run(
            *trivy,
            reports,
            "sbom",
            "--quiet",
            "--format",
            "json",
            "--output",
            f"{at}/{output}",
            f"{at}/{sbom}",
            volumes=(TRIVY_CACHE,),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--no-build", action="store_true", help="scan existing images instead of building them")
    parser.add_argument("--pull", action="store_true", help="pull the --image references first (registry images)")
    parser.add_argument("--commit", default="local", help="recorded in the image (GET /api/version)")
    parser.add_argument(
        "--image", action="append", default=[], metavar="NAME=REF", help="scan REF as NAME (default: the built images)"
    )
    args = parser.parse_args()
    images = dict(item.split("=", 1) for item in args.image) or {name: f"shipyard:{name}" for name in BUILDS}
    if not args.no_build:
        build(args.commit)
    scanners = scanner_images()
    for name, image in images.items():
        if args.pull:
            run("docker", "pull", "--quiet", image)  # Syft reads the image from the Docker daemon
        scan(name, image, args.reports, scanners)
    print(f"Reports in {args.reports}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
