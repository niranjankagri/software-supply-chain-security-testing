"""Pipeline checks on the real images: the reports scripts/scan_images.py wrote, and the images themselves.

Run after the scan:  python scripts/scan_images.py && REPORTS_DIR=reports pytest -m pipeline
Skipped when REPORTS_DIR is not set, so a plain `pytest` needs no Docker. CI runs them on every push and PR.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

import pytest

from supplychain import vex
from supplychain.model import PackageClass, Severity
from supplychain.policy import Policy
from supplychain.sbom import load_sbom, matches_pins, minimum_elements, read_pins, same_packages
from supplychain.scanners import load_report, merge
from tests.conftest import load_json, schema_errors

ROOT = Path(__file__).parents[2]
REPORTS = Path(os.environ["REPORTS_DIR"]) if os.environ.get("REPORTS_DIR") else None
PLANTED = {"CVE-2024-1135", "CVE-2024-6827", "CVE-2024-34069"}

pytestmark = [
    pytest.mark.pipeline,
    pytest.mark.skipif(REPORTS is None, reason="REPORTS_DIR is not set: run scripts/scan_images.py first"),
]


def report(image: str, name: str) -> Path:
    assert REPORTS is not None
    return REPORTS / image / name


def findings(image: str, name: str):
    return load_report(report(image, name)).findings()


def gate(image: str):
    scanned = merge([findings(image, "trivy-image.json"), findings(image, "grype.json")])
    return Policy.from_toml(ROOT / "policies" / "release.toml").evaluate(scanned, date.today())


def keys(found):
    return {(f.package.lower(), f.installed_version, f.vulnerability_id) for f in found}


def high_library_cves(found):
    return {
        i
        for f in found
        if f.package_class is PackageClass.LIBRARY and f.severity >= Severity.HIGH
        for i in f.ids
        if i.startswith("CVE-")
    }


# --- The gate: fails on the vulnerable image, passes after remediation ---------------------------------------------


def test_tc_601_the_gate_blocks_the_vulnerable_image_for_the_planted_advisories():
    result = gate("vulnerable")
    assert not result.passed
    blocked = {i for v in result.blocking if v.finding for i in v.finding.ids if i.startswith("CVE-")}
    assert blocked == PLANTED


def test_tc_602_the_gate_passes_the_remediated_image():
    result = gate("release")
    assert result.passed, [v.message for v in result.blocking]


@pytest.mark.parametrize("scanner_report", ["trivy-image.json", "grype.json"])
def test_tc_603_each_scanner_on_its_own_finds_the_planted_advisories(scanner_report):
    # Two scanners with two vulnerability databases: the gate does not depend on one of them being right
    assert high_library_cves(findings("vulnerable", scanner_report)) == PLANTED
    assert high_library_cves(findings("release", scanner_report)) == set()


# --- The SBOM: valid, complete, true to the pins, the same in both formats -----------------------------------------


@pytest.mark.parametrize("name", ["sbom.cdx.json", "sbom.spdx.json"])
def test_tc_604_the_release_sboms_are_valid_complete_and_true(name):
    document = load_json(report("release", name))
    assert schema_errors(document) == []
    sbom = load_sbom(report("release", name))
    assert minimum_elements(sbom) == []
    assert matches_pins(sbom, read_pins(ROOT / "app" / "requirements.txt")) == []


def test_tc_605_cyclonedx_and_spdx_describe_the_same_image():
    cyclonedx, spdx = load_sbom(report("release", "sbom.cdx.json")), load_sbom(report("release", "sbom.spdx.json"))
    assert same_packages(cyclonedx, spdx, "pypi") == []
    assert same_packages(cyclonedx, spdx, "deb") == []
    assert len(cyclonedx.packages("deb")) > 50  # the whole Debian userland, not only the app


def test_tc_606_scanning_trivys_own_sbom_finds_what_the_image_scan_finds():
    # The SBOM is complete enough to be scanned instead of the image: later scans need only the stored SBOM
    for image in ("release", "vulnerable"):
        assert keys(findings(image, "trivy-own-sbom.json")) == keys(findings(image, "trivy-image.json"))


def test_tc_607_trivy_reading_syfts_sbom_misses_only_renamed_debian_packages():
    """An interoperability gap, pinned down so a scanner update that changes it is noticed.

    Syft records a Debian package's source package as a purl qualifier (pkg:deb/debian/libc6@...&upstream=glibc).
    Trivy matches Debian advisories by source package and does not read that qualifier, so scanning Syft's SBOM
    with Trivy misses every advisory of a package whose source has another name. Library findings are unaffected.
    That is why this pipeline scans Syft's SBOM with Grype, and the image (or Trivy's own SBOM) with Trivy.
    """
    renamed = {
        c.name for c in load_sbom(report("release", "sbom.cdx.json")).packages("deb") if "upstream=" in (c.purl or "")
    }
    for image in ("release", "vulnerable"):
        direct, via_syft = findings(image, "trivy-image.json"), findings(image, "trivy-syft-sbom.json")
        missed = keys(direct) - keys(via_syft)
        assert {package for package, _, _ in missed} <= renamed
        libraries = [f for f in direct if f.package_class is PackageClass.LIBRARY]
        assert keys(libraries) <= keys(via_syft)


# --- The images themselves ------------------------------------------------------------------------------------------


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


@pytest.fixture(scope="module")
def release_image() -> str:
    return os.environ.get("RELEASE_IMAGE", "shipyard:release")


def test_tc_608_the_release_container_serves_and_runs_as_non_root(release_image):
    container = docker("run", "--detach", "--publish", "127.0.0.1::8000", release_image).stdout.strip()
    try:
        port = docker("port", container, "8000/tcp").stdout.strip().rsplit(":", 1)[1]
        body = None
        for _ in range(40):  # gunicorn starts in about a second
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/version", timeout=2) as response:
                    body = json.load(response)
                break
            except OSError:
                time.sleep(0.25)
        assert body is not None and body["version"] == "1.0.0"
        assert docker("exec", container, "id", "-u").stdout.strip() == "10001"
    finally:
        docker("rm", "--force", container, check=False)


@pytest.mark.parametrize("interpreter", ["python", "/usr/local/bin/python3"], ids=["venv", "base-image"])
def test_tc_609_the_release_image_ships_no_pip(release_image, interpreter):
    # pip is a build tool; without it a compromised process cannot install anything into the image. Both
    # interpreters count: "python" is the virtual environment's, the base image's own is still there underneath.
    result = docker("run", "--rm", "--entrypoint", interpreter, release_image, "-m", "pip", "--version", check=False)
    assert result.returncode != 0
    assert "No module named pip" in result.stderr


def test_tc_610_a_package_that_does_not_match_its_hash_stops_the_build(tmp_path):
    # Simulates a tampered or re-uploaded release on the package index: same version, other bytes
    context = tmp_path / "context"
    shutil.copytree(ROOT / "app", context / "app", ignore=shutil.ignore_patterns("__pycache__"))
    # Every hash of gunicorn changes (wheel and sdist): pip accepts a file that matches any one of a package's hashes
    lines, in_gunicorn = [], False
    for line in (context / "app" / "requirements.txt").read_text(encoding="utf-8").splitlines():
        in_gunicorn = line.startswith("gunicorn==") or (in_gunicorn and line.lstrip().startswith("--hash="))
        lines.append(re.sub(r"sha256:[0-9a-f]{64}", "sha256:" + "0" * 64, line) if in_gunicorn else line)
    assert sum("0" * 64 in line for line in lines) >= 2  # the wheel and the sdist
    (context / "app" / "requirements-tampered.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    result = docker(
        "build",
        "--file",
        str(context / "app" / "Dockerfile"),
        "--build-arg",
        "REQUIREMENTS=requirements-tampered.txt",
        "--no-cache",
        "--progress",
        "plain",
        str(context),
        check=False,
    )
    assert result.returncode != 0
    assert "DO NOT MATCH THE HASHES" in result.stderr + result.stdout


# --- VEX: the assessments are true for the image that is released -------------------------------------------------

# Run inside the image as root (some files are not world-readable). For each package: every regular file it
# installed, whether it is an ELF executable or shared object, and whether it sits directly in a linker directory.
INSPECT_PACKAGES = r"""
import json, os, stat, sys
LINKER_DIRS = {"/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"}
out = {}
for package in sys.argv[1:]:
    listing = next((f"/var/lib/dpkg/info/{package}{arch}.list" for arch in ("", ":amd64")
                    if os.path.exists(f"/var/lib/dpkg/info/{package}{arch}.list")), None)
    if listing is None:
        out[package] = None
        continue
    files = []
    for path in open(listing).read().split("\n"):
        if not path or not os.path.isfile(path) or os.path.islink(path):
            continue
        with open(path, "rb") as handle:
            head = handle.read(18)
        elf = head[:4] == b"\x7fELF"
        files.append({"path": path, "elf": elf, "shared": elf and head[16] == 3,
                      "executable": bool(os.stat(path).st_mode & stat.S_IXUSR),
                      "linker_dir": os.path.dirname(path) in LINKER_DIRS})
    out[package] = files
print(json.dumps(out))
"""


@pytest.fixture(scope="module")
def assessed_packages(release_image) -> dict[str, list[dict] | None]:
    names = [a.name for a in ASSESSMENTS] + ["libc6"]  # libc6: the control in TC-621
    result = docker(
        "run", "--rm", "--user", "0", "--entrypoint", "python", release_image, "-c", INSPECT_PACKAGES, *names
    )
    return json.loads(result.stdout)


ASSESSMENTS = vex.load_assessments(ROOT / "policies" / "vex" / "assessments.toml")


@pytest.mark.parametrize("assessment", ASSESSMENTS, ids=lambda a: a.name)
def test_tc_621_each_vex_assessment_is_true_for_the_release_image(assessed_packages, assessment):
    files = assessed_packages[assessment.name]
    assert files is not None, f"{assessment.name} is not installed: remove its assessment"
    assert files, f"{assessment.name} installed no files"
    if assessment.evidence == "no-code":
        code = [f["path"] for f in files if f["elf"] or f["executable"]]
        assert code == [], f"{assessment.name} installs code: {code}"
    else:
        # Programs are fine; a library another program could load is not: then "never executed" says nothing
        libraries = [f["path"] for f in files if f["shared"] and f["linker_dir"]]
        assert libraries == [], f"{assessment.name} installs shared libraries: {libraries}"
        assert any(f["elf"] or f["executable"] for f in files), f"{assessment.name}: no program, wrong evidence"


def test_tc_621_the_inspection_sees_a_shared_library_where_there_is_one(assessed_packages):
    # Control: if the file listing were broken, every package would look harmless and every assessment would pass
    libc = assessed_packages["libc6"]
    assert libc is not None
    assert any(f["shared"] and f["linker_dir"] and "/libc.so" in f["path"] for f in libc), libc[:5]


def test_tc_622_the_running_service_has_only_gunicorn_processes(release_image):
    container = docker("run", "--detach", "--publish", "127.0.0.1::8000", release_image).stdout.strip()
    try:
        port = docker("port", container, "8000/tcp").stdout.strip().rsplit(":", 1)[1]
        for _ in range(40):
            try:
                for route in ("/health", "/api/version", "/api/releases", "/missing"):
                    urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=2).close()
                break
            except urllib.error.HTTPError:
                break  # /missing answers 404: the service is up and every route was called
            except OSError:
                time.sleep(0.25)
        script = (
            "import os\n"
            "for pid in filter(str.isdigit, os.listdir('/proc')):\n"
            "    if int(pid) != os.getpid():\n"
            "        print(open(f'/proc/{pid}/cmdline','rb').read().replace(b'\\0', b' ').decode().strip())\n"
        )
        processes = [p for p in docker("exec", container, "python", "-c", script).stdout.splitlines() if p]
        assert len(processes) >= 3, processes  # the arbiter and two workers
        assert all("gunicorn" in p for p in processes), processes
    finally:
        docker("rm", "--force", container, check=False)


def test_tc_623_the_vex_file_explains_base_image_findings_and_hides_no_library_finding():
    statements = vex.load(ROOT / "policies" / "vex" / "shipyard.openvex.json")
    policy = Policy.from_toml(ROOT / "policies" / "release.toml")
    release = merge([findings("release", "trivy-image.json"), findings("release", "grype.json")])
    result = policy.evaluate(release, date.today(), vex=statements)
    assert result.passed
    assert result.not_affected, "no finding matches the VEX file any more: run scripts/update_vex.py"
    assert {f.package_class for f, _ in result.not_affected} == {PackageClass.BASE_IMAGE}
    # The vulnerable image is still blocked by exactly the planted library advisories
    vulnerable = merge([findings("vulnerable", "trivy-image.json"), findings("vulnerable", "grype.json")])
    blocked = policy.evaluate(vulnerable, date.today(), vex=statements)
    assert {i for v in blocked.blocking if v.finding for i in v.finding.ids if i.startswith("CVE-")} == PLANTED
