"""Scanner adapters: real (trimmed) Trivy and Grype reports become the same Finding objects."""

from __future__ import annotations

import pytest

from supplychain.model import PackageClass, Severity
from supplychain.scanners import GrypeReport, TrivyReport, UnknownReportFormatError, load_report, merge
from tests.conftest import fixture_path, load_json

PLANTED = {"CVE-2024-1135", "CVE-2024-6827", "CVE-2024-34069"}  # the HIGH advisories the vulnerable image carries


def library_ids(findings, min_severity=Severity.HIGH):
    return {
        cve
        for f in findings
        if f.package_class is PackageClass.LIBRARY and f.severity >= min_severity
        for cve in f.ids
        if cve.startswith("CVE-")
    }


def test_tc_201_load_report_picks_the_adapter_from_the_content():
    assert isinstance(load_report(fixture_path("trivy-vulnerable.json")), TrivyReport)
    assert isinstance(load_report(fixture_path("grype-vulnerable.json")), GrypeReport)


def test_tc_202_an_unknown_report_is_refused_not_read_as_empty(write_json):
    # A report the gate cannot read must stop the release: reading it as "no findings" would pass anything
    with pytest.raises(UnknownReportFormatError):
        load_report(write_json("other.json", {"vulnerabilities": []}))


def test_tc_203_trivy_finds_the_planted_library_vulnerabilities():
    findings = load_report(fixture_path("trivy-vulnerable.json")).findings()
    assert library_ids(findings) == PLANTED
    werkzeug = next(f for f in findings if f.vulnerability_id == "CVE-2024-34069")
    assert (werkzeug.package, werkzeug.installed_version, werkzeug.fixed_version) == ("Werkzeug", "3.0.2", "3.0.3")
    assert werkzeug.aliases == {"GHSA-2g68-c3qc-8985"}


def test_tc_204_grype_finds_the_same_advisories_under_ghsa_ids():
    findings = load_report(fixture_path("grype-vulnerable.json")).findings()
    # Grype names the advisories by GHSA id and lists the CVE as related; the ids still meet
    assert all(f.vulnerability_id.startswith("GHSA-") for f in findings if f.package_class is PackageClass.LIBRARY)
    assert library_ids(findings) == PLANTED


def test_tc_205_a_trivy_target_without_vulnerabilities_is_read_as_none():
    # Trivy writes "Vulnerabilities": null (not []) for the clean Python packages of the release image
    findings = load_report(fixture_path("trivy-release.json")).findings()
    assert findings, "the base image still has reported findings"
    assert not [f for f in findings if f.package_class is PackageClass.LIBRARY]


def test_tc_206_grype_puts_the_python_interpreter_with_the_base_image():
    # Grype finds CPython by its executable ("binary"); it came with python:3.13-slim, not from requirements.txt
    findings = load_report(fixture_path("grype-release.json")).findings()
    interpreter = [f for f in findings if f.package == "python"]
    assert interpreter
    assert {f.package_class for f in interpreter} == {PackageClass.BASE_IMAGE}


def test_tc_207_fix_state_is_read_per_scanner():
    trivy = load_report(fixture_path("trivy-vulnerable.json")).findings()
    grype = load_report(fixture_path("grype-vulnerable.json")).findings()
    assert {f.has_fix for f in trivy if f.package_class is PackageClass.BASE_IMAGE} == {True, False}
    # Grype: only fix.state "fixed" counts; "not-fixed" and "wont-fix" leave fixed_version empty
    raw_states = {
        m["vulnerability"]["fix"]["state"] for m in load_json(fixture_path("grype-vulnerable.json"))["matches"]
    }
    assert "fixed" in raw_states and raw_states - {"fixed"}
    assert {f.has_fix for f in grype if f.package_class is PackageClass.BASE_IMAGE} == {True, False}


def test_tc_208_merge_counts_an_advisory_once_across_scanners():
    trivy = load_report(fixture_path("trivy-vulnerable.json")).findings()
    grype = load_report(fixture_path("grype-vulnerable.json")).findings()
    merged = merge([trivy, grype])
    libraries = [f for f in merged if f.package_class is PackageClass.LIBRARY]
    # 9 advisories in the two libraries, reported by both scanners under different ids: 9, not 18
    assert len(libraries) == 9
    assert {f.scanner for f in libraries} == {"trivy"}  # the first report wins


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("HIGH", Severity.HIGH),
        ("High", Severity.HIGH),
        ("Negligible", Severity.LOW),
        ("", Severity.UNKNOWN),
        (None, Severity.UNKNOWN),
        ("severe", Severity.UNKNOWN),
    ],
)
def test_tc_209_severity_words_of_both_scanners(text, expected):
    assert Severity.parse(text) is expected
