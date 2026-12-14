"""SBOMs: both formats read into one model, and the checks catch incomplete or untrue SBOMs."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from supplychain.model import normalise_name
from supplychain.sbom import (
    UnknownSbomFormatError,
    load_sbom,
    matches_pins,
    minimum_elements,
    read_pins,
    same_packages,
)
from tests.conftest import fixture_path, load_json, schema_errors

APP = Path(__file__).parents[2] / "app"
RELEASE_PINS = {"gunicorn": "27.0.1", "markupsafe": "3.0.4", "werkzeug": "3.1.9"}


@pytest.mark.parametrize("name", ["sbom-release.cdx.json", "sbom-release.spdx.json", "sbom-vulnerable.cdx.json"])
def test_tc_101_syft_sboms_are_valid_against_the_official_schemas(name):
    assert schema_errors(load_json(fixture_path(name))) == []


def test_tc_102_both_formats_read_into_the_same_packages():
    cyclonedx = load_sbom(fixture_path("sbom-release.cdx.json"))
    spdx = load_sbom(fixture_path("sbom-release.spdx.json"))
    assert cyclonedx.format == "CycloneDX 1.7" and spdx.format == "SPDX-2.3"
    assert cyclonedx.package_versions("pypi") == spdx.package_versions("pypi") == RELEASE_PINS
    assert same_packages(cyclonedx, spdx, "deb") == []


def test_tc_103_real_sboms_have_the_minimum_elements():
    for name in ("sbom-release.cdx.json", "sbom-release.spdx.json"):
        assert minimum_elements(load_sbom(fixture_path(name))) == [], name


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (lambda bom: bom["metadata"].pop("timestamp"), "no timestamp"),
        (lambda bom: bom["metadata"].pop("tools"), "no author or tool"),
        (lambda bom: next(c for c in bom["components"] if c["name"] == "gunicorn").pop("purl"), "has no package URL"),
        (lambda bom: bom.update(dependencies=[]), "no dependency relationships"),
        (lambda bom: bom.update(components=[]), "lists no components"),
    ],
    ids=["timestamp", "author", "purl", "relationships", "components"],
)
def test_tc_104_each_missing_minimum_element_is_reported(write_json, change, problem):
    bom = copy.deepcopy(load_json(fixture_path("sbom-release.cdx.json")))
    change(bom)
    problems = minimum_elements(load_sbom(write_json("changed.cdx.json", bom)))
    assert any(problem in p for p in problems), problems


def test_tc_105_requirements_pins_are_read_from_a_hashed_file():
    assert read_pins(APP / "requirements.txt") == RELEASE_PINS
    assert read_pins(APP / "vulnerable" / "pins.txt") == {
        "gunicorn": "21.2.0",
        "packaging": "26.4",
        "werkzeug": "3.0.2",
        "markupsafe": "3.0.4",
    }


def test_tc_106_the_release_sbom_lists_exactly_the_pinned_packages():
    assert matches_pins(load_sbom(fixture_path("sbom-release.cdx.json")), read_pins(APP / "requirements.txt")) == []


def test_tc_107_the_sbom_of_another_build_does_not_match_the_release_pins():
    # The vulnerable image's SBOM checked against the release pins: every difference is named
    problems = matches_pins(load_sbom(fixture_path("sbom-vulnerable.cdx.json")), read_pins(APP / "requirements.txt"))
    assert problems == [
        "gunicorn is pinned at 27.0.1 but the SBOM lists 21.2.0",
        "werkzeug is pinned at 3.1.9 but the SBOM lists 3.0.2",
        "packaging 26.4 is in the SBOM but not pinned",
    ]


def test_tc_108_a_package_missing_from_the_sbom_is_reported(write_json):
    bom = load_json(fixture_path("sbom-release.cdx.json"))
    bom["components"] = [c for c in bom["components"] if c["name"] != "markupsafe"]
    problems = matches_pins(load_sbom(write_json("no-markupsafe.cdx.json", bom)), RELEASE_PINS)
    assert problems == ["markupsafe==3.0.4 is pinned but not in the SBOM"]


def test_tc_109_package_names_compare_like_pip_does(tmp_path):
    # PEP 503: MarkupSafe, markupsafe and Markup_Safe are one package; the SBOM and the pins may spell it differently
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("MarkupSafe==3.0.4\nWerkzeug==3.1.9  # comment\nGunicorn==27.0.1 \\\n", encoding="utf-8")
    assert matches_pins(load_sbom(fixture_path("sbom-release.cdx.json")), read_pins(requirements)) == []
    assert normalise_name("Markup__Safe.x") == "markup-safe-x"


def test_tc_110_an_unknown_document_is_refused(write_json):
    with pytest.raises(UnknownSbomFormatError):
        load_sbom(write_json("not-an-sbom.json", {"name": "shipyard"}))
