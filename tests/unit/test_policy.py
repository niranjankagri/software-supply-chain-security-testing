"""The release policy: rules per package class, and waivers that expire."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from supplychain.model import Finding, PackageClass, Severity
from supplychain.policy import Policy, Rule, Waiver
from supplychain.scanners import load_report, merge
from tests.conftest import fixture_path

RELEASE_POLICY = Path(__file__).parents[2] / "policies" / "release.toml"
TODAY = date(2026, 12, 14)


def finding(severity=Severity.HIGH, package_class=PackageClass.LIBRARY, fixed="2.0", vid="CVE-2026-0001", pkg="lib"):
    """A finding built by hand: the factory every policy test starts from, changing only what it is about."""
    return Finding(vid, pkg, "1.0", fixed, severity, package_class, scanner="trivy")


def scan(*names):
    return merge([load_report(fixture_path(name)).findings() for name in names])


@pytest.fixture
def policy():
    return Policy.from_toml(RELEASE_POLICY)


def test_tc_301_the_vulnerable_image_is_blocked_for_exactly_the_planted_advisories(policy):
    result = policy.evaluate(scan("trivy-vulnerable.json", "grype-vulnerable.json"), TODAY)
    assert not result.passed
    blocked = {v.finding.vulnerability_id for v in result.blocking if v.finding}
    assert blocked == {"CVE-2024-1135", "CVE-2024-6827", "CVE-2024-34069"}


def test_tc_302_the_remediated_image_passes(policy):
    result = policy.evaluate(scan("trivy-release.json", "grype-release.json"), TODAY)
    assert result.passed, [v.message for v in result.blocking]
    assert result.reported, "base-image findings stay visible in the report"


@pytest.mark.parametrize(
    ("severity", "package_class", "fixed", "blocks"),
    [
        (Severity.HIGH, PackageClass.LIBRARY, "2.0", True),  # a fix exists: upgrade
        (Severity.MEDIUM, PackageClass.LIBRARY, "2.0", False),  # below the line: reported
        (Severity.HIGH, PackageClass.LIBRARY, None, False),  # nothing to upgrade to yet: reported
        (Severity.CRITICAL, PackageClass.LIBRARY, None, True),  # critical: blocks even without a fix
        (Severity.HIGH, PackageClass.BASE_IMAGE, "2.0", False),  # base image: only critical blocks
        (Severity.CRITICAL, PackageClass.BASE_IMAGE, "2.0", True),
        (Severity.CRITICAL, PackageClass.BASE_IMAGE, None, False),  # Debian has no fix: nothing to do yet
    ],
)
def test_tc_303_release_policy_boundaries(policy, severity, package_class, fixed, blocks):
    result = policy.evaluate([finding(severity, package_class, fixed)], TODAY)
    assert result.passed is not blocks


def test_tc_304_a_waiver_lets_one_finding_through_and_says_why():
    waiver = Waiver("CVE-2024-1135", "gunicorn", "behind a proxy that rejects the attack", date(2027, 1, 31))
    rules = (Rule("libraries", PackageClass.LIBRARY, Severity.HIGH),)
    result = Policy(rules, (waiver,)).evaluate(scan("trivy-vulnerable.json"), TODAY)
    assert [(f.vulnerability_id, w.reason) for f, w in result.waived] == [("CVE-2024-1135", waiver.reason)]
    assert {v.finding.vulnerability_id for v in result.blocking} == {"CVE-2024-6827", "CVE-2024-34069"}


def test_tc_305_a_waiver_matches_the_alias_and_the_package_not_the_id_alone():
    rules = (Rule("libraries", PackageClass.LIBRARY, Severity.HIGH),)
    by_ghsa = Waiver("GHSA-w3h3-4rj7-4ph4", "gunicorn", "same advisory, GHSA id", date(2027, 1, 31))
    other_package = Waiver("CVE-2024-1135", "werkzeug", "wrong package", date(2027, 1, 31))
    result = Policy(rules, (by_ghsa, other_package)).evaluate(scan("trivy-vulnerable.json"), TODAY)
    assert [f.vulnerability_id for f, _ in result.waived] == ["CVE-2024-1135"]
    assert result.unused_waivers == [other_package]


def test_tc_306_an_expired_waiver_blocks_the_release_itself():
    expired = Waiver("CVE-2026-0001", "lib", "was temporary", date(2026, 12, 13))
    result = Policy((Rule("libraries", PackageClass.LIBRARY, Severity.HIGH),), (expired,)).evaluate([finding()], TODAY)
    messages = [v.message for v in result.blocking]
    assert len(messages) == 2  # the finding is no longer waived, and the expired waiver is reported on its own
    assert any("expired on 2026-12-13" in m for m in messages)


def test_tc_307_a_waiver_is_valid_through_its_last_day():
    waiver = Waiver("CVE-2026-0001", "lib", "until the end of the day", TODAY)
    rules = (Rule("libraries", PackageClass.LIBRARY, Severity.HIGH),)
    assert Policy(rules, (waiver,)).evaluate([finding()], TODAY).passed


def test_tc_308_policy_files_are_read_with_their_waivers(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text(
        '[[rules]]\nname = "libs"\npackage_class = "library"\nmin_severity = "high"\n\n'
        '[[waivers]]\nvulnerability_id = "CVE-1"\npackage = "x"\nreason = "r"\nexpires = 2027-01-31\n',
        encoding="utf-8",
    )
    policy = Policy.from_toml(path)
    assert policy.rules == (Rule("libs", PackageClass.LIBRARY, Severity.HIGH, require_fix=True),)
    assert policy.waivers[0].expires == date(2027, 1, 31)


def test_tc_309_a_policy_without_rules_is_refused(tmp_path):
    # An empty policy would pass every image: a typo in the file must not switch the gate off
    path = tmp_path / "empty.toml"
    path.write_text("# nothing\n", encoding="utf-8")
    with pytest.raises(ValueError, match="at least one"):
        Policy.from_toml(path)
