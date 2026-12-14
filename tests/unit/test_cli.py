"""The command line: exit codes a workflow step can rely on, and the job summary it writes."""

from __future__ import annotations

from pathlib import Path

import pytest

from supplychain.cli import BLOCKED, PASSED, main
from tests.conftest import fixture_path, load_json

ROOT = Path(__file__).parents[2]
POLICY = str(ROOT / "policies" / "release.toml")


@pytest.fixture
def summary(tmp_path, monkeypatch):
    """Points GITHUB_STEP_SUMMARY at a temporary file, as Actions does."""
    path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    return path


def gate(*reports, today="2026-12-14"):
    args = ["gate", "--policy", POLICY, "--today", today]
    for report in reports:
        args += ["--report", str(fixture_path(report))]
    return main(args)


def test_tc_501_gate_blocks_the_vulnerable_image(summary, capsys):
    assert gate("trivy-vulnerable.json", "grype-vulnerable.json") == BLOCKED
    printed = capsys.readouterr().out
    assert printed.startswith("## Vulnerability gate: BLOCKED")
    assert "CVE-2024-34069 HIGH in Werkzeug 3.0.2 (library, fixed in 3.0.3)" in printed
    assert summary.read_text(encoding="utf-8").strip() == printed.strip()


def test_tc_502_gate_passes_the_release_image_and_reports_the_rest(summary):
    assert gate("trivy-release.json", "grype-release.json") == PASSED
    text = summary.read_text(encoding="utf-8")
    assert "## Vulnerability gate: PASSED" in text
    assert "Scanners: grype, trivy" in text
    assert "| base-image | HIGH |" in text  # visible, not blocking


def test_tc_503_sbom_check_passes_for_the_release_sboms(summary):
    args = ["sbom", "--requirements", str(ROOT / "app" / "requirements.txt")]
    args += [
        "--sbom",
        str(fixture_path("sbom-release.cdx.json")),
        "--sbom",
        str(fixture_path("sbom-release.spdx.json")),
    ]
    assert main(args) == PASSED
    assert "## SBOM check: PASSED" in summary.read_text(encoding="utf-8")


def test_tc_504_sbom_check_fails_when_the_formats_disagree(write_json, summary):
    spdx = load_json(fixture_path("sbom-release.spdx.json"))
    werkzeug = next(p for p in spdx["packages"] if p["name"] == "werkzeug")
    werkzeug["versionInfo"] = "3.1.8"
    args = ["sbom", "--requirements", str(ROOT / "app" / "requirements.txt")]
    args += ["--sbom", str(fixture_path("sbom-release.cdx.json")), "--sbom", str(write_json("changed.spdx.json", spdx))]
    assert main(args) == BLOCKED
    text = summary.read_text(encoding="utf-8")
    assert "SPDX-2.3: werkzeug is pinned at 3.1.9 but the SBOM lists 3.1.8" in text
    assert "only in CycloneDX 1.7: werkzeug 3.1.9" in text


def provenance_args(**overrides):
    attestation = load_json(fixture_path("verification-gh-cli.json"))[0]["verificationResult"]
    subject = next(s for s in attestation["statement"]["subject"] if s["name"].endswith("linux_amd64.tar.gz"))
    options = {
        "--verification": str(fixture_path("verification-gh-cli.json")),
        "--repo": "cli/cli",
        "--workflow": ".github/workflows/deployment.yml",
        "--ref": "refs/heads/trunk",
        "--digest": "sha256:" + subject["digest"]["sha256"],
        "--commit": attestation["signature"]["certificate"]["sourceRepositoryDigest"],
    } | overrides
    return ["provenance", *[part for item in options.items() for part in item]]


def test_tc_505_provenance_check_passes_and_names_the_build(summary):
    assert main(provenance_args()) == PASSED
    text = summary.read_text(encoding="utf-8")
    assert "## Provenance check: PASSED" in text
    assert "Built by `https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk`" in text


def test_tc_506_provenance_check_fails_for_another_workflow(summary):
    assert main(provenance_args(**{"--workflow": ".github/workflows/ci.yml"})) == BLOCKED
    assert "built by workflow .github/workflows/deployment.yml, not .github/workflows/ci.yml" in summary.read_text(
        encoding="utf-8"
    )


def test_tc_507_provenance_check_wants_an_sbom_attestation_when_asked(summary):
    args = provenance_args(**{"--requirements": str(ROOT / "app" / "requirements.txt")})
    assert main(args) == BLOCKED  # the GitHub CLI release attests provenance only
    assert "no CycloneDX SBOM attestation was verified" in summary.read_text(encoding="utf-8")


def test_tc_508_an_empty_verification_is_not_trusted(write_json, summary):
    assert main(provenance_args(**{"--verification": str(write_json("none.json", []))})) == BLOCKED
    assert "no SLSA provenance attestation was verified" in summary.read_text(encoding="utf-8")


def test_tc_509_without_actions_the_result_is_only_printed(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert gate("trivy-release.json") == PASSED
    assert "PASSED" in capsys.readouterr().out


def test_tc_510_waivers_show_in_the_summary_with_reason_and_end_date(tmp_path, summary):
    policy = tmp_path / "waived.toml"
    policy.write_text(
        (ROOT / "policies" / "release.toml").read_text(encoding="utf-8")
        + "\n".join(
            f'[[waivers]]\nvulnerability_id = "{vid}"\npackage = "{package}"\n'
            f'reason = "{reason}"\nexpires = 2027-01-31\n'
            for vid, package, reason in [
                ("CVE-2024-1135", "gunicorn", "behind a proxy that normalises requests"),
                ("CVE-2024-6827", "gunicorn", "same proxy"),
                ("CVE-2024-34069", "werkzeug", "the debugger is never enabled"),
                ("CVE-2020-0000", "flask", "left over from an old release"),
            ]
        ),
        encoding="utf-8",
    )
    args = ["gate", "--policy", str(policy), "--today", "2026-12-14"]
    assert main([*args, "--report", str(fixture_path("trivy-vulnerable.json"))]) == PASSED
    text = summary.read_text(encoding="utf-8")
    assert "the debugger is never enabled (until 2027-01-31)" in text
    assert "### Waivers nothing needs any more (remove them)\n\n- CVE-2020-0000 in flask" in text
