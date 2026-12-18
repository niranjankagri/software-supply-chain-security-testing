"""VEX: not_affected statements explain findings away, nothing else does, and the repository's file is in step."""

from __future__ import annotations

import ast
import copy
import json
from datetime import date
from pathlib import Path

import pytest

from supplychain import vex
from supplychain.cli import main
from supplychain.model import Finding, PackageClass, Severity
from supplychain.policy import Policy, Rule

ROOT = Path(__file__).parents[2]
VEX_FILE = ROOT / "policies" / "vex" / "shipyard.openvex.json"
ASSESSMENTS = ROOT / "policies" / "vex" / "assessments.toml"
TODAY = date(2026, 12, 18)
# Blocks every base-image finding with a fix, so a VEX statement is the only way through
STRICT = Policy((Rule("any fixed base-image finding", PackageClass.BASE_IMAGE, Severity.LOW),))


def finding(cve: str, package: str, kind: PackageClass = PackageClass.BASE_IMAGE, aliases=()) -> Finding:
    return Finding(cve, package, "1.0", "1.1", Severity.HIGH, kind, "trivy", frozenset(aliases))


def statement_doc(cve: str, package: str, status: str = "not_affected", purl_type: str = "deb", **extra) -> dict:
    item = {
        "vulnerability": {"name": cve},
        "products": [{"@id": vex.PRODUCT, "subcomponents": [{"@id": f"pkg:{purl_type}/debian/{package}?arch=amd64"}]}],
        "status": status,
        **extra,
    }
    if status == "not_affected":
        item.setdefault("justification", "vulnerable_code_not_in_execute_path")
        item.setdefault("impact_statement", "never executed")
    return {"@context": vex.CONTEXT, "@id": "urn:test", "author": "test", "timestamp": "2026-12-18T00:00:00Z",
            "statements": [item]}  # fmt: skip


def test_tc_310_a_not_affected_statement_takes_exactly_its_finding_out_of_the_gate():
    findings = [finding("CVE-1", "mount"), finding("CVE-2", "mount"), finding("CVE-1", "libmount1")]
    result = STRICT.evaluate(findings, TODAY, vex=vex.parse(statement_doc("CVE-1", "mount")))
    assert [(f.vulnerability_id, f.package) for f, _ in result.not_affected] == [("CVE-1", "mount")]
    # The same CVE in another package, and another CVE in the same package, still block
    assert {(v.finding.vulnerability_id, v.finding.package) for v in result.blocking if v.finding} == {
        ("CVE-2", "mount"),
        ("CVE-1", "libmount1"),
    }


@pytest.mark.parametrize(
    "status, extra",
    [("affected", {"action_statement": "update"}), ("fixed", {}), ("under_investigation", {})],
)
def test_tc_311_every_other_status_changes_nothing(status, extra):
    result = STRICT.evaluate(
        [finding("CVE-1", "mount")], TODAY, vex=vex.parse(statement_doc("CVE-1", "mount", status, **extra))
    )
    assert result.not_affected == []
    assert len(result.blocking) == 1


def test_tc_312_matching_by_alias_package_and_kind():
    statements = vex.parse(statement_doc("GHSA-aaaa", "mount"))
    assert statements[0].covers(finding("CVE-1", "mount", aliases=["GHSA-aaaa"]))
    # A Python library that happens to share the name is not the Debian package
    assert not statements[0].covers(finding("GHSA-aaaa", "mount", PackageClass.LIBRARY))
    pypi = vex.parse(statement_doc("CVE-9", "Werkzeug", purl_type="pypi"))[0]
    assert pypi.covers(finding("CVE-9", "werkzeug", PackageClass.LIBRARY))


@pytest.mark.parametrize(
    "change, message",
    [
        (lambda d: d.update({"@context": "https://openvex.dev/ns/v0.1"}), "@context"),
        (lambda d: d["statements"][0].pop("justification"), "needs a justification"),
        (lambda d: d["statements"][0].update({"justification": "not_reachable"}), "needs a justification"),
        (lambda d: d["statements"][0].pop("impact_statement"), "needs an impact_statement"),
        (lambda d: d["statements"][0].update({"status": "affected"}), "needs an action_statement"),
        (lambda d: d["statements"][0].update({"status": "maybe"}), "status 'maybe'"),
        (lambda d: d["statements"][0]["products"][0].pop("subcomponents"), "name the package"),
        (lambda d: d.pop("timestamp"), "missing timestamp"),
    ],
)
def test_tc_313_a_statement_openvex_would_reject_is_refused(change, message):
    document = statement_doc("CVE-1", "mount")
    change(document)
    with pytest.raises(ValueError, match=message):
        vex.parse(document)


def test_tc_314_the_document_has_one_statement_per_reported_vulnerability_in_an_assessed_package():
    assessments = [vex.Assessment("mount", "programs-only", "vulnerable_code_not_in_execute_path", "never run")]
    findings = [
        finding("CVE-2", "mount"),
        finding("CVE-1", "mount"),
        finding("CVE-1", "mount"),  # the other scanner
        finding("CVE-3", "libmount1"),  # not assessed
        finding("CVE-4", "mount", PackageClass.LIBRARY),  # not a base-image package
    ]
    document = vex.document(assessments, findings, "2026-12-18T00:00:00Z", 3)
    assert [s["vulnerability"]["name"] for s in document["statements"]] == ["CVE-1", "CVE-2"]
    assert document["version"] == 3
    parsed = vex.parse(document)
    assert {(s.package, s.ecosystem, s.justification, s.impact) for s in parsed} == {
        ("mount", "deb", "vulnerable_code_not_in_execute_path", "never run")
    }
    # Same findings in another order: the same statements, so update_vex.py leaves the file alone
    again = vex.document(assessments, list(reversed(findings)), "2027-01-01T00:00:00Z", 4)
    assert again["statements"] == document["statements"]


def test_tc_315_the_repositorys_vex_file_says_only_what_an_assessment_says():
    assessments = {a.name: a for a in vex.load_assessments(ASSESSMENTS)}
    statements = vex.load(VEX_FILE)
    assert statements, "the file is empty: run scripts/update_vex.py"
    for s in statements:
        a = assessments.get(s.package)
        assert a is not None, f"{s.vulnerability} in {s.package}: no assessment for that package"
        assert (s.ecosystem, s.product, s.status) == ("deb", vex.PRODUCT, "not_affected")
        assert (s.justification, s.impact) == (a.justification, a.impact), s.package


def test_tc_316_shipyard_starts_no_program():
    """The 'programs-only' assessments rest on this: nothing in the service's code starts a process."""
    forbidden_modules = {"subprocess", "pty", "multiprocessing"}
    forbidden_calls = {"system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty"}
    for path in (ROOT / "app" / "shipyard").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) else [])
                assert not forbidden_modules & {n.split(".")[0] for n in names if n}, (
                    f"{path.name}: {ast.unparse(node)}"
                )
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                attribute = node.attr
                assert attribute not in forbidden_calls and not attribute.startswith(("exec", "spawn")), (
                    f"{path.name}: os.{attribute}"
                )


def test_tc_317_the_gate_command_reads_vex_files(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    trivy = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "debian",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-1", "PkgName": "mount", "InstalledVersion": "2.41",
                     "FixedVersion": "2.42", "Severity": "CRITICAL"},
                ],
            }
        ],
    }  # fmt: skip
    (tmp_path / "trivy.json").write_text(json.dumps(trivy))
    (tmp_path / "vex.json").write_text(json.dumps(statement_doc("CVE-2026-1", "mount")))
    policy = ROOT / "policies" / "release.toml"
    args = ["gate", "--policy", str(policy), "--report", str(tmp_path / "trivy.json")]
    assert main(args) == 1  # a CRITICAL base-image finding with a fix blocks
    assert main([*args, "--vex", str(tmp_path / "vex.json")]) == 0
    assert "### Not affected (VEX): 1 findings" in capsys.readouterr().out
    broken = copy.deepcopy(statement_doc("CVE-2026-1", "mount"))
    broken["statements"][0].pop("impact_statement")
    (tmp_path / "vex.json").write_text(json.dumps(broken))
    with pytest.raises(ValueError, match="impact_statement"):
        main([*args, "--vex", str(tmp_path / "vex.json")])
