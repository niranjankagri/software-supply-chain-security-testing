"""Markdown for the GitHub job summary (and the terminal): what blocked the release, what was waived, what is left.

Kept apart from the policy, so the rules can be tested without caring how the result is printed (and the printing
without building findings by hand).
"""

from __future__ import annotations

from collections import Counter, defaultdict

from supplychain.model import Finding, PackageClass, Severity
from supplychain.policy import GateResult


def gate_markdown(title: str, result: GateResult, scanners: list[str]) -> str:
    verdict = "PASSED" if result.passed else "BLOCKED"
    lines = [f"## {title}: {verdict}", "", f"Scanners: {', '.join(scanners)}", ""]
    if result.blocking:
        lines += ["### Blocking", ""] + [f"- {violation.message}" for violation in result.blocking] + [""]
    if result.waived:
        lines += ["### Waived (accepted risk, with an end date)", ""]
        lines += [f"- {f.describe()}: {w.reason} (until {w.expires})" for f, w in result.waived] + [""]
    if result.unused_waivers:
        lines += ["### Waivers nothing needs any more (remove them)", ""]
        lines += [f"- {w.vulnerability_id} in {w.package}" for w in result.unused_waivers] + [""]
    if result.not_affected:
        lines += [f"### Not affected (VEX): {len(result.not_affected)} findings", ""]
        by_reason: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
        for finding, statement in result.not_affected:
            by_reason[(statement.justification or "", statement.impact or "")].add(finding.package)
        for (justification, impact), packages in sorted(by_reason.items()):
            lines.append(f"- `{justification}` ({', '.join(sorted(packages))}): {impact}")
        lines.append("")
    lines += ["### Reported, not blocking", "", _counts_table(result.reported), ""]
    return "\n".join(lines)


def _counts_table(findings: list[Finding]) -> str:
    """Findings per package class and severity, split by whether a fixed release exists."""
    counts = Counter((f.package_class, f.severity, f.has_fix) for f in findings)
    if not counts:
        return "None."
    rows = ["| Packages | Severity | With a fix | Without a fix |", "|---|---|---:|---:|"]
    for package_class in PackageClass:
        for severity in sorted(Severity, reverse=True):
            fixed, unfixed = counts[(package_class, severity, True)], counts[(package_class, severity, False)]
            if fixed or unfixed:
                rows.append(f"| {package_class} | {severity.name} | {fixed} | {unfixed} |")
    return "\n".join(rows)
