"""The release policy: which findings block a release, and the time-limited exceptions to it.

A policy is data (policies/release.toml), not code, so a security reviewer can read and change it without reading
Python. Each rule is a small strategy object: "a finding in this package class, this severity or worse, with or
without a fix". A finding that matches any rule blocks the release unless an exception covers it; an exception has
a reason and an expiry date, and an expired exception blocks the release itself, so nothing stays waived forever.
A VEX statement (supplychain.vex) is different: "not affected", with a justification, so the finding needs no
exception at all.
"""

from __future__ import annotations

import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from supplychain.model import Finding, PackageClass, Severity
from supplychain.vex import Statement, not_affected


@dataclass(frozen=True)
class Rule:
    """Blocks findings in one package class at or above a severity; optionally only those with a fix."""

    name: str
    package_class: PackageClass
    min_severity: Severity
    require_fix: bool = True  # True: a vulnerability nobody can fix yet is reported, not blocking

    def blocks(self, finding: Finding) -> bool:
        return (
            finding.package_class == self.package_class
            and finding.severity >= self.min_severity
            and (finding.has_fix or not self.require_fix)
        )


@dataclass(frozen=True)
class Waiver:
    """An accepted risk: one vulnerability in one package, with a reason and an end date."""

    vulnerability_id: str
    package: str
    reason: str
    expires: date

    def covers(self, finding: Finding) -> bool:
        return self.vulnerability_id in finding.ids and self.package.lower() == finding.package.lower()

    def expired(self, today: date) -> bool:
        return today > self.expires


@dataclass(frozen=True)
class Violation:
    """Why the release is blocked: a finding and the rule it broke, or an expired waiver."""

    message: str
    finding: Finding | None = None


@dataclass
class GateResult:
    """The policy's answer for one set of findings."""

    blocking: list[Violation] = field(default_factory=list)
    waived: list[tuple[Finding, Waiver]] = field(default_factory=list)
    reported: list[Finding] = field(default_factory=list)  # visible in the report, but allowed
    unused_waivers: list[Waiver] = field(default_factory=list)  # a waiver nothing needs any more: remove it
    not_affected: list[tuple[Finding, Statement]] = field(default_factory=list)  # VEX: does not apply to the image

    @property
    def passed(self) -> bool:
        return not self.blocking


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    waivers: tuple[Waiver, ...] = ()

    @classmethod
    def from_toml(cls, path: Path) -> Policy:
        """Reads policies/*.toml: [[rules]] and optional [[waivers]] tables."""
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        rules = tuple(
            Rule(
                name=item["name"],
                package_class=PackageClass(item["package_class"]),
                min_severity=Severity[item["min_severity"].upper()],
                require_fix=item.get("require_fix", True),
            )
            for item in data.get("rules", [])
        )
        if not rules:
            raise ValueError(f"{path}: a policy needs at least one [[rules]] entry")
        waivers = tuple(
            Waiver(
                vulnerability_id=item["vulnerability_id"],
                package=item["package"],
                reason=item["reason"],
                expires=item["expires"],  # TOML has a date type: expires = 2027-01-31
            )
            for item in data.get("waivers", [])
        )
        return cls(rules, waivers)

    def evaluate(self, findings: Iterable[Finding], today: date, vex: list[Statement] | None = None) -> GateResult:
        """Sorts every finding into not affected (VEX), blocking, waived or reported; expired waivers block too."""
        result = GateResult()
        used: set[Waiver] = set()
        for waiver in self.waivers:
            if waiver.expired(today):
                result.blocking.append(
                    Violation(
                        f"Waiver for {waiver.vulnerability_id} in {waiver.package} expired on {waiver.expires}: "
                        f"fix it or renew the waiver with a new reason"
                    )
                )
        for finding in findings:
            statement = not_affected(finding, vex or [])
            if statement is not None:
                result.not_affected.append((finding, statement))
                continue
            rule = next((rule for rule in self.rules if rule.blocks(finding)), None)
            if rule is None:
                result.reported.append(finding)
                continue
            active = next((w for w in self.waivers if w.covers(finding) and not w.expired(today)), None)
            if active is not None:
                used.add(active)
                result.waived.append((finding, active))
            else:
                result.blocking.append(Violation(f"{finding.describe()}: breaks '{rule.name}'", finding))
        result.unused_waivers = [w for w in self.waivers if w not in used and not w.expired(today)]
        return result
