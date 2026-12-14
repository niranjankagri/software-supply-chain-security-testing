"""The case list in docs/manual-test-cases.md and the cases in the code stay the same list."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parents[2]


def ids_in_code() -> set[str]:
    found = set()
    for path in [*ROOT.glob("tests/**/test_*.py"), ROOT / "scripts" / "verify_release.py"]:
        text = path.read_text(encoding="utf-8")
        found |= {f"TC-{n}" for n in re.findall(r"def test_tc_(\d{3})_", text)}
        if path.name == "verify_release.py":
            found |= set(re.findall(r'Check\(\s*"(TC-\d{3})"', text))
    return found


def ids_in_doc() -> set[str]:
    doc = (ROOT / "docs" / "manual-test-cases.md").read_text(encoding="utf-8")
    return set(re.findall(r"^\| (TC-\d{3}) \|", doc, re.MULTILINE))


def test_tc_511_every_case_in_the_code_is_documented_and_the_other_way_round():
    code, doc = ids_in_code(), ids_in_doc()
    assert len(code) >= 70
    assert sorted(code - doc) == [], "in the code but not in docs/manual-test-cases.md"
    assert sorted(doc - code) == [], "in docs/manual-test-cases.md but not in the code"
