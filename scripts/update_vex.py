"""Writes policies/vex/shipyard.openvex.json from the release image's scan reports and policies/vex/assessments.toml.

    python scripts/scan_images.py                     # or download the sboms-and-scans artifact of a CI run
    python scripts/update_vex.py --reports reports/release

One not_affected statement for every vulnerability the scanners report in an assessed package. When the statements
are the same as in the file, the file is left as it is (same timestamp, same version), so a rerun is no change.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from supplychain import vex  # noqa: E402
from supplychain.scanners import load_report, merge  # noqa: E402

OUTPUT = ROOT / "policies" / "vex" / "shipyard.openvex.json"
ASSESSMENTS = ROOT / "policies" / "vex" / "assessments.toml"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reports", type=Path, required=True, help="folder with trivy-image.json and grype.json")
    args = parser.parse_args()
    findings = merge([load_report(args.reports / name).findings() for name in ("trivy-image.json", "grype.json")])
    previous = json.loads(OUTPUT.read_text(encoding="utf-8")) if OUTPUT.exists() else None
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    version = previous["version"] + 1 if previous else 1
    document = vex.document(vex.load_assessments(ASSESSMENTS), findings, now, version)
    if previous and previous["statements"] == document["statements"]:
        print(f"{OUTPUT.relative_to(ROOT)}: no change ({len(document['statements'])} statements)")
        return 0
    vex.parse(document)  # the gate must be able to read what is written
    OUTPUT.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{OUTPUT.relative_to(ROOT)}: version {version}, {len(document['statements'])} statements")
    return 0


if __name__ == "__main__":
    sys.exit(main())
