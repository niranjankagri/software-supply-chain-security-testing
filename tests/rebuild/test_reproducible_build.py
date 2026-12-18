"""The release Dockerfile, built twice from the same commit on two runners, gives the same image.

Run by .github/workflows/reproducible.yml with REBUILD_DIRS="<layout 1> <layout 2>"; skipped without it.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from supplychain.reproducible import compare, read_image

DIRS = os.environ.get("REBUILD_DIRS", "").split()

pytestmark = [
    pytest.mark.rebuild,
    pytest.mark.skipif(len(DIRS) != 2, reason="REBUILD_DIRS is not set: run reproducible.yml"),
]


def test_tc_810_two_builds_of_the_same_commit_are_byte_for_byte_identical():
    first, second = (read_image(Path(d)) for d in DIRS)
    result = compare(first, second)
    assert result.identical, result.markdown()
    # Not two empty images: the release's own files are in there
    files = {path for layer in first.layers for path in layer.entries}
    assert {"opt/shipyard/shipyard/app.py", "opt/venv/bin/gunicorn"} <= files
