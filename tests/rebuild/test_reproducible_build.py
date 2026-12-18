"""The release Dockerfile, built twice from the same commit on two runners, gives the same image.

Run by .github/workflows/reproducible.yml with REBUILD_DIRS="<layout 1> <layout 2>"; skipped without it.
"""

from __future__ import annotations

import json
import os
import tarfile
from datetime import UTC, datetime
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


def file_in_image(layout: Path, path: str) -> bytes:
    """The file as the running container sees it: from the last layer that has it."""
    index = json.loads((layout / "index.json").read_text(encoding="utf-8"))
    blob = lambda digest: layout / "blobs" / digest.replace(":", "/")  # noqa: E731
    manifest = json.loads(blob(index["manifests"][0]["digest"]).read_bytes())
    for layer in reversed(manifest["layers"]):
        with tarfile.open(blob(layer["digest"]), "r:*") as archive:
            try:
                member = archive.getmember(path)
            except KeyError:
                continue
            handle = archive.extractfile(member)
            assert handle is not None
            return handle.read()
    raise AssertionError(f"{path} is in no layer")


def test_tc_811_nothing_in_the_image_depends_on_the_day_of_the_build():
    """TC-810 compares two builds of the same day. The dates a build writes must come from the commit instead."""
    epoch = int(os.environ["REBUILD_EPOCH"])
    image = read_image(Path(DIRS[0]))
    assert image.config["created"] == datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    # useradd writes "days since 1970" of the last password change into /etc/shadow
    shadow = file_in_image(Path(DIRS[0]), "etc/shadow").decode()
    [entry] = [line for line in shadow.splitlines() if line.startswith("shipyard:")]
    # Empty, not "the commit's day": on a PR the commit is from today, and that would prove nothing
    assert entry.split(":")[2] == "", f"/etc/shadow still holds a date: {entry}"
