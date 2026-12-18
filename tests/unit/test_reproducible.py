"""Comparing two builds: small OCI layouts written by the tests, one difference each."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
import yaml

from supplychain.cli import main
from supplychain.reproducible import compare, read_image

EPOCH = 1765000000  # SOURCE_DATE_EPOCH of the builds below
File = tuple[str, bytes, int]  # path, content, mtime


def layer_bytes(files: list[File], uname: str = "") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path, content, mtime in files:
            info = tarfile.TarInfo(path)
            info.size, info.mtime, info.mode, info.uname = len(content), mtime, 0o644, uname
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def write_blob(layout: Path, data: bytes) -> dict:
    digest = hashlib.sha256(data).hexdigest()
    (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (layout / "blobs" / "sha256" / digest).write_bytes(data)
    return {"digest": f"sha256:{digest}", "size": len(data)}


def write_layout(layout: Path, layers: list[bytes], config: dict | None = None, images: int = 1) -> Path:
    config = config if config is not None else {"created": "2025-12-06T05:46:40Z", "architecture": "amd64"}
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": write_blob(layout, json.dumps(config).encode()),
        "layers": [write_blob(layout, data) for data in layers],
    }
    descriptor = {"mediaType": manifest["mediaType"], **write_blob(layout, json.dumps(manifest).encode())}
    (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [descriptor] * images}))
    return layout


BASE: list[File] = [("etc/passwd", b"root:x:0:0\n", EPOCH)]
APP: list[File] = [("opt/app/main.py", b"print('hi')\n", EPOCH), ("opt/app/VERSION", b"1\n", EPOCH)]


def build(tmp_path: Path, name: str, app: list[File] = APP, **extra) -> Path:
    return write_layout(tmp_path / name, [layer_bytes(BASE), layer_bytes(app)], **extra)


def test_tc_801_two_identical_builds_have_the_same_digest_and_no_differences(tmp_path):
    result = compare(read_image(build(tmp_path, "a")), read_image(build(tmp_path, "b")))
    assert result.identical
    assert result.digests[0] == result.digests[1]
    assert (result.config, result.layers) == ([], [])
    assert "IDENTICAL" in result.markdown()


def test_tc_802_a_timestamp_is_named_with_its_layer_and_file(tmp_path):
    late = [("opt/app/main.py", b"print('hi')\n", EPOCH + 60), APP[1]]
    result = compare(read_image(build(tmp_path, "a")), read_image(build(tmp_path, "b", late)))
    assert not result.identical
    # The base layer is the same, so only layer 2 is listed, and only the one attribute that differs
    assert result.layers == ["layer 2: `opt/app/main.py` (mtime)"]


def test_tc_803_changed_content_and_a_file_in_only_one_build(tmp_path):
    other = [("opt/app/main.py", b"print('hello')\n", EPOCH), ("opt/app/main.pyc", b"\x00", EPOCH)]
    result = compare(read_image(build(tmp_path, "a")), read_image(build(tmp_path, "b", other)))
    assert result.layers == [
        "layer 2: `opt/app/VERSION` only in build 1",
        "layer 2: `opt/app/main.py` (size, content)",
        "layer 2: `opt/app/main.pyc` only in build 2",
    ]


def test_tc_804_a_config_field_is_named(tmp_path):
    later = {"created": "2026-12-18T05:00:00Z", "architecture": "amd64"}
    result = compare(read_image(build(tmp_path, "a")), read_image(build(tmp_path, "b", config=later)))
    assert not result.identical
    assert result.config == ["created"]
    assert result.layers == []  # the files are the same: only the config makes the digests differ
    assert "`created`" in result.markdown()


def test_tc_805_same_files_and_metadata_but_other_bytes_is_still_a_difference(tmp_path):
    # A tar header field the listing does not compare (the owner's name): the layer digest still changes
    a = write_layout(tmp_path / "a", [layer_bytes(APP)])
    b = write_layout(tmp_path / "b", [layer_bytes(APP, uname="builder")])
    result = compare(read_image(a), read_image(b))
    assert not result.identical
    assert result.layers == ["layer 1: same files and metadata, different bytes (tar headers or compression)"]


def test_tc_806_a_multi_platform_index_is_refused(tmp_path):
    with pytest.raises(ValueError, match="expected one image, found 2 manifests"):
        read_image(build(tmp_path, "a", images=2))


def test_tc_807_the_rebuild_command_fails_exactly_when_the_builds_differ(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    same = [str(build(tmp_path, "a")), str(build(tmp_path, "b"))]
    assert main(["rebuild", *same]) == 0
    late = [("opt/app/main.py", b"print('hi')\n", EPOCH + 1), APP[1]]
    assert main(["rebuild", same[0], str(build(tmp_path, "c", late))]) == 1
    assert "## Reproducible build: DIFFERENT" in capsys.readouterr().out


WORKFLOWS = Path(__file__).parents[2] / ".github" / "workflows"


def run_lines(workflow: str) -> str:
    """Every `run:` script of a workflow, joined: the commands, without the comments."""
    data = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    scripts = [step.get("run", "") for job in data["jobs"].values() for step in job.get("steps", [])]
    return "\n".join(line for script in scripts for line in script.splitlines() if not line.strip().startswith("#"))


def test_tc_808_the_published_release_is_the_reproducible_build():
    # The release must be built by the script the reproducible check runs, and published without being rebuilt or
    # re-encoded: a plain docker build or docker push would publish a digest nobody can rebuild
    release, reproducible = run_lines("release.yml"), run_lines("reproducible.yml")
    assert "scripts/build_release.sh release-oci" in release
    assert "scripts/build_release.sh rebuilt" in release  # the rebuild job
    assert "scripts/build_release.sh" in reproducible
    assert "docker build " not in release and "docker buildx build" not in release
    assert "docker push" not in release
    assert "scripts/publish_release.sh push release-oci" in release
    assert "scripts/publish_release.sh tag" in release
    for command in ("load", "push", "tag"):  # rehearsed on every pull request
        assert f"scripts/publish_release.sh {command}" in reproducible
    script = (Path(__file__).parents[2] / "scripts" / "publish_release.sh").read_text(encoding="utf-8")
    copies = [line for line in script.splitlines() if line.strip().startswith("skopeo copy")]
    to_registry = [line for line in copies if "docker://" in line or line.rstrip().endswith("\\")]
    assert len(to_registry) == 2 and all("--preserve-digests" in line for line in to_registry)
