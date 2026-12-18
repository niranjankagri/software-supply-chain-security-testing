"""Two builds of the same commit, compared: the same image digest, or the files that make them differ.

Reads OCI image layouts (``docker buildx build --output type=oci,tar=false``), so no registry and no Docker daemon
are needed. A digest says only *that* two images differ; the listing says *where*: which layer, which file, and
which attribute (content, timestamp, owner, mode). That is what tells a fix from a guess.
"""

from __future__ import annotations

import hashlib
import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


@dataclass(frozen=True)
class Entry:
    """One file of a layer, with everything that ends up in the layer's bytes."""

    kind: str  # file, dir, symlink, hardlink, other
    mode: int
    owner: tuple[int, int]
    mtime: int
    size: int
    content: str  # sha256 of a file, the target of a link, "" otherwise

    def differences(self, other: Entry) -> list[str]:
        names = ("kind", "mode", "owner", "mtime", "size", "content")
        return [name for name in names if getattr(self, name) != getattr(other, name)]


@dataclass(frozen=True)
class Layer:
    digest: str
    entries: dict[str, Entry]


@dataclass(frozen=True)
class Image:
    manifest_digest: str
    config: dict[str, Any]
    layers: list[Layer]


@dataclass
class Comparison:
    identical: bool
    digests: tuple[str, str]
    config: list[str] = field(default_factory=list)  # top-level config keys that differ
    layers: list[str] = field(default_factory=list)  # one line per difference, "layer N: path (what)"

    def markdown(self, title: str = "Reproducible build") -> str:
        verdict = "IDENTICAL" if self.identical else "DIFFERENT"
        lines = [f"## {title}: {verdict}", "", f"- Build 1: `{self.digests[0]}`", f"- Build 2: `{self.digests[1]}`"]
        if self.config:
            lines += ["", "Image config differs in: " + ", ".join(f"`{key}`" for key in self.config)]
        if self.layers:
            shown = self.layers[:50]
            lines += ["", "| Difference |", "|---|", *[f"| {line} |" for line in shown]]
            if len(self.layers) > len(shown):
                lines.append(f"| ... and {len(self.layers) - len(shown)} more |")
        return "\n".join(lines) + "\n"


def _blob(layout: Path, digest: str) -> Path:
    algorithm, value = digest.split(":", 1)
    return layout / "blobs" / algorithm / value


def _json_blob(layout: Path, digest: str) -> Any:
    return json.loads(_blob(layout, digest).read_bytes())


def _entry(archive: tarfile.TarFile, member: tarfile.TarInfo) -> Entry:
    content = ""
    if member.isfile():
        kind = "file"
        handle = archive.extractfile(member)
        assert handle is not None
        content = hashlib.sha256(handle.read()).hexdigest()
    elif member.isdir():
        kind = "dir"
    elif member.issym():
        kind, content = "symlink", member.linkname
    elif member.islnk():
        kind, content = "hardlink", member.linkname
    else:
        kind = "other"
    return Entry(kind, member.mode, (member.uid, member.gid), int(member.mtime), member.size, content)


def read_layer(path: Path, digest: str) -> Layer:
    entries = {}
    with tarfile.open(path, "r:*") as archive:  # gzip or uncompressed: tarfile detects which
        for member in archive:
            entries[member.name.removeprefix("./")] = _entry(archive, member)
    return Layer(digest, entries)


def read_image(layout: Path) -> Image:
    """The single image of an OCI layout. A multi-platform index is refused: compare one platform at a time."""
    index = json.loads((layout / "index.json").read_text(encoding="utf-8"))
    manifests = index["manifests"]
    if len(manifests) != 1:
        raise ValueError(f"{layout}: expected one image, found {len(manifests)} manifests")
    descriptor = manifests[0]
    manifest = _json_blob(layout, descriptor["digest"])
    if manifest.get("mediaType", descriptor.get("mediaType")) not in MANIFEST_TYPES:
        raise ValueError(f"{layout}: {descriptor['digest']} is not an image manifest (an index? build one platform)")
    config = _json_blob(layout, manifest["config"]["digest"])
    layers = [read_layer(_blob(layout, layer["digest"]), layer["digest"]) for layer in manifest["layers"]]
    return Image(descriptor["digest"], config, layers)


def compare(first: Image, second: Image) -> Comparison:
    result = Comparison(
        first.manifest_digest == second.manifest_digest, (first.manifest_digest, second.manifest_digest)
    )
    keys = sorted(set(first.config) | set(second.config))
    result.config = [key for key in keys if first.config.get(key) != second.config.get(key)]
    if len(first.layers) != len(second.layers):
        result.layers.append(f"layer count: {len(first.layers)} and {len(second.layers)}")
    for number, (a, b) in enumerate(zip(first.layers, second.layers, strict=False), start=1):
        if a.digest == b.digest:
            continue
        for path in sorted(set(a.entries) | set(b.entries)):
            if path not in b.entries:
                result.layers.append(f"layer {number}: `{path}` only in build 1")
            elif path not in a.entries:
                result.layers.append(f"layer {number}: `{path}` only in build 2")
            elif changed := a.entries[path].differences(b.entries[path]):
                result.layers.append(f"layer {number}: `{path}` ({', '.join(changed)})")
        if list(a.entries) != list(b.entries) and not any(
            line.startswith(f"layer {number}:") for line in result.layers
        ):
            result.layers.append(f"layer {number}: same files in a different order")
        if not any(line.startswith(f"layer {number}:") for line in result.layers):
            # Same files, same metadata, still other bytes: tar headers (uname, pax records) or compression
            result.layers.append(
                f"layer {number}: same files and metadata, different bytes (tar headers or compression)"
            )
    return result
