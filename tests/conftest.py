"""Shared test helpers: where the fixtures are, and validation against the official SBOM schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator, Draft201909Validator
from referencing import Registry, Resource

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMAS = Path(__file__).parent / "schemas"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def fixture_path(name: str) -> Path:
    return FIXTURES / name


def _registry() -> Registry:
    """The CycloneDX schema refers to three other schemas by $id; serve them from tests/schemas."""
    resources = []
    for path in SCHEMAS.glob("*.json"):
        schema = load_json(path)
        resources.append((schema["$id"], Resource.from_contents(schema)))
        resources.append((path.name, Resource.from_contents(schema)))  # relative refs: "spdx.schema.json"
    return Registry().with_resources(resources)


def schema_errors(document: dict[str, Any]) -> list[str]:
    """Validation errors of a CycloneDX 1.7 or SPDX 2.3 JSON document against its official schema."""
    if document.get("bomFormat") == "CycloneDX":
        validator: Draft7Validator | Draft201909Validator = Draft7Validator(
            load_json(SCHEMAS / "bom-1.7.schema.json"), registry=_registry()
        )
    else:
        validator = Draft201909Validator(load_json(SCHEMAS / "spdx-2.3.schema.json"))
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in validator.iter_errors(document)]


@pytest.fixture
def write_json(tmp_path: Path):
    """Writes a (changed) document to a temporary file and returns its path."""

    def write(name: str, data: Any) -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    return write
