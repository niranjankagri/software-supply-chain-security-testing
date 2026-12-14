"""Shipyard, the service being released: its routes answer as the container's smoke test expects."""

from __future__ import annotations

import pytest
from werkzeug.test import Client

from shipyard import __version__
from shipyard.app import ShipyardApp


@pytest.fixture
def client():
    return Client(ShipyardApp())


def test_tc_001_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_tc_002_version_reports_the_commit_the_image_was_built_from(client, monkeypatch):
    monkeypatch.setenv("SHIPYARD_COMMIT", "abc123")
    assert client.get("/api/version").json == {"version": __version__, "commit": "abc123"}


def test_tc_003_releases(client):
    releases = client.get("/api/releases").json
    assert releases[0]["version"] == __version__


def test_tc_004_errors_are_json_too(client):
    missing = client.get("/nope")
    assert (missing.status_code, missing.json) == (404, {"error": "Not found"})
    wrong_method = client.post("/health")
    assert (wrong_method.status_code, wrong_method.json) == (405, {"error": "Method Not Allowed"})
