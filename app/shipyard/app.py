"""The WSGI application: three read-only routes, served by Gunicorn in the container image.

Werkzeug does the routing and the request/response objects; Gunicorn serves it. Both are real third-party
dependencies on purpose: they are what the SBOM lists and what the vulnerability gate checks (the "vulnerable"
image pins releases with known HIGH advisories, the normal image pins fixed releases).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from typing import Any

from werkzeug.exceptions import HTTPException, NotFound
from werkzeug.routing import Map, Rule
from werkzeug.wrappers import Request, Response

from shipyard import __version__

# The release notes the service answers with. A real service would read them from a database; a constant keeps
# the image free of anything but the two dependencies under test.
RELEASES: list[dict[str, str]] = [
    {"version": "1.0.0", "date": "2026-12-14", "summary": "First release: release notes over HTTP."},
]


def _json(body: Any, status: int = 200) -> Response:
    return Response(json.dumps(body), status=status, mimetype="application/json")


class ShipyardApp:
    """Routes a request to its handler; every answer is JSON, errors included."""

    def __init__(self) -> None:
        self.url_map = Map(
            [
                Rule("/health", endpoint="health", methods=["GET"]),
                Rule("/api/version", endpoint="version", methods=["GET"]),
                Rule("/api/releases", endpoint="releases", methods=["GET"]),
            ]
        )

    def health(self, request: Request) -> Response:
        return _json({"status": "ok"})

    def version(self, request: Request) -> Response:
        # SHIPYARD_COMMIT is set at build time (Dockerfile build argument), so a running container says which
        # commit it was built from: the same commit its provenance attestation names.
        return _json({"version": __version__, "commit": os.environ.get("SHIPYARD_COMMIT", "unknown")})

    def releases(self, request: Request) -> Response:
        return _json(RELEASES)

    def dispatch(self, request: Request) -> Response:
        adapter = self.url_map.bind_to_environ(request.environ)
        try:
            endpoint, _ = adapter.match()
            return getattr(self, endpoint)(request)
        except NotFound:
            return _json({"error": "Not found"}, status=404)
        except HTTPException as error:
            return _json({"error": error.name}, status=error.code or 500)

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        return self.dispatch(Request(environ))(environ, start_response)


# Gunicorn's entry point: gunicorn shipyard.app:application
application = ShipyardApp()
