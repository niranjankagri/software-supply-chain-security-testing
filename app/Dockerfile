# syntax=docker/dockerfile:1
# Shipyard's container image. Built twice in CI: with requirements.txt (the release) and with
# vulnerable/pins.txt (the deliberately vulnerable image the gate must refuse). Build from the repository
# root:  docker build -f app/Dockerfile -t shipyard:local .

# The base image is pinned by digest, not only by tag: "3.13-slim" moves every few days, a digest is one exact
# image. Dependabot proposes the new digest, so base-image fixes still arrive, through a reviewed pull request.
ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS build
ARG REQUIREMENTS=requirements.txt
COPY app/${REQUIREMENTS} /tmp/requirements.txt
# --require-hashes: every package must match a pinned SHA-256; --no-deps: nothing outside the list gets in.
# --no-compile, then compileall with unchecked-hash: pip's own .pyc files carry the time of the install, so two builds
# of the same commit differed in every one of them (reproducible.yml). A hash-based .pyc depends only on its source.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --no-compile --require-hashes --no-deps -r /tmp/requirements.txt \
    && /opt/venv/bin/pip uninstall --yes pip \
    && /opt/venv/bin/python -m compileall -q --invalidation-mode unchecked-hash /opt/venv/lib

FROM ${PYTHON_IMAGE}
# The commit the image was built from; GET /api/version reports it (the provenance attestation names the same one)
ARG SHIPYARD_COMMIT=unknown
LABEL org.opencontainers.image.source="https://github.com/niranjankagri/software-supply-chain-security-testing" \
      org.opencontainers.image.description="Shipyard release-notes service (supply-chain testing demo)" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.revision="${SHIPYARD_COMMIT}"
# pip is a build tool: the running service never needs it, so it is not shipped (and cannot raise findings)
# useradd writes today's date (days since 1970) as the last password change into /etc/shadow, so a rebuild next week
# would differ. The account has no password; the empty field just means "no password aging" (tests/rebuild TC-811).
RUN python -m pip uninstall --yes pip \
    && useradd --system --uid 10001 --no-create-home shipyard \
    && sed -i -E 's/^(shipyard:[^:]*:)[0-9]*:/\1:/' /etc/shadow
COPY --from=build /opt/venv /opt/venv
COPY app/shipyard /opt/shipyard/shipyard
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/shipyard \
    PYTHONDONTWRITEBYTECODE=1 \
    SHIPYARD_COMMIT=${SHIPYARD_COMMIT}
USER 10001
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "shipyard.app:application"]
