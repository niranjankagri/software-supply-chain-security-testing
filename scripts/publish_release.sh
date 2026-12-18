#!/usr/bin/env bash
# Moves the OCI layout from scripts/build_release.sh without changing a byte of it.
#
#   scripts/publish_release.sh load LAYOUT TAG    into the local Docker daemon as TAG, for the scanners
#   scripts/publish_release.sh push LAYOUT REF    to a registry; prints the digest it serves, fails if it is another
#   scripts/publish_release.sh tag  SOURCE REF    a second tag for SOURCE (name@digest), copied inside the registry
#
# release.yml publishes with it; reproducible.yml rehearses the same commands against a local registry on every pull
# request, so a change here is tested before it can break a release. A registry on localhost is used without TLS.
set -euo pipefail

manifest_digest() { jq -r '.manifests[0].digest' "$1/index.json"; }

tls() { # $1: the flag name skopeo wants for this command, $2: the reference
  if [[ "$2" == localhost[:/]* || "$2" == docker://localhost[:/]* ]]; then echo "--$1=false"; fi
}

served_digest() { # what the registry answers for REF: the sha256 of the manifest bytes it serves
  # shellcheck disable=SC2046 # tls prints one flag or nothing
  echo "sha256:$(skopeo inspect --raw $(tls tls-verify "$1") "docker://$1" | sha256sum | cut -d' ' -f1)"
}

command=${1:?usage: publish_release.sh load|push|tag ...}
case "$command" in
  load)
    layout=${2:?layout}; tag=${3:?tag}
    # Docker's classic image store loads only its own archive format, and skopeo's docker-daemon transport speaks an
    # API version Docker 28 refuses: so skopeo writes a docker-archive file, and docker load reads it. Only the local
    # copy for the scanners changes format; what is pushed is the layout itself.
    archive=$(mktemp -d)/image.tar
    skopeo copy --quiet "oci:$layout" "docker-archive:$archive:$tag"
    docker load --quiet --input "$archive"
    rm -f "$archive"
    docker image inspect "$tag" >/dev/null
    ;;
  push)
    layout=${2:?layout}; ref=${3:?ref}
    built=$(manifest_digest "$layout")
    # The layout as built: docker push could write other bytes. --preserve-digests fails rather than change any.
    # shellcheck disable=SC2046
    skopeo copy --quiet --preserve-digests $(tls dest-tls-verify "$ref") "oci:$layout" "docker://$ref"
    served=$(served_digest "$ref")
    [[ "$served" == "$built" ]] || { echo "the registry serves $served, the build wrote $built" >&2; exit 1; }
    echo "$served"
    ;;
  tag)
    source=${2:?source}; ref=${3:?ref}
    # shellcheck disable=SC2046
    skopeo copy --quiet --preserve-digests $(tls src-tls-verify "$source") $(tls dest-tls-verify "$ref") \
      "docker://$source" "docker://$ref"
    [[ "$(served_digest "$ref")" == "${source##*@}" ]] || { echo "$ref does not point at ${source##*@}" >&2; exit 1; }
    ;;
  *)
    echo "unknown command $command" >&2; exit 2
    ;;
esac
