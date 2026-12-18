#!/usr/bin/env bash
# Builds the release image of the checked-out commit as an OCI layout in DEST, and prints its manifest digest last.
#
#   scripts/build_release.sh DEST
#
# The one build of the release: release.yml publishes exactly this output, and reproducible.yml and release.yml's
# rebuild job run the same script on other runners to show that the published digest comes from the commit and
# nothing else. Everything that could differ between two machines is fixed here:
#   - BuildKit itself, pinned by digest (another BuildKit could write other layer bytes)
#   - SOURCE_DATE_EPOCH = the commit's time, and every file timestamp in the layers rewritten to it
#   - no cache, one platform, no BuildKit provenance or SBOM (they carry the build time; release.yml attests instead)
set -euo pipefail

dest=${1:?usage: scripts/build_release.sh DEST}
# Update the tag and its digest together (Docker Hub lists the digest under the tag)
buildkit_image="moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
builder="shipyard-release"

docker buildx inspect "$builder" >/dev/null 2>&1 \
  || docker buildx create --name "$builder" --driver docker-container --driver-opt "image=$buildkit_image" >/dev/null

commit=$(git rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct "$commit")
export SOURCE_DATE_EPOCH

docker buildx build --builder "$builder" --no-cache --platform linux/amd64 --provenance=false --sbom=false \
  --file app/Dockerfile --build-arg SHIPYARD_COMMIT="$commit" --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
  --output "type=oci,dest=$dest,tar=false,rewrite-timestamp=true" . >&2

digest=$(jq -r '.manifests[0].digest' "$dest/index.json")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no manifest digest in $dest/index.json" >&2; exit 1; }
echo "$digest"
