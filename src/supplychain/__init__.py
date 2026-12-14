"""Supply-chain checks for a container release: SBOMs, a vulnerability gate, and build provenance.

model       Finding and Component, the value objects everything else works with
scanners    Trivy and Grype reports -> findings (adapters, chosen by a factory)
sbom        CycloneDX and SPDX -> one SBOM model, and the completeness checks
policy      the release policy (rules as strategies, waivers with an end date)
provenance  checks on verified attestations: who built the artifact, from what, where
report      Markdown for the GitHub job summary
cli         `supplychain gate | sbom | provenance`, exit 1 when the release must stop
"""
