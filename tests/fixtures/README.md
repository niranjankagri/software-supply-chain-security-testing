# Test fixtures

Real tool output, trimmed by `scripts/refresh_fixtures.py` to a reviewable size. Nothing here is written by hand.

| File | What it is |
|---|---|
| `trivy-release.json`, `trivy-vulnerable.json` | `trivy image --format json` of the two Shipyard images; one base-image finding per severity and fix state, every library finding |
| `grype-release.json`, `grype-vulnerable.json` | `grype sbom:sbom.cdx.json -o json`; every library finding, one base-image finding per kind |
| `sbom-*.cdx.json`, `sbom-*.spdx.json` | Syft's CycloneDX 1.7 and SPDX 2.3 SBOMs; the Python packages, three Debian packages and the OS. Still valid against the official schemas (TC-101) |
| `verification-gh-cli.json` | `gh attestation verify` output for a public GitHub CLI release (`cli/cli` v2.107.0, `gh_2.107.0_linux_amd64.tar.gz`), subject list cut to two files and the signed bundle dropped |

Scanned on 14 Dec 2026 with Trivy 0.77.0, Syft 1.57.2 and Grype 0.122.1. Refresh with:

```
python scripts/scan_images.py
python scripts/refresh_fixtures.py
```

The GitHub CLI attestation is used because it is a real, publicly verifiable provenance attestation that does not
change; this repository's own attestations are verified live in the release workflow (TC-611 to TC-620).
