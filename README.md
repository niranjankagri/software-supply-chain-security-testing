# Software supply-chain security testing

Tests a container release pipeline the way an attacker or an auditor would question it: does it know what is
inside the image, does it refuse an image with known vulnerabilities, and can anyone prove where a published image
was built?

- **SBOMs:** Syft writes CycloneDX 1.7 and SPDX 2.3 SBOMs of the image. Both are checked against the official
  schemas, for the minimum elements, against the pinned requirements, and against each other.
- **Vulnerability gate:** Trivy scans the image and Grype scans the SBOM. A policy file decides what blocks a
  release, and waivers expire. The gate blocks a deliberately vulnerable image and passes the remediated one.
- **Build provenance:** the release workflow pushes the image to GHCR only after the gate passes. It then signs SLSA
  build provenance and an SBOM attestation with GitHub artifact attestations. A separate read-only job verifies them
  as a consumer would, and checks that tampered or foreign artifacts are refused.

```
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"     # (bin/ on Linux and macOS)
pytest                                                            # unit tests on recorded scanner output
python scripts/scan_images.py && REPORTS_DIR=reports pytest -m pipeline   # real images; needs Docker
```

Documentation, results and screenshots follow in the next change.

## License

MIT
