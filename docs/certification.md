# Verification and certification roadmap

The source archive attestation establishes provenance, not correctness, authorship of each contribution, or security certification. The source SBOM is a scan of tracked source; it may omit runtime, OS, C++ and unresolved transitive dependencies. The Python regression suite does not validate every module or platform.

Before first release:
- [ ] Confirm licensing and contributor rights; add LICENSE only after approval.
- [ ] Review tracked files and entire Git history for private data and secrets.
- [ ] Pin third-party action revisions and resolve/pin runtime dependencies; audit vulnerabilities.
- [ ] Enable private vulnerability reporting and branch rules requiring CI and review where available.
- [ ] Confirm citation authors and version; run tests and source provenance workflow on main.
- [ ] Download outputs, verify checksums and GitHub attestations; review SBOM scope.
- [ ] Register Zenodo integration before publishing a reviewed tagged release; record assigned DOI.
- [ ] Complete OpenSSF self-assessment with actual evidence and register copyright if applicable.

## Verify outputs

From the extracted GitHub Actions artifact directory:

```sh
sha256sum -c SHA256SUMS
gh attestation verify medusa-source.tar.gz -R Tel4vivsempty/medusa-forensic-engine
gh attestation verify medusa-source.tar.gz -R Tel4vivsempty/medusa-forensic-engine --predicate-type https://spdx.dev/Document/v2.3
```

No external badge, DOI, license or legal registration is asserted until actually granted or adopted.
