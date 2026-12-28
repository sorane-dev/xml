# Security Policy

## Supported Versions

Security fixes are maintained on the latest minor release series of `sorane-xml`, its corresponding npm / WebAssembly package (`@sorane/xml`), and standalone / strict-CSP 公文書ビューア distributions.

| Release Series | Supported |
| --- | --- |
| Latest `v1.0.x` | Yes |
| Pre-1.0 releases (`v0.x`) | Best-effort advisories; upgrade to `v1.0.x` |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

1. Use GitHub Private Vulnerability Reporting (Security Advisories) on [`sorane-dev/xml`](https://github.com/sorane-dev/xml/security/advisories/new).
2. Include, where possible:
   - Affected crate, binary, npm package, or viewer distribution (`viewer.html` vs `--strict-csp`)
   - Minimal reproduction input (e.g., XML, XSLT, ZIP, PDF, or Markdown sample) and expected vs actual behavior
   - Impact assessment (e.g., parser DoS, XXE/SSRF bypass, sandbox escape, signature/PKI verification bypass)

### Response Targets

- **Acknowledgement**: within 3 business days
- **Initial triage and severity classification**: within 7 business days
- **Coordinated disclosure**: patch release, regression test, and GitHub Security Advisory (with CVE assignment where applicable) once a fix is verified

## Security Architecture & Boundaries

`sorane-xml` enforces the following defense-in-depth invariants across CLI, Rust library, and WebAssembly builds:

- **Memory safety**: `#![forbid(unsafe_code)]` across `sorane-trust`, `sorane-pdf`, and `sorane-xml`.
- **Zero-upload offline processing**: The standalone `viewer.html` enforces `connect-src 'none'` and performs all XSLT rendering, cryptographic verification, static security auditing, and CDR reconstruction locally inside an isolated Web Worker.
- **Strict-CSP hosted deployment**: `assemble.mjs --strict-csp` outputs an externalized bundle with zero `'unsafe-inline'`, `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, SHA-384 Subresource Integrity (`integrity`), and `SHA256SUMS.txt`. Any optional portal revocation proxy (`data-revocation-proxy`) is strictly same-origin and opt-in.
- **Parser & archive hardening**: DTD / XXE / XInclude / external entity rejection, bounded XML depth (128), bounded XML signature verification input (16 MiB) and C14N output (32 MiB per reference / 64 MiB cumulative), ZIP bomb / Zip Slip / nested-ZIP depth guards, and XPath AST / XSLT step, recursion, working-memory, and output limits.
- **Iframe sandboxing**: Rendered XSLT / official form HTML executes inside a sandboxed iframe (`default-src 'none'`, no scripts, rewritten in-package links).
- **Cryptographic & PKI separation**: Document integrity (`SignatureValue` / reference digests) is strictly separated from PKI certificate-path trust (`SignerTrust`) and revocation evidence (explicit CRLs/OCSP and cryptographically authenticated embedded XAdES/PAdES LTV artifacts).
- **Supply-chain transparency**: Release workflows publish pinned GitHub Actions SHAs, reproducible path-remapped binaries checked for leaked host paths, `SHA256SUMS.txt`, npm provenance attestations, and CycloneDX 1.6 SBOMs (`scripts/generate-sbom.mjs`).

## Trust-Anchor Governance

Bundled Japanese government CA presets (maintained in [`sorane-dev/trust`](https://github.com/sorane-dev/trust) at `assets/trust_anchors/public-documents.json`) pin DER certificates with SHA-256 fingerprints and official source URLs (GPKI, Japan Government Root CA, LGPKI, MOJ Commercial Registration CA, JPKI). Trust-anchor updates require:

1. Verification against the issuing authority's published fingerprint page (`fingerprint_source`)
2. Passing SHA-256 integrity verification during both Rust compilation and `assemble.mjs` builds
3. Explicit release-note disclosure of added, rotated, or retired CA roots and intermediates
