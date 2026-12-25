# Changelog

All notable changes to `sorane-xml`, `sorane-gov-xml`, and the public document viewer are documented here.

## Unreleased

## 0.12.1 (2026-12-25)

- Extracted `sorane-xml`, `sorane-gov-xml`, and the public document viewer from [`sorane-dev/mark`](https://github.com/sorane-dev/mark) into a dedicated repository (`sorane-dev/xml`) with preserved git history, focused workspace `Cargo.lock`, dedicated CI/release workflows, and package-scoped CycloneDX 1.6 SBOM generation.
- Modularized `crates/sorane-gov-xml/wasm/viewer/viewer.mjs` into 7 focused ES modules under `viewer/modules/` with deterministic zero-dependency bundling in `assemble.mjs`, and deduplicated Wasm wrappers/loaders (`#1`).
- Aligned `egov::is_egov_zip` and `detect_kind` with official ZIP packages (`#2`).
- Improved real-world PDF/CMS signature verification and viewer handling (`#3`):
  - Support permission-protected PDFs encrypted with an empty user password (while rejecting user-password-locked PDFs cleanly), lenient non-signature object fallback with strict XRef integrity checks, signature discovery via page `/Annots` and catalog `/Perms`, indirect `/ByteRange`/`/Contents`, literal `/Contents`, and multi-timestamp unsigned attributes.
  - Add bounded BER-to-DER CMS normalization (indefinite-length encodings and constructed `OCTET STRING`), preserve non-canonical `signedAttrs` order for fallback verification, support coexisting `signingCertificate` v1/v2, and support `RSASSA-PSS` and `ecPublicKey` ECDSA signatures.
  - Sniff `%PDF-` within the first 1024 bytes in the viewer and CLI, auto-open the viewer details panel on signature verification errors, and guard `applyPrintFit` and iframe drag-and-drop so dropped PDFs stay in the viewer.

## 0.12.0 (2026-12-25 — extracted from `sorane-dev/mark`)

- e-Gov official adoption readiness: XAdES-XL/A and PAdES-LT/LTA (`/DSS`) offline LTV verification, Strict-CSP split viewer bundle (`--strict-csp`, zero `'unsafe-inline'`, SHA-384 SRI, optional same-origin `--revocation-proxy`), multi-file & folder drop Virtual ZIP packaging, A4 print auto-fit, JIS X 8341-3:2016 AA accessibility alignment, and CycloneDX 1.6 SBOM generation.
- Prior release history (v0.1.0–v0.12.0) is preserved in [`sorane-dev/mark/CHANGELOG.md`](https://github.com/sorane-dev/mark/blob/main/CHANGELOG.md) and in this repository's git log.
