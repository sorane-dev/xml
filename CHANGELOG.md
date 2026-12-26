# Changelog

All notable changes to `sorane-xml`, `@sorane/xml`, and the public document viewer are documented here.

## Unreleased

## 0.13.0 (2026-12-26)

- **Consolidated `sorane-gov-xml` / `@sorane/gov-xml` into `sorane-xml` / `@sorane/xml`**:
  - Removed the thin `crates/sorane-gov-xml` facade crate and enabled `jp-gov` and `jp-trust-anchors` in `sorane-xml`'s default and `cli` features (still opt-out via `default-features = false` and `@sorane/xml`'s `compact` Wasm variant).
  - Relocated the standalone & Strict-CSP public document viewer (`viewer.html` / `viewer-strict`) to `crates/sorane-xml/wasm/viewer/` and included `./viewer.html` in the `@sorane/xml` npm package.
  - Simplified CI, crates.io publishing, and GitHub Release / npm workflows to a single `sorane-xml` / `@sorane/xml` pipeline on `v*` tags.
- **ZIP-embedded PDF & attachment verification/preview**:
  - Verify PAdES/CMS signatures on PDFs embedded inside e-Gov ZIP packages (including 1-level nested ZIPs) via `EgovZipVerification::pdf_sources` and `integrity_matches()`.
  - Surface ZIP attachments (`pdf`, `image`, `text`/`csv`) in local viewer previews with on-demand Worker extraction (`extract_local_zip_entry_bytes`), in-package link navigation, and WebMCP `get_document_overview` attachment listing.
- **Real-world signature metadata, XAdES compatibility, TSA preset hooks & revocation proxy reference**:
  - Extract and display PDF signature metadata (`/Name`, `/Reason` incl. UTF-16BE, `/Location`, `/M` signing time, and `/DocMDP` permission levels `/P` 1–3).
  - Prefer `SigningCertificateV2` when coexisting with v1 `SigningCertificate`, and support SHA-256/384/512 inside standalone v1 `SigningCertificate` while continuing to reject SHA-1.
  - Add optional `tsa_presets` schema/UI support in the viewer and a reference same-origin revocation proxy (`examples/revocation-proxy/worker.mjs`).
- **Viewer audit print & CLI batch verification / SARIF**:
  - Add A4 portrait printable verification report (`検証レポート印刷`, strict-CSP compatible) to the public document viewer.
  - Extend `sorane-xml verify` to support multiple file paths, recursive directory verification (`.xml`, `.zip`, `.pdf`), and `--format json|sarif|summary` (preserving single-file default JSON compatibility).
- **Pure-Rust XSLT 1.0 / XPath 1.0 & sandbox hardening**:
  - Implement `<xsl:processing-instruction>`, `<xsl:message terminate="yes|no">`, `unparsed-entity-uri()`, AVT evaluation for `<xsl:sort>` (`order`, `data-type`, `case-order`) and `<xsl:number format="...">`, and Japanese numbering tokens (`あ`, `ア`, `い`, `イ`, `一`, `①`, `０１`).
  - Align HTML sanitizer `<?` handling with HTML5 bogus-comment termination (`>`) and add deterministic fuzz/robustness stress tests across BER CMS, PDF, ZIP, XML, XSLT, and CDR parsers.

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
