# soraneXML v1.0 Stability & SemVer Policy

This document defines the stability guarantees and compatibility boundaries for `sorane-xml` (Rust crate / CLI), `@sorane/xml` (WebAssembly npm package), the public document viewer (`viewer.html` / `viewer-strict`), and the official Draft 2020-12 JSON Schemas.

## 1. Stable Surfaces (SemVer Protected from `v1.0.0`)

1. **Rust Crate (`sorane-xml`)**:
   - Top-level re-exports in `sorane_xml` (`inspect`, `audit_xml_security`, `disarm_xml`, `diff_xml`, `detect_pii_in_document`, `redact_document`, `analyze_ivs_xml`, `extract_font_coverage_xml`, `build_ltv_upgrade_request`, `LtvEvidenceBundle`, `FormatRegistry`, `GovDocument` / `XmlDocument`, `GovXmlError` / `XmlError`, and feature-gated `verify_xml_signatures`, `render_xml_with_xsl`, `audit_zip_security`, `disarm_zip`, `inspect_zip`).
   - Extensible public enums (`DocKind`, `GovXmlError`, `SecurityFindingCode`, `DisarmProfile`, `DisarmActionKind`, `PiiKind`, `RedactionMode`, `SpecialCharKind`, `ZipPackageKind`, `ValueFormat`, `ViewEntry`, `SignatureCheck`, `SignerTrust`, `CertificatePathStatus`, `RevocationStatus`, `PdfCoverage`, `XmlReferenceTarget`) are marked `#[non_exhaustive]` so adding new formats, audit rules, or status categories in `1.x` minor releases is strictly non-breaking.
   - Enforced by `crates/sorane-xml/tests/public_api_v1_contract.rs`.
2. **Official Draft 2020-12 JSON Schemas (`schemas/`, canonical `$id` at `https://sorane.dev/schemas/*.schema.json`)**:
   - `gov-document.schema.json`
   - `verification-report.schema.json`
   - `ltv-evidence-bundle.schema.json`
   - `cdr-disarm-report.schema.json`
   - `semantic-diff.schema.json`
   - `xsl-catalog-manifest.schema.json`
   - `font-bundle-manifest.schema.json`
   - `xml-view.schema.json`
   - Minor `1.x` releases may add optional fields or new enum values but will not remove or change the type of existing required fields. Enforced by `crates/sorane-xml/tests/json_schema_contracts.rs` and `scripts/test-schemas.mjs`.
3. **WebAssembly Package (`@sorane/xml`) & Viewer Protocols**:
   - ESM loader (`loader.mjs`) exports (`initXml`, `initCompactXml`, `inspectXmlJson`, `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `extractFontCoverageXmlJson`, `extractFontCoverageHtmlJson`, `redactDocumentJson`, `diffXmlJson`, `buildLtvUpgradeRequestJson`, `listFormats`).
   - Strict-CSP split viewer (`viewer-strict`) `data-*` attributes (`data-viewer-mode`, `data-revocation-proxy`, `data-tsa-proxy`, `data-font-bundle`, `data-font-proxy`, `data-xsl-catalog`, `data-audit-telemetry`, `data-embed-parent-origin`) and `embed-sdk.mjs` `postMessage` contract.
   - Zero-trust invariants: `#![forbid(unsafe_code)]`, zero `'unsafe-inline'` in `viewer-strict`, `connect-src 'none'` in standalone `viewer.html`, and strict SHA-384 / cryptographic client verification of all server-supplied artifacts.

## 2. Opt-In / Experimental Surfaces

- **`experimental-pqc` feature**: Post-quantum signature verification (ML-DSA / SLH-DSA) tracks evolving IETF/NIST CMS & X.509 OIDs and may evolve across minor releases until upstream standards finalize.
- **Internal XSLT / XPath AST modules (`xslt::xpath`, `xslt::serialize`)**: Low-level evaluator internals are exposed for diagnostics/testing; prefer `XsltEngine` / `PureRustXslt1Engine` / `render_xml_with_xsl` for stable callers.

## 3. Security & Robustness Guarantees

- No public parsing, auditing, CDR, diff, XSLT, ZIP, or signature verification entry point may panic on untrusted or adversarial byte inputs; all inputs enforce explicit byte, node, depth, and expansion budgets.
- Enforced continuously by `crates/sorane-xml/tests/v1_adversarial_fuzz.rs`, `improvements_and_robustness.rs`, and `security_hardening.rs`.
