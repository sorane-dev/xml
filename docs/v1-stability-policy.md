# soraneXML v1.0 Stability & SemVer Policy

This document defines the stability guarantees and compatibility boundaries for `sorane-xml` (Rust crate / CLI), `@sorane/xml` (WebAssembly npm package), the public document viewer (`viewer.html` / `viewer-strict`), and the official Draft 2020-12 JSON Schemas.

## 1. Stable Surfaces (SemVer Protected from `v1.0.0`)

1. **Rust Crate (`sorane-xml`)**:
   - **Crate-root re-exports (`sorane_xml::*`)** are the SemVer-protected Rust surface: `inspect`, `audit_xml_security`, `disarm_xml`, `diff_xml`, `detect_pii_in_document`, `redact_document`, `analyze_ivs_xml`, `extract_font_coverage_xml`, `build_ltv_upgrade_request`, `LtvEvidenceBundle`, `FormatRegistry`, `GovDocument` / `XmlDocument`, `GovXmlError` / `XmlError`, unified 3D scene/export APIs (`Scene3d`, `Terrain3dScene`, `Plateau3dScene`, `build_3d_scene_from_bytes`, `export_3d_obj_from_bytes`, `export_3d_glb_from_bytes`, `build_landxml_3d_scene`, `build_dem_3d_scene`, `build_plateau_3d_scene`, `export_*_obj`, `export_*_glb`), and feature-gated `audit_pdf_security`, `disarm_pdf`, `inspect_pdf`, `inspect_pdf_document`, `render_pdf_page_svg`, `render_pdf_pages_svg`, `render_pdf_pages_html`, `verify_pdf_signatures`, `verify_xml_signatures`, `render_xml_with_xsl`, `audit_zip_security`, `disarm_zip`, `inspect_zip`, `audit_ooxml`, `audit_ooxml_with_options`, `inspect_ooxml`, `inspect_ooxml_document`, `render_ooxml_html`, `render_ooxml_html_with_options`, `render_pptx_slides_svg`, `render_ooxml_ir_json`, `verify_ooxml_html_envelope`, `verify_pptx_svg_envelope`, `verify_ooxml_ir_json_envelope`, `embed_ooxml_archive_in_pdf_a3`, `verify_ooxml_archive_in_pdf_a3`.
   - Extensible public enums (`DocKind`, `GovXmlError`, `SecurityFindingCode`, `DisarmProfile`, `DisarmActionKind`, `PiiKind`, `RedactionMode`, `SpecialCharKind`, `ZipPackageKind`, `ValueFormat`, `ViewEntry`, `PlateauColorMode`, `TerrainColorMode`, `Scene3d`, `SignatureCheck`, `SignerTrust`, `CertificatePathStatus`, `RevocationStatus`, `PdfCoverage`, `PdfRevisionPostUpdate`, `XmlReferenceTarget`, `OoxmlKind`, `OoxmlFindingCode`, `RenderOutputFormat`) and extensible public options/report/IR structs (`GovDocument`, `DisarmOptions`, `DisarmReport`, `ProcessDocumentOptions`, `DisarmRequestOptions`, `DisarmedDocumentOutput`, `ProcessedDocument`, `XmlSecurityAuditOptions`, `XmlSecurityAuditReport`, `InspectOptions`, `XmlParseOptions`, `SandboxOptions`, `XmlDiffReport`, `PiiReport`, `IvsAnalysis`, `DocumentFontCoverage`, `LtvUpgradeRequest`, `PdfInspection`, `PdfEmbeddedFile`, `PdfRenderedPage`, `DisarmedPdf`, `OoxmlAuditOptions`, `OoxmlAuditReport`, `OoxmlInspectOptions`, `OoxmlInspection`, `OoxmlRenderOptions`, `RenderedOoxml`, `PptxSvgOptions`, `RenderedPptx`, `RenderEnvelope`, `FgdGmlOptions`, `DemMergeOptions`, `LandXmlOptions`, `Plateau3dOptions`, `PlateauCityModel`, `PlateauBuilding`, `Plateau3dScene`, `Plateau3dSceneBuilding`, `Terrain3dScene`, `Terrain3dMesh`, `Terrain3dPolyline`) are marked `#[non_exhaustive]` so adding new formats, options, fields, or status categories in `1.x` minor releases is strictly non-breaking.
   - `DocKind::as_str()` is guaranteed to match `DocKind` JSON serialization (`serde`) and canonical `format_id` values for every variant.
   - Enforced by `crates/sorane-xml/tests/public_api_v1_contract.rs` and `crates/sorane-xml/tests/json_schema_contracts.rs`.
2. **Official Draft 2020-12 JSON Schemas (`schemas/`, canonical `$id` at `https://sorane.dev/schemas/*.schema.json`)**:
   - `gov-document.schema.json`
   - `verification-report.schema.json`
   - `ltv-evidence-bundle.schema.json`
   - `cdr-disarm-report.schema.json`
   - `semantic-diff.schema.json`
   - `xsl-catalog-manifest.schema.json`
   - `font-bundle-manifest.schema.json`
   - `xml-view.schema.json`
   - `render-envelope.schema.json`
   - Minor `1.x` releases may add optional fields or new enum values but will not remove or change the type of existing required fields. Enforced by `crates/sorane-xml/tests/json_schema_contracts.rs` and `scripts/test-schemas.mjs`.
3. **WebAssembly Package (`@sorane/xml`) & Viewer Protocols**:
   - ESM loader (`loader.mjs` / `loader.d.mts`, checked via `scripts/sync-wasm-loaders.mjs --check`) exports: `initXml` (supporting `variant: "full" | "compact"`, fail-closed SHA-384 verification via `manifest.json` / `wasmIntegrity`), `inspectXmlJson`, `auditXmlSecurityJson`, `disarmDocumentJson`, `processDocumentJson`, `extractFontCoverageXmlJson`, `extractFontCoverageHtmlJson`, `redactDocumentJson`, `diffXmlJson`, `buildLtvUpgradeRequestJson`, `listFormatsJson`, `inspect3dSceneJson`, `export3dObj`, `export3dGlb`, `inspectPlateau3dSceneJson`, `renderPlateauIsometricSvg`, `exportPlateauGeojson`, `exportPlateauObj`, `exportPlateauGlb`, `auditPdfSecurityJson`, `inspectPdfJson`, `renderPdfPagesSvgJson`, `renderPdfPageSvg`, `verifyPdfSignaturesJson`, `auditOoxmlJson`, `inspectOoxmlJson`, `renderOoxmlHtmlJson`, `renderPptxSlidesSvgJson`, `renderOoxmlIrJson`.
   - Strict-CSP split viewer (`viewer-strict`) `data-*` attributes (`data-viewer-mode`, `data-revocation-proxy`, `data-tsa-proxy`, `data-font-bundle`, `data-font-proxy`, `data-xsl-catalog`, `data-audit-telemetry`, `data-ingest-endpoint`, `data-embed-parent-origin`) and `embed-sdk.mjs` `postMessage` contract (including `sorane:export-handoff` and `sorane:export-render`).
   - Zero-trust invariants: `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`, zero `'unsafe-inline'` in `viewer-strict`, `connect-src 'none'` in standalone `viewer.html`, and strict SHA-384 / cryptographic client verification of all server-supplied artifacts.

## 2. Opt-In / Experimental & Internal Surfaces

- **`experimental-pqc` feature**: Post-quantum signature verification (ML-DSA / SLH-DSA) tracks evolving IETF/NIST CMS & X.509 OIDs and may evolve across minor releases until upstream standards finalize.
- **`sorane-ooxml` (`0.x`) direct dependency**: While `sorane-xml`'s crate-root OOXML re-exports and `render-envelope.schema.json` follow v1.x additive stability, direct callers of `sorane-ooxml` (`0.x`) should expect minor `0.x` evolution as Japanese official-document and `sorane-typeset` features expand.
- **Internal submodules (`formats::*`, `xslt::xpath`, `xslt::serialize`, `cli`, `x509`, `zip`)**: Prefer top-level `sorane_xml::*` re-exports for SemVer-guaranteed Rust callers; submodule layout and low-level helpers are intended for diagnostics and internal composition.

## 3. Security & Robustness Guarantees

- No public parsing, auditing, CDR, diff, 3D scene/export, XSLT, ZIP, or signature verification entry point may panic on untrusted or adversarial byte inputs; all inputs enforce explicit byte, node, depth, and expansion budgets.
- Enforced continuously by `crates/sorane-xml/tests/v1_adversarial_fuzz.rs`, `improvements_and_robustness.rs`, and `security_hardening.rs`.
