# Changelog

All notable changes to `sorane-xml`, `sorane-ooxml`, `sorane-gov`, `@sorane/xml`, and the public document viewer are documented here.

## 1.4.1 (2027-01-01)

- **Release & SBOM Attestation Fix**:
  - Added deterministic RFC 4122 `serialNumber` (`urn:uuid:...`) to CycloneDX 1.6 SBOMs emitted by `scripts/generate-sbom.mjs` so `actions/attest-sbom` (`actions/attest`) verifies and attests release SBOMs cleanly, enabling complete `v1.4.1` GitHub Release assets (`viewer.html`, `viewer-strict`, CLI binaries, SLSA L3 provenance) and `@sorane/xml 1.4.1` npm publication.

## 1.4.0 (2027-01-01)

- **Clean-Room OOXML Attachment Stack (`sorane-ooxml 0.2.0`, default `ooxml` feature in `sorane-xml`, `@sorane/xml` `full` Wasm) (#55–#58, #60, #62, #64)**:
  - Introduced the standalone `#![forbid(unsafe_code)]`, Sans-IO `sorane-ooxml` crate (`0.1.0` → `0.2.0`, published to crates.io) for `.docx`, `.xlsx`, and `.pptx` electronic filing attachments, and enabled `ooxml` in `sorane-xml`'s `default` features.
  - **Security Audit & Bounded OPC Inspector**: Detects VBA macros, active external relationships / remote templates, DDE/DDEAUTO fields, embedded OLE/ActiveX, XXE/DTD/XInclude, Zip Slip, shadowed duplicate entries, ZIP bombs, encrypted CFB containers, track changes, comments, hidden sheets/rows/columns/slides, legacy EMF/WMF/VML metafiles, and extension mismatches; hardened by a deterministic adversarial fuzz suite (`ooxml_adversarial_fuzz.rs`).
  - **Deterministic Strict-CSP Rendering & Japanese Official Document Fidelity**:
    - **DOCX**: Headings, lists, merged tables, track changes, footnotes, endnotes, comments disclosure, OMML math (Strict-CSP HTML5 or W3C 2D MathML), DrawingML bar/line/pie charts, safe embedded images, plus Japanese official-document layout: vertical writing (`w:textDirection` → `writing-mode: vertical-rl`, section & cell level), multi-section landscape/portrait `@page` switching, ruby (`<w:ruby>` → `<ruby>` and ruby-aware text inspection), tate-chu-yoko (`w:eastAsianLayout` → `text-combine-upright: all`), distribute alignment (`w:jc="distribute"`), quantized first-line/hanging/left indents, explicit page breaks, cell shading/vAlign/borderless styles, and safe/unresolved Word field handling (`MERGEFIELD`, `DATE`, `PAGE`, `HYPERLINK`, with active DDE/LINK fields blocked).
    - **XLSX**: JPY/USD/grouped number formats, Japanese Wareki dates, bold/italic/shaded/aligned styles, `@page ooxml-landscape`, sheet drawings/charts/safe images, and cell comments disclosure.
    - **PPTX**: Deterministic Strict-CSP SVG 1.1 slides with theme colors, tables, OMML, DrawingML charts, safe images, hidden slide disclosure, and speaker notes.
  - **`RenderEnvelope` (ADR-003 Mode A) & `sorane-typeset` → PDF/A-3 Archival Pipeline**:
    - Added official Draft 2020-12 JSON Schema `schemas/render-envelope.schema.json` (`https://sorane.dev/schemas/render-envelope.schema.json`), `OoxmlRenderOptions::for_typeset_pdfa()` (enabling W3C 2D MathML + `@page` portrait/landscape/vertical-rl rules for `sorane-typeset`), and PDF/A-3 hybrid archival helpers (`embed_ooxml_archive_in_pdf_a3`, `verify_ooxml_archive_in_pdf_a3`).
    - Extended `sorane-xml` CLI with `render-ooxml` (`--format html|svg|ir-json`, `--preset default|typeset-pdfa`, `--css-out`, `--envelope-out`), `verify-render`, `embed-ooxml-pdfa3`, and `verify-ooxml-pdfa3`, plus real CLI Mode A server adapters (`createSoraneCliRenderRecomputer`, `createSoraneCliRenderVerifier`) in `examples/two-lane-ingestion/server.mjs`.
    - Extended `@sorane/xml` (`full` variant + `loader.mjs` / `loader.d.mts`) with `auditOoxmlJson`, `inspectOoxmlJson`, `renderOoxmlHtmlJson`, `renderPptxSlidesSvgJson`, and `renderOoxmlIrJson`, and upgraded `viewer.html` / `viewer-strict` with OOXML drop preview, ZIP-embedded OOXML preview, `RenderEnvelope` export, same-origin Lane C submit, and `sorane:export-render` Embed SDK support.
- **`SORANE-SEC-GL` Hardening (Wave 0–4.4) & `sorane-gov 0.2.0` (#49, #61, #63)**:
  - Added build-time `manifest.json` generation (`crates/sorane-xml/wasm/emit-manifest.mjs`) and **fail-closed SHA-384 SRI integrity verification** in `@sorane/xml` `loader.mjs` (pass `wasmIntegrity`, a verified `manifest.json`, pre-compiled `wasmModule`, or explicit `allowUnverified: true`).
  - Added `docs/security/cbom.cdx.json`, `.github/workflows/sorane-security.yml`, Security CI Triad (`CODE-CI-02`), Dependabot cooldown, and release cache hardening.
  - Hardened `sorane-gov` (`0.2.0`, ready for Trusted Publishing via `sorane-gov-v0.2.0`) with `XmlSignatureProfile`, `sign_xml_with_profile`, `MAX_XMLDSIG_INPUT_BYTES` / `MAX_XMLDSIG_C14N_BYTES` caps, and strengthened e-Gov v2 client validation.
- **Dependencies (#59)**:
  - Upgraded `sha3` to `0.12` and migrated `Shake128`/`Shake256` to `shake 0.1`.

## 1.3.1 (2026-12-31)

- **Security Hardening across `sorane-xml` & `sorane-gov` (#50, #52)**:
  - Fixed ZIP duplicate-entry audit shadowing by reading entries directly from `local_header_offset` (`read_entry_info_with_budget`), emitting Critical findings for duplicate normalized paths in `audit_zip_security`, rejecting Unix symlink entries (`S_IFLNK = 0o120000`), and tightening `miniz_oxide` inflate bounds.
  - Hardened `is_safe_relative_stylesheet_href` to reject leading `/`, `\`, `..` segments, Windows drive prefixes, and control characters so `disarm_xml` never preserves traversal/UNC `<?xml-stylesheet?>` hrefs.
  - Audited and disarmed embedded `.pdf` / `%PDF-` entries inside ZIPs under non-Strict CDR profiles (blocking when `pdf` feature is disabled).
  - Added iterative XMLDSig C14N namespace-amplification pre-check (`check_c14n_namespace_footprint`) rejecting multi-megabyte namespace expansion bombs before invoking `bergshamra_c14n`.
  - Hardened `sorane-gov` with shared `parse_xml_bounded` (`allow_dtd: false`, size/node/depth caps), recursive XSD `<xs:complexType>` cycle/depth guards, bounded `skeleton_form` repeatable expansion, bounded XMLDSig `VecSink` / duplicate-ID rejection / DOM-range root insertion, ZipSlip & duplicate checks in `ZipWriter::add`, reserved manifest pre-seeding, and e-Gov client multipart boundary / ID / header injection guards.
  - Fixed PLATEAU UTF-8 char-boundary slicing panic, XPath `translate()` O(N) & byte-cap enforcement, and CLI/registry symlink skipping & bounded view JSON reads.
- **Downstream Security Upgrades**:
  - Upgraded `sorane-trust` to `0.2.2` and `sorane-pdf` to `0.2.2`.
- **CI & Fuzzing**:
  - Added `deny.toml`, CI `security-gates` (`actionlint`, `cargo-deny`, `cargo-audit`), CodeQL, Dependabot, and standalone `fuzz/` targets (`fuzz_xml_audit`, `fuzz_zip_audit`, `fuzz_xslt`, `fuzz_plateau`).

## 1.3.0 (2026-12-29)

- **`sorane-trust 0.2.0` & `sorane-pdf 0.2.0` Integration, eIDAS Qualification & 2-Stage LOTL → TSL Trust Pipeline**:
  - Upgraded `sorane-trust` and `sorane-pdf` from `0.1.0` to `0.2.0`, bridging `EtsiTrustList` to the XML-agnostic `sorane_trust::TrustListSnapshot` (`EtsiTrustList::to_trust_list_snapshot`, `From<&EtsiTrustList>`) including `<ServiceInformationExtensions>` (`AdditionalServiceInformation`, `Qualifications`/`CriteriaList`, `ExpiredCertsRevocationInfo`, `TakenOverBy`) and `<ServiceHistory>` timelines (#44).
  - Upgraded `signature::tsl` with direct end-entity signer-certificate pinning (`allow_end_entity_trust_anchors`), `SigningEkuPolicy::EidasQualified`, fail-closed `VerifiedTrustList` / `TrustListPool` conversion, and 2-stage **LOTL → national TSL** verification (`verify_lotl_and_child_tsl`, `verify_lotl_and_child_tsls`, `VerifiedLotlAndTsl`) enforcing strict per-territory pointer matching (#42, #44).
  - Delegated ASiC-E/ASiC-S `.p7s` verification to `sorane_trust::cades::verify_cades_detached` (surfacing `CadesLevel`, `CadesSignedAttributes`, embedded LTV counts, and `EidasValidationReport`) and added `verify_asic_zip_with_trust_pool`, `verify_xml_signatures_with_trust_pool`, and `evaluate_xml_signature_eidas` (#44).
- **ETSI TS 119 102-2 XML `<ValidationReport>` & ETSI TS 119 602 JSON LoTE / Compact JAdES (`ETSI TS 119 182-1`)**:
  - Added unconditional (available under `--no-default-features`) ETSI TS 119 102-2 v1.3.1 XML `<vr:ValidationReport>` serialization (`etsi_report::render_etsi_validation_report_xml`, `render_single_etsi_validation_report_xml`, `render_etsi_validation_report_xml_from_json`) with normative `MainIndication`, `SubIndication`, and `SignatureQualityInformation` URNs (#45).
  - Extended `sorane-xml verify` CLI with `--format etsi-xml`, `--lotl <lotl.xml>`, `--tsl <tsl.xml> --lotl-anchor <cert>` (up to 4,096 trust anchors), `--lote <lote.jws> --lote-anchor <cert>`, and direct Compact JAdES (`.jws` / `.jades` / `.jose`) verification with automatic JSON LoTE detection (#43, #44, #45).
  - Added Wasm API parity: `verify_asic_zip_json`, `verify_tsl_and_extract_trust_json`, `verify_lotl_and_child_tsl_json`, `parse_lote_json_str`, `verify_jades_json`, `verify_lote_jades_json`, `render_etsi_validation_report_xml_json`, `verify_xml_to_etsi_report_xml`, and `"asic"` / `"jades"` dispatch in `verify_local_document_json` (#43, #45).
- **ETSI ASiC-E / ASiC-S Containers, Extended XMLDSig Algorithms & Zero-Upload LTV**:
  - Added ETSI EN 319 162 ASiC-E / ASiC-S container classification (`ZipPackageKind::Asic`) and full offline verification of detached XAdES (`META-INF/*signatures*.xml`), detached CAdES (`META-INF/*signature*.p7s`), detached RFC 3161 timestamps (`META-INF/*timestamp*.tst`), and `ASiCManifest` / `ASiCArchiveManifest` digests (#42, #43).
  - Extended `signature::xml` to verify RSA-SHA384/512, RFC 6931 RSASSA-PSS (`sha{256,384,512}-rsa-MGF1`), and ECDSA-SHA256/384/512 signatures, and extended zero-upload `build_ltv_upgrade_request` to ZIP/ASiC (XML + `.p7s`) and signed PDFs (#43).
- **Expanded Public-Sector XML Formats (69 `DocKind`s, 182 Fence Languages)**:
  - Added 6 new public-sector XML format families across Groups A/B/C (ISO 15022/20022 & SWIFT, EU eProcurement eForms / ESPD, international customs/shipping, healthcare/clinical trials including CDISC Define-XML XSLT 1.0 rendering, maritime/rail/energy, and civil registry/justice) and updated `schemas/gov-document.schema.json` and `mark_adapter` (#42).

## 1.2.0 (2026-12-29)

- **Expanded Public-Sector XML Coverage (7 New `DocKind` Domains & ADR-002)**:
  - Added readers for ETSI Trust Lists (`etsi-trust`), OCCTO power-grid coordination (`occto`), transit/ITS feeds (`transit-its`), OGC geospatial metadata (`geo-metadata-ogc`), CDISC Define-XML (`cdisc-define`), digital archive packages (`digital-archive`), and education XML (`education-xml`), expanded enterprise/ISO 20022/OECD tax/social insurance/security/aviation readers, updated `schemas/gov-document.schema.json` and `mark_adapter`, and added `docs/adr-002-trust-list-boundary.md` (#39).
- **Standalone `sorane-trust` & `sorane-pdf` Extraction (crates.io Consumption), Sans-IO PAdES Signing & `@sorane/pdf` Wasm**:
  - Extracted reusable pure-Rust cryptographic/trust primitives into `sorane-trust` (`sorane-dev/trust`) and pure-Rust PDF inspection, rendering, PDF/A-3 attachment embedding, and signing into `sorane-pdf` (`sorane-dev/pdf`) with ADR-001, then switched `sorane-xml` to consume `sorane-trust 0.1.0` and `sorane-pdf 0.1.0` from crates.io (#30, #37, #38).
  - Added Sans-IO CMS signing and incremental PAdES B-B / B-LT / B-LTA signing, PDF/A-3 associated-file & XMP embedding, visible PAdES signature appearances, standalone `sorane-pdf` CLI, and `@sorane/pdf` Wasm API with WebCrypto PAdES signing and SVG Shading / Indexed raster rendering (#31, #32, #34).
- **Post-Quantum Cryptography (PQC) Signatures & PDF/Japanese Font Improvements**:
  - Added SLH-DSA XMLDSig and SHA-3 / SHAKE digest support, plus PQC PDF interop fixtures, demo generator, and viewer sample (#25, #26).
  - Decoded Adobe-Japan1 `Identity-H` / `Identity-V` CIDs via `Adobe-Japan1-UCS2` and improved ZIP-attached PDF rendering via pure-Rust SVG in the viewer (#27, #29).
- **Specification Authoring & Verification Integrations (`D1`, `D2`)**:
  - Added `FormatRegistry::to_markdown_catalog()` and `sorane-xml list-formats --markdown` for single-source-of-truth Markdown format catalogs (#35).
  - Surfaced PDF `/EmbeddedFiles` specification artifact kinds (`json-schema`, `spec-ir`, `cddl`, `abnf`, `ebnf`, `openapi`, `yaml`, `json`, `xml`, etc.) and lowercase hex SHA-256 digests across `sorane-pdf` (`PdfEmbeddedFile`) and `sorane-xml` (`inspect` / `audit` / `GovDocument`) (#36).
- **Docs, Dependencies & Refactoring**:
  - Added architecture and security design comparison against Xalan-J (`docs/architecture-vs-xalan.md`), refreshed `Cargo.lock`, and deduplicated `wasm_api` and helper utilities (#28, #33).

## 1.1.0 (2026-12-28)

- **Expanded Japanese Public & Institutional XML Coverage (10 New `DocKind` Domains, 56 Total, 122 Fence Languages)**:
  - **National Tax Agency Public Web-API XML (`nta-public-api` / `NtaPublicApi`)**: Added readers for the NTA Corporate Number System Web-API (`<corporations>`) and Qualified Invoice Issuer Registry Web-API (`<announcement>`), including official 13-digit mod-9 check-digit validation (`verify_corporate_number`, `verify_invoice_registration_number`) and official corporate kind / process code decoding.
  - **Domestic Public Procurement & Electronic Bidding (`jp-procurement` / `JpProcurement`)**: Added readers for Digital Agency Procurement Portal (GEPS) notices / award results and JACIC Electronic Bidding Core System (`入札書`, `工事費内訳書`, `競争参加資格確認申請書`).
  - **MynaPortal Self-Service Personal Records (`myna-personal-record` / `MynaPersonalRecord`)**: Extended `formats::myna` to inspect vaccination history (`予防接種`), maternal & child health checkups (`妊婦健診`/`乳幼児健診`), medications (`薬剤情報`), tax/income, pension records, and child allowance XML alongside existing HL7 CDA and medical expense notices.
  - **Building Confirmation Electronic Applications (`building-confirmation` / `BuildingConfirmation`)**: Added reader for MLIT / ICBA building confirmation and inspection XML (`確認申請書`, `完了検査申請書`, `中間検査申請書`, `建築計画概要書`, `建築工事届`) summarizing site/floor areas, BCR/FAR ratios, and floor-by-floor schedules.
  - **Diet Minutes, Academic Repositories & Archives (`jp-archive-diet` / `JpArchiveDiet`)**: Added readers for NDL National Diet Minutes Search API (`<speechRecord>`/`<meetingRecord>`), JPCOAR 2.0 / OAI-PMH 2.0 institutional repository metadata, and National Archives EAD 2002 / EAD3 / EAC-CPF finding aids.
  - **PMDA / ICH eCTD Backbone XML (`pmda-ectd` / `PmdaEctd`)**: Added reader for ICH eCTD v3.2.2 (`index.xml` / `jp-regional.xml`) and eCTD v4.0 RPS (`PORP_IN000001UV` / `submissionUnit`) with M1–M5 module counts, lifecycle operation summaries, and leaf checksum inventories.
  - **Trade, Customs & Quarantine (`jp-trade-customs` / `JpTradeCustoms`)**: Added readers for NACCS / WCO Data Model customs declarations, EPA/RCEP certificates of origin, and UN/CEFACT ePhyto SPS Certificates.
  - **Environment, Industrial Waste & Radiation Monitoring (`jp-env-monitoring` / `JpEnvMonitoring`)**: Added readers for PRTR chemical release reports (化管法), JWNET electronic industrial waste manifests, and NRA radiation monitoring post feeds.
  - **Infrastructure Maintenance, Hydrology & Aviation (`jp-infra-aviation` / `JpInfraAviation`)**: Added readers for MLIT bridge/tunnel periodic inspection records (soundness grades I–IV) & DRM-GML, OGC WaterML 2.0 / river hydrology surveys, and ICAO AIXM 5.1 / IWXXM (METAR / TAF / SIGMET / SPECI).
  - **Research Grants, Welfare & Election Bulletins (`jp-research-welfare-election` / `JpResearchWelfareElection`)**: Added readers for e-Rad / KAKENHI applications and reports, Long-Term Care LIFE & designated intractable disease clinical records (`臨床調査個人票`), and Election Commission vote counting bulletins (`開票速報`).
  - Updated `schemas/gov-document.schema.json` (56 `DocKind` values) and `mark_adapter::SUPPORTED_FENCE_LANGUAGES` (122 fence languages).
- **`sorane-mark 1.0` Adapter & Fence Metadata API**:
  - Updated the optional `sorane-mark` dependency from `0.15.0` to `1.0`.
  - Added `FenceLanguageInfo`, `FormatRegistry::fence_language_infos()`, and `FormatRegistry::fence_language_info(lang)` so downstream hosts (such as `sorane-docs`) can query fence language descriptions, handler IDs, and `DocKind` mappings directly from the registry instead of maintaining duplicate summary tables.

## 1.0.1 (2026-12-27)

- **Kanpo-Grade Pure-Rust PDF Viewer (CFF 1.0, CCITT Fax & Interactive Pagination)**:
  - Added pure-Rust CFF 1.0 (`CIDFontType0C` / `Type1C`) and Type 2 Charstring outline renderer (`pdf::cff`) emitting deduplicated `<defs><path>` + `<use>` SVG glyphs, with full horizontal (`/DW`, `/W`) and vertical writing (`WMode=1`, `/Identity-V`, `/DW2`, `/W2`) support for Japanese government publications such as Official Gazette (*Kanpo*) PDFs.
  - Added pure-Rust ITU-T T.6 Group 4 (`K < 0`) and T.4 Group 3 (`K >= 0`) 1-bit Fax decoder (`pdf::ccitt`) converting CCITT image XObjects to inline PNG data URIs (rendering Kanpo calligraphy mastheads and scanned official tables).
  - Raised PDF image/stream budgets to 24 MiB with a solid-color `<rect>` fast-path, 2× box downsampling for large scanned pages (> 1600 px), and CMYK / `ICCBased` / 1-bit / `/Decode` / `/ImageMask` handling (`pdf::render`).
  - Added single-pass `inspect_and_render_first_page` and an interactive `#pdf-pager` (`前のページ` / page dropdown / `次のページ`) backed by persistent Worker `render_pdf_page` caching.
- **PAdES-LTA & RFC 3161 Timestamp Verification Fixes**:
  - Refined `security_audit::pdf::classify_post_signature_bytes` so standard PAdES-LTA `/DocTimeStamp` (`ETSI.RFC3161`) incremental updates are no longer flagged as `pdf_shadow_update_risk`.
  - Updated `TstInfo.serial` and `TstInfo.nonce` in `signature::timestamp` from unsigned `Uint` to signed ASN.1 `Int` per RFC 3161 §2.4.2 (fixing verification for TSAs emitting negative-MSB or large nonces such as AMANO e-Timing 40-byte nonces).
- **Standalone Viewer UX & Opt-In PII Masking**:
  - Fixed horizontal overflow on the 8th sample button (`PDF/A-3 請求書（JP PINT 埋込）`) by tightening the label and responsive `.empty-card` / `.sample-demos-grid` / `.sample-btn` layout rules across desktop, tablet, and mobile viewports.
  - Made PII preview redaction strictly opt-in (`#redact-pii-preview` unchecked by default on initial load, on the `pii-ivs-notice` demo while opening display settings, and reset on user file open).

## 1.0.0 (2026-12-27)

- **v1.0.0 General Availability — SemVer Contract & Panic-Free Hardening**:
  - Unified `DocKind` serde serialization with `DocKind::as_str()` and registry `format_id` across all 45 variants (keeping legacy kebab-case `#[serde(alias = ...)]` deserialization compatibility) and aligned `schemas/gov-document.schema.json`.
  - Marked extensible public options, IR, and report structs (`GovDocument`, `DisarmOptions`, `DisarmReport`, `ProcessDocumentOptions`, `ProcessedDocument`, `XmlSecurityAuditOptions`, `XmlSecurityAuditReport`, `InspectOptions`, `XmlParseOptions`, `SandboxOptions`, `XmlDiffReport`, `PiiReport`, `IvsAnalysis`, `DocumentFontCoverage`, `LtvUpgradeRequest`, `FgdGmlOptions`, `DemMergeOptions`, `LandXmlOptions`, `Plateau3dOptions`, `PlateauCityModel`, `PlateauBuilding`, `Plateau3dScene`, `Terrain3dScene`, etc.) `#[non_exhaustive]` and added `GovDocument::new` and `Plateau3dOptions::with_*` builders.
  - Eliminated all remaining non-test `.unwrap()` / `.expect()` calls across `crates/sorane-xml/src/` and enabled `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` alongside `#![forbid(unsafe_code)]`.
  - Switched `[profile.wasm-release]` from `strip = true` to `strip = "debuginfo"` to preserve the `target_features` custom section for clean `wasm-bindgen` builds while keeping zero leaked host paths.
  - Split `formats/plateau_citygml.rs` + `plateau_export.rs` into modular `formats/plateau/` (`mod.rs`, `codelists.rs`, `streaming.rs`, `export.rs`) with full module path aliases, and extracted viewer diff rendering into `wasm/viewer/modules/reports-panel.mjs`.
- **Unified 3D Visualization & OBJ/GLB Export Across PLATEAU, J-LandXML, and GSI DEM (`scene3d`)**:
  - Added shared zero-dependency Wavefront OBJ and Binary glTF 2.0 (`.glb`) mesh exporters and unified `Scene3d` / `Terrain3dScene` IR supporting PLATEAU CityGML (O(1)-DOM streaming up to 128 MiB, LOD2/LOD3 surfaces, true Z elevation, i-UR 1.x–3.x disaster risks, dynamic `gml:Dictionary` codelists), LandXML / J-LandXML (3D TIN surfaces + vertical-profile draped road alignments), and GSI Fundamental Geospatial Data DEM (single XML and multi-tile ZIP elevation grids).
  - Exposed unified `inspect_3d_scene_json`, `export_3d_obj`, `export_3d_glb` (plus PLATEAU 3D functions) in WebAssembly and synced `loader.mjs` / `loader.d.mts`.
  - Upgraded the Strict-CSP zero-dependency `<canvas>` 3D viewer to support all three 3D XML formats (rotation, zoom, vertical Z-exaggeration, wireframe edges, elevation/slope/surface/risk color modes, hover attribute inspection, and local OBJ/GLB download).
- **Complete Pure-Rust PDF Support, Cross-Browser SVG Page Renderer & Static Server Handoff**:
  - Promoted `pdf` (`dep:lopdf`) into default crate features (decoupled from `signature-verification`) with `DocKind::PdfDocument` (`"pdf-document"`), unified `inspect` / `detect_kind` / `process_document` / `disarm_document` / CLI `inspect` & `audit` support.
  - Added static PDF security auditing (`audit_pdf_security` detecting `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/XFA`, `/URI`, `/EmbeddedFiles`, `/Encrypt`, recursive XFA/embedded-XML XXE scanning, and post-signature Shadow Attack incremental updates) and pure-Rust PDF CDR (`disarm_pdf`).
  - Built a zero-dependency pure-Rust PDF-to-SVG page renderer (`render_pdf_page_svg`, `render_pdf_pages_svg`, `render_pdf_pages_html`) handling CTM transforms, vector paths, clipping, colors, fonts/ToUnicode, Form XObjects, and JPEG/PNG raster Image XObjects so PDFs render reliably across all browsers and under Strict-CSP without PDF plugin dependency, alongside structured PDF metadata/text inspection and embedded Factur-X / JP PINT XML extraction.
  - Hardened PAdES verification in `signature::pdf` with `PdfRevisionPostUpdate` Shadow Attack classification (`none` / `ltv_only` / `content_modified`), legacy `adbe.pkcs7.sha1` encapsulated SHA-1 verification, and crate-root / Wasm `verify_pdf_signatures` exports.
  - Added WebMCP 10th tool `export_handoff_bundle` (`sorane.handoff.v1`), same-origin static server submission (`submitHandoffToServer` / `--ingest-endpoint` / `data-ingest-endpoint`), and Embed SDK `sorane:export-handoff` (`viewer.exportHandoff()`).
- **Authentic Japanese Open-Data Offline Viewer Samples**:
  - Shipped 8 real-data / realistic offline samples in the public viewer: JMA disaster XML, MOJ Kioicho 1-ban cadastral map XML, MLIT PLATEAU v4 Chiyoda-ku Kioicho LOD2 CityGML excerpt, J-LandXML Kioizaka 3D road/terrain TIN (derived from GSI DEM5A), GSI DEM10B Mt. Fuji summit crater elevation mesh, PII/IVS notice demo, Digital Agency Act before/after semantic diff, and Hybrid PDF/A-3 Qualified Invoice (with embedded JP PINT UBL XML).

## 1.0.0-rc.1 (2026-12-27)

- **v1.0.0 Release Candidate — SemVer Stability & API Contract Hardening**:
  - Marked 16 extensible public enums `#[non_exhaustive]` (`GovXmlError`, `SecurityFindingCode`, `DisarmProfile`, `DisarmActionKind`, `PiiKind`, `RedactionMode`, `SpecialCharKind`, `ZipPackageKind`, `ValueFormat`, `ViewEntry`, `SignatureCheck`, `SignerTrust`, `CertificatePathStatus`, `RevocationStatus`, `PdfCoverage`, `XmlReferenceTarget`) for strict SemVer `1.x` forward compatibility.
  - Published `docs/v1-stability-policy.md` defining stable v1.0 surfaces (Rust crate API, `@sorane/xml` Wasm API, 8 official Draft 2020-12 JSON Schemas hosted at `https://sorane.dev/schemas/`, `viewer-strict` & `embed-sdk.mjs`) vs opt-in experimental features (`experimental-pqc`).
  - Added `crates/sorane-xml/tests/public_api_v1_contract.rs` pinning core public signatures, `Send + Sync` bounds, `#[non_exhaustive]` matching, and serde round-trips.
- **Defense-in-Depth Hardening & Adversarial Fuzzing**:
  - Hardened `LtvEvidenceBundle::from_json_bytes` to enforce a 32 MiB JSON size budget, strict 64-hex `document_sha256` validation, and `maxItems = 32` across all 4 evidence arrays at parse time (aligned with `schemas/ltv-evidence-bundle.schema.json`).
  - Added `crates/sorane-xml/tests/v1_adversarial_fuzz.rs` exercising 512-level XML nesting, UTF-7/BOM/encoding polyglots, infinite `<xsl:call-template>` recursion, adversarial LTV bundles, and deterministic ZIP/PDF/XMLDSig/SVG/`xml_view` mutation fuzzing with zero panics.
- **Prerelease Publishing Support**:
  - Updated `.github/workflows/release.yml` to automatically mark prerelease tags (`*-*`) with `--prerelease` on GitHub Releases and publish `@sorane/xml` under the npm `next` dist-tag so `@latest` remains on stable releases.

## 0.16.0 (2026-12-27)

- **Official Draft 2020-12 JSON Schemas & Contract Tests (`schemas/`)**:
  - Published 7 new canonical JSON Schemas alongside `xml-view.schema.json` (8 schemas total):
    - `schemas/gov-document.schema.json` (`GovDocument` IR with all 45 `DocKind` variants)
    - `schemas/verification-report.schema.json` (`XmlSignatureVerification[]`, `PdfSignatureVerification[]`, `EgovZipVerification`)
    - `schemas/ltv-evidence-bundle.schema.json` (`LtvUpgradeRequest` and `LtvEvidenceBundle` v1)
    - `schemas/cdr-disarm-report.schema.json` (`DisarmReport` and `XmlSecurityAuditReport`)
    - `schemas/semantic-diff.schema.json` (`XmlDiffReport` and `XmlDiffEntry`)
    - `schemas/xsl-catalog-manifest.schema.json` (signed XSL / `xml_view` catalog manifest contract)
    - `schemas/font-bundle-manifest.schema.json` (chunked WOFF2 Bunsen Mincho font manifest contract)
  - Added zero-dependency Node contract validator (`scripts/test-schemas.mjs`) and Rust integration contract tests (`crates/sorane-xml/tests/json_schema_contracts.rs`) enforcing bidirectional enum parity (`DocKind`, `SecurityFindingCode`) and live output conformance in CI.
- **1-Click Offline Sample Demos in the Public Document Viewer**:
  - Added 4 self-contained offline sample XML demos (`political-funds`, `moj-map`, `pii-ivs-notice`, `law-diff`) in `crates/sorane-xml/wasm/viewer/modules/samples.mjs` so users can immediately try structured rendering, cadastral SVG maps, PII masking + IVS analysis, and 2-document semantic XML diff with zero external network requests.

## 0.15.1 (2026-12-27)

- **Fix `SUPPORTED_FENCE_LANGUAGES` Registry Parity**:
  - Added the 20 new Markdown code-fence language tags (`crs-xml`, `cbcr-xml`, `oecd-tax-xml`, `cii-xml`, `xrechnung-cii`, `facturx-xml`, `eforms-xml`, `ted-eforms`, `e2b-r3`, `icsr-xml`, `pmda-icsr`, `akn-xml`, `akoma-ntoso`, `legaldocml`, `eegs-xml`, `ontai-xml`, `ghg-xml`, `dcndl`, `dcndl-xml`, `ndl-rdf`) to `sorane_xml::SUPPORTED_FENCE_LANGUAGES` so `sorane-mark` adapter parity tests pass cleanly.

## 0.15.0 (2026-12-27)

- **7 New Domestic & International Public-Sector XML Readers**:
  - **Domestic (`jp-gov` / regulatory)**:
    - `eegs-env-report` (`DocKind::EegsEnvReport`): METI/MOE EEGS electronic reporting XML (省エネ法・温対法・フロン法; facility aggregation & gas/emission detail tables).
    - `ndl-dcndl` (`DocKind::NdlDcndl`): National Diet Library DC-NDL (RDF/XML) ver. 2.0/3.0 bibliographic metadata (`dcndl:BibResource` / `dcndl:BibAdminResource`, prioritized before generic DCAT RDF/XML).
  - **Healthcare, International Tax, Public Procurement & Legislation**:
    - `pmda-icsr` (`DocKind::PmdaIcsr`): ICH E2B(R3) / PMDA Individual Case Safety Report (ICSR) HL7 v3 XML (`MCCI_IN200100UV01` / `PORR_IN049016UV`, MedDRA reaction & product tables).
    - `oecd-tax-exchange` (`DocKind::OecdTaxExchange`): OECD international tax exchange XML (`CRS_OECD`, `CBC_OECD`, `GIR_OECD`, `DPI_OECD`).
    - `eu-eforms` (`DocKind::EuEforms`): EU Public Procurement eForms XML (UBL 2.3 `ContractNotice`, `ContractAwardNotice`, `PriorInformationNotice`, lot/CPV/amount tables).
    - `uncefact-cii` (`DocKind::UncefactCii`): UN/CEFACT Cross Industry Invoice (CII) XML (EN 16931 / XRechnung / Factur-X).
    - `akoma-ntoso` (`DocKind::AkomaNtoso`): OASIS Akoma Ntoso (LegalDocML) international legislative, parliamentary, and judicial XML (`<akomaNtoso>`).
- **Documentation & Tests**:
  - Updated `docs/gov-xml-guide.md` with dispatch priorities, `DocKind` names, and fence tags for all 7 new formats.
  - Added unit tests in each format module and integration dispatch tests in `crates/sorane-xml/tests/new_public_xml_formats.rs`.

## 0.14.0 (2026-12-27)

- **New Japanese government & statistical XML readers**:
  - Added `tax-cert-poa` (NTA electronic tax payment certificates その1–その4 & electronic powers of attorney), `political-funds` (MIC Political Funds Balance & Audit Reports for mandatory Jan 2027 online filing), `vehicle-inspection` (MLIT Electronic Vehicle Inspection Certificate intake XML), `estat-sdmx` (MIC e-Stat API XML & SDMX-ML 2.1/3.0), `jp-social-insurance` (Japan Pension Service & Hello Work structured notices), and expanded `fhir-document` with MHLW JP-CLINS (電子カルテ情報共有サービス 2文書6情報: profile detection, `Condition`, `AllergyIntolerance`, and `jp-clins` fence tag).
- **Administrative Standard Characters (MJ+ / IVS) & Unified Full-Document Bunsen Mincho Font Provider**:
  - Added `sorane_xml::ivs` (`extract_font_coverage_xml`, `extract_font_coverage_html`, `analyze_ivs_text`) and viewer `modules/font-provider.mjs` applying a single coherent typeface across the entire document (avoiding mixed-glyph IVS spans) via static base-grouped WOFF2 chunk manifests (`--font-bundle`), dynamic `sorane-font` full-document subsetting (`--font-proxy` + `examples/font-subset-proxy/`), local font file selection, or opt-in `--embed-font` while keeping default single-file `viewer.html` lightweight.
- **Browser-Side Rendering + Zero-Trust Server Cooperation**:
  - Upgraded `examples/revocation-proxy/worker.mjs` to v2 with per-certificate-hash CRL routing, allowlisted RFC 6960 OCSP proxy, AIA intermediate CA fetch, server time, and hash-only RFC 3161 `/api/tsa` proxy.
  - Added Embeddable Viewer SDK (`crates/sorane-xml/wasm/viewer/sdk/embed-sdk.mjs` & `.d.mts`, `--embed-parent-origin`), signed XSL / `xml_view` catalog client (`--xsl-catalog`), zero-content audit telemetry (`--audit-telemetry`), and zero-trust two-lane ingestion reference (`examples/two-lane-ingestion/`).
  - Added client-side PII detection/redaction/pseudonymization (`sorane_xml::pii` with check-digit verified My Number + viewer preview masking), semantic XML diff (`sorane_xml::diff`, CLI `diff`), and zero-upload LTV evidence bundle (`sorane_xml::ltv_bundle`, CLI `ltv-request`), with synchronized `@sorane/xml` WASM exports.
- **Viewer UI, WebMCP 9 Tools & Playwright E2E Expansion**:
  - Wired 2-document Semantic XML Diff UI (`#diff-tools`, JSON/Markdown export), signed XSL / `xml_view` catalog auto-completion, and zero-upload LTV request / portal LTV evidence bundle UI (`#ltv-upgrade-box`) in the standalone viewer via isolated Web Worker modes (`diff`, `render_with_xsl`, `ltv_request`, `redact_document`).
  - Extracted shared client-side PII redaction/pseudonymization into `crates/sorane-xml/wasm/viewer/modules/pii.mjs`, added optional `redact_pii` (`none` | `mask` | `pseudonymize`) to WebMCP `get_document_markdown` and `query_document_fields`, and added `get_font_coverage` and `get_ltv_upgrade_request` (9 WebMCP tools total).
  - Expanded Node unit/Worker/WebMCP tests (`scripts/test-viewer-webmcp.mjs`) and Chromium Playwright E2E tests (`scripts/test-local-document-viewer.mjs`) covering PII masking/restore, full-document Bunsen Mincho unification, IVS metadata, 2-document diff, zero-upload LTV TSQ export, and live WebMCP invocation.
- **LTV Bundle Re-Verification, PII Export UI, Catalog Builder & Hosted Strict-CSP E2E**:
  - Added `LtvEvidenceBundle::from_json_bytes` and bounded Base64 DER decoding helpers (`decoded_crls`, `decoded_ocsp_responses`, `decoded_intermediates`, `decoded_tsa_responses`), CLI `sorane-xml verify --ltv-bundle <bundle.json>`, and viewer offline LTV evidence bundle loading (`#ltv-bundle-file`) with SHA-256 binding verification and intermediate CA injection in `modules/trust.mjs`.
  - Added viewer **PII仮名化エクスポート** UI (`#run-redact`) for downloading pseudonymized Markdown (`.md`) and JSON reports via the `redact_document` Worker mode, plus `summary.format_id` lookup for signed XSL catalog resolution.
  - Added `scripts/build-xsl-catalog.mjs` to generate deterministic SHA-384 SRI manifests for `.xsl`/`.xslt` (with optional `.meta.json` sidecars) and `xml_view` v2 JSON definitions.
  - Expanded `scripts/test-xml-wasm.mjs` (`full` & `compact` coverage for IVS/font coverage, PII redaction, diff, LTV request, new 6 JP gov format IDs, and `./embed-sdk`), and added hosted Strict-CSP Playwright E2E (`scripts/test-hosted-viewer-strict.mjs`) to `.github/workflows/ci.yml`.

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
