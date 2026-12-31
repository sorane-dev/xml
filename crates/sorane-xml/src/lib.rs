// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room XML security auditor, format reader (international & Japanese public documents),
//! pure-Rust XSLT 1.0 form renderer, XMLDSig/PAdES verifier, and optional `sorane-mark`
//! `FenceRenderer` adapter.
//!
//! Default features include international/general XML formats, Japanese public-document formats
//! (`jp-gov`), bundled Japanese public-document CA trust anchors (`jp-trust-anchors`), static
//! XXE/XInclude/XSLT/XSW security auditing, bounded ZIP handling, and pure-Rust XSLT 1.0 rendering
//! with sandboxed HTML output. Disable default features (`default-features = false`) for minimal
//! builds.
//!
//! # Examples
//!
//! Audit untrusted XML bytes for XXE, XInclude, XSLT, encoding, and XSW risks:
//!
//! ```
//! use sorane_xml::audit_xml_security;
//!
//! let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
//! <Document><Item>Safe content</Item></Document>"#;
//!
//! let report = audit_xml_security(xml);
//! assert!(report.safe);
//! assert!(report.findings.is_empty());
//! ```
//!
//! Register a declarative `xml_view` v2 definition on [`FormatRegistry`]:
//!
//! ```
//! use sorane_xml::{DocKind, FormatRegistry};
//!
//! let view_json = r#"{
//!   "version": 2,
//!   "id": "demo-notice",
//!   "title": "Demo Notice",
//!   "root": { "name": "DemoNotice" },
//!   "entries": [
//!     { "kind": "field", "path": ["Amount"], "label": "Amount", "format": "jpy" }
//!   ]
//! }"#;
//!
//! let registry = FormatRegistry::builtin().with_view_json(view_json.as_bytes())?;
//! let xml = br#"<DemoNotice><Amount>12500</Amount></DemoNotice>"#;
//! let doc = registry.inspect(xml)?;
//! assert_eq!(doc.kind, DocKind::CustomXmlView);
//! assert_eq!(doc.format_id.as_deref(), Some("demo-notice"));
//! assert_eq!(doc.metadata[0].value, "12,500円");
//! # Ok::<(), sorane_xml::XmlError>(())
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(feature = "cli")]
pub mod cli;
pub mod diff;
pub mod disarm;
pub mod error;
pub mod etsi_report;
pub mod formats;
pub mod geo_ir;
pub mod ir;
pub mod ivs;
pub mod ltv_bundle;
#[cfg(feature = "sorane-mark")]
pub mod mark_adapter;
#[cfg(feature = "ooxml")]
pub mod ooxml;
#[cfg(feature = "xslt")]
pub mod package;
#[cfg(feature = "pdf")]
pub mod pdf;
pub mod pii;
pub mod pipeline;
pub mod registry;
pub mod render;
#[cfg(feature = "xslt")]
pub mod sandbox;
pub mod scene3d;
pub mod security_audit;
#[cfg(feature = "signature-verification")]
pub mod signature;
pub use sorane_trust::eidas;
pub use sorane_trust::lote;
pub use sorane_trust::trust_anchors;
pub use sorane_trust::trust_list;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
#[cfg(all(feature = "wasm-api", target_arch = "wasm32"))]
pub mod wasm_api;
pub use sorane_trust::x509;
pub mod xml_util;
#[cfg(feature = "xslt")]
pub mod xslt;
#[cfg(feature = "zip")]
pub mod zip;

pub use diff::{DiffChangeKind, XmlDiffEntry, XmlDiffReport, diff_xml, diff_xml_with_options};
pub use disarm::{
    DisarmAction, DisarmActionKind, DisarmOptions, DisarmProfile, DisarmReport, DisarmedXml,
    disarm_svg, disarm_xml, sha256_hex,
};
#[cfg(feature = "pdf")]
pub use disarm::{DisarmedPdf, disarm_pdf};
#[cfg(feature = "zip")]
pub use disarm::{DisarmedZip, disarm_zip};
pub use error::GovXmlError;
pub use etsi_report::{
    ETSI_VR_NS, EtsiSignatureReportEntry, main_indication_uri, render_etsi_validation_report_xml,
    render_etsi_validation_report_xml_from_json, render_single_etsi_validation_report_xml,
    signature_qualification_uri, sub_indication_uri,
};
pub use ivs::{
    DocumentFontCoverage, IvsAnalysis, IvsSequenceEntry, SpecialCharKind, analyze_ivs_text,
    analyze_ivs_xml, extract_font_coverage_html, extract_font_coverage_text,
    extract_font_coverage_xml,
};
pub use ltv_bundle::{
    LtvEvidenceBundle, LtvUpgradeRequest, build_ltv_upgrade_request, build_sha256_timestamp_req_der,
};
#[cfg(feature = "ooxml")]
pub use ooxml::{
    OOXML_PRINT_CSS, OoxmlAuditOptions, OoxmlAuditReport, OoxmlInspectOptions, OoxmlInspection,
    OoxmlKind, OoxmlRenderOptions, PptxSvgOptions, RenderEnvelope, RenderOutputFormat,
    RenderTrustState, RenderVerificationResult, RenderedOoxml, RenderedOoxmlIr, RenderedPptx,
    RenderedPptxSlide, UnrenderedObjectNotice, audit_ooxml, audit_ooxml_with_options,
    build_render_envelope, canonical_options_sha256, gov_document_from_ooxml, inspect_ooxml,
    inspect_ooxml_document, inspect_ooxml_with_options, is_cfb_encrypted_ooxml, is_ooxml_bytes,
    ooxml_mime_type, render_ooxml_html, render_ooxml_html_with_options, render_ooxml_ir_json,
    render_ooxml_ir_json_with_options, render_pptx_slides_svg, render_pptx_slides_svg_with_options,
    verify_ooxml_html_envelope, verify_ooxml_ir_json_envelope, verify_pptx_svg_envelope,
    verify_render_envelope_deterministic,
};
#[cfg(all(feature = "ooxml", feature = "pdf"))]
pub use ooxml::{embed_ooxml_archive_in_pdf_a3, verify_ooxml_archive_in_pdf_a3};
#[cfg(feature = "pdf")]
pub use pdf::{
    PdfEmbeddedFile, PdfInspection, PdfRenderedPage, inspect_pdf, inspect_pdf_document,
    render_pdf_page_svg, render_pdf_pages_html, render_pdf_pages_svg,
};
pub use pii::{
    PiiFinding, PiiKind, PiiReport, RedactionMode, detect_pii_in_document,
    is_valid_corporate_number, is_valid_my_number, redact_document, redact_html, redact_text,
};
#[cfg(feature = "pdf")]
pub use pipeline::extract_local_pdf_embedded_bytes;
#[cfg(feature = "zip")]
pub use pipeline::extract_local_zip_entry_bytes;
#[cfg(all(feature = "xslt", feature = "zip"))]
pub use pipeline::preview_local_document_json_string;
pub use pipeline::{
    DisarmRequestOptions, DisarmedDocumentOutput, ProcessDocumentOptions, ProcessedDocument,
    disarm_document, disarm_document_json_string, disarm_local_document_json_string,
    process_document, process_document_json_string,
};
/// Idiomatic general-purpose alias for [`GovXmlError`].
pub type XmlError = GovXmlError;
#[cfg(feature = "zip")]
pub use formats::edinet_xbrl::parse_edinet_zip;
pub use formats::edinet_xbrl::{
    EdinetFact, EdinetFinancialPackage, EdinetStatement, EdinetStatementRow,
    parse_edinet_package_files,
};
#[cfg(feature = "zip")]
pub use formats::egov::{
    ZipPackageKind, classify_zip_package, inspect_zip, inspect_zip_with_inspect_options,
    inspect_zip_with_registry, inspect_zip_with_registry_and_options, is_asic_zip, is_egov_zip,
    is_excluded_container_entry, is_official_xml_package_zip,
};
#[cfg(feature = "jp-gov")]
pub use formats::etax::{EtaxFormRef, EtaxTypedDocument, parse_etax_typed};
pub use formats::etsi_trust::{
    EtsiLotlPointer, EtsiTrustList, EtsiTrustService, parse_etsi_trust_list,
};
pub use formats::fhir::{
    Locale, inspect_fhir_with_options, inspect_with_locale, is_fhir_json, is_hl7_v2,
};
pub use formats::gleif_lei::verify_lei_code;
#[cfg(all(feature = "jp-gov", feature = "zip"))]
pub use formats::gsi_dem::merge_dem_zip;
#[cfg(feature = "jp-gov")]
pub use formats::gsi_dem::{
    DEFAULT_MAX_OUTPUT_DIM, DemGrid, DemMergeOptions, DemPointKind, DemPointKindCounts,
    DemTileMeta, MAX_DEM_TILES, merge_dem_tiles, parse_dem_tile, parse_dem_tile_with_options,
};
#[cfg(feature = "jp-gov")]
pub use formats::gsi_gml::{
    FgdGmlOptions, merge_fgd_gml_files, merge_fgd_gml_files_with_options, parse_fgd_gml,
    parse_fgd_gml_with_options, validate_srs_name,
};
#[cfg(all(feature = "jp-gov", feature = "zip"))]
pub use formats::gsi_gml::{parse_fgd_zip, parse_fgd_zip_with_options};
pub use formats::jp_pint::{
    JpPintInvoice, JpPintLine, JpPintParty, build_jp_pint_invoice_xml, parse_jp_pint_invoice,
};
pub use formats::landxml::{
    LandXmlAlignment, LandXmlAlignmentSegment, LandXmlCrossSect, LandXmlCrossSectPoint,
    LandXmlModel, LandXmlOptions, LandXmlPoint2d, LandXmlPoint3d, LandXmlProfile,
    LandXmlProfileElement, LandXmlProfilePoint, LandXmlSpiral, LandXmlStaEquation,
    LandXmlTinSurface, LandXmlTinTriangle, parse_landxml, parse_landxml_parsed,
    parse_landxml_with_options,
};
#[cfg(feature = "jp-gov")]
pub use formats::plateau_citygml::{
    MAX_STREAMING_PLATEAU_BYTES, PlateauBuilding, PlateauCityFeature, PlateauCityModel,
    PlateauCodelists, PlateauFloodRisk, PlateauSurface3D, is_plateau_codelist_xml,
    parse_plateau_citygml, parse_plateau_citygml_streaming,
    parse_plateau_citygml_streaming_with_codelists, parse_plateau_citygml_with_options,
    parse_plateau_citygml_with_options_and_codelists, render_isometric_svg,
};
#[cfg(feature = "jp-gov")]
pub use formats::plateau_export::{
    Plateau3dOptions, Plateau3dScene, Plateau3dSceneBuilding, Plateau3dSceneFace, PlateauColorMode,
    build_plateau_3d_scene, export_plateau_geojson, export_plateau_glb, export_plateau_obj,
    render_isometric_svg_with_options,
};
pub use formats::{
    InspectOptions, detect_kind, inspect, inspect_with_inspect_options, inspect_with_options,
    xml_view::{
        TableColumn, ValueFormat, ViewEntry, XmlViewDefinition, XmlViewMatch, infer_xml_view,
        infer_xml_view_with_options, match_xml_views, match_xml_views_parsed,
        match_xml_views_with_options,
    },
};
pub use geo_ir::{GeoBounds, GeoCoord, GeoDataset, GeoFeature, GeoGeometry};
pub use ir::{
    DocKind, FieldEntry, GovDocument, KeyValue, PackageEntry, SignatureReference, SignatureSummary,
    SignatureVerificationSummary, TableSection, X509CertSummary,
};
/// Idiomatic general-purpose alias for [`GovDocument`].
pub type XmlDocument = GovDocument;
#[cfg(feature = "sorane-mark")]
pub use mark_adapter::{GovXmlFenceRenderer, SUPPORTED_FENCE_LANGUAGES};
/// Idiomatic general-purpose alias for [`GovXmlFenceRenderer`].
#[cfg(feature = "sorane-mark")]
pub type XmlFenceRenderer<'a> = GovXmlFenceRenderer<'a>;
#[cfg(feature = "xslt")]
pub use package::{RenderedFormDocument, render_xml_with_xsl, render_xml_with_xsl_with_registry};
#[cfg(all(feature = "xslt", feature = "zip"))]
pub use package::{
    RenderedPackage, render_official_package, render_official_package_with_registry,
};
pub use registry::{FenceLanguageInfo, FormatRegistry, XmlFormatHandler};
pub use render::DEFAULT_PRINT_CSS;
#[cfg(feature = "xslt")]
pub use sandbox::{
    STRICT_SANDBOX_CSP, SandboxOptions, SanitizedHtml, build_sandboxed_iframe_tag,
    sanitize_form_html,
};
pub use scene3d::{
    Scene3d, Terrain3dMesh, Terrain3dPolyline, Terrain3dScene, TerrainColorMode,
    build_3d_scene_from_bytes, build_landxml_3d_scene, export_3d_glb_from_bytes,
    export_3d_obj_from_bytes, export_landxml_glb, export_landxml_obj,
};
#[cfg(feature = "jp-gov")]
pub use scene3d::{build_dem_3d_scene, export_dem_glb, export_dem_obj};
pub use security_audit::{
    SecurityFinding, SecurityFindingCode, SecuritySeverity, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, audit_xml_security, audit_xml_security_with_options,
};
#[cfg(feature = "pdf")]
pub use security_audit::{audit_pdf_security, audit_pdf_security_with_options, is_pdf_bytes};
#[cfg(feature = "zip")]
pub use security_audit::{audit_zip_security, audit_zip_security_with_options};
#[cfg(all(feature = "signature-verification", feature = "zip"))]
pub use signature::asic::{
    AsicCmsSignatureSource, AsicContainerKind, AsicManifestEntryCheck, AsicManifestVerification,
    AsicSignatureSource, AsicTimestampSource, AsicZipVerification, MAX_ASIC_ZIP_INPUT_BYTES,
    verify_asic_zip, verify_asic_zip_with_policy, verify_asic_zip_with_trust_pool,
};
#[cfg(feature = "pdf-signature-verification")]
pub use signature::pdf::{
    PdfCoverage, PdfLtvInfo, PdfRevisionPostUpdate, PdfSignatureVerification, verify_pdf_signatures,
};
#[cfg(feature = "signature-verification")]
pub use signature::tsl::{
    TslVerificationOptions, VerifiedLotlAndTsl, VerifiedTslTrust, verify_lotl_and_child_tsl,
    verify_lotl_and_child_tsls, verify_tsl_and_extract_trust,
};
#[cfg(feature = "signature-verification")]
pub use signature::xml::{
    XmlSignatureEidasAssessment, evaluate_xml_signature_eidas, verify_xml_signatures,
    verify_xml_signatures_with_trust, verify_xml_signatures_with_trust_pool,
};
#[cfg(feature = "signature-verification")]
pub use signature::{SigningEkuPolicy, VerifyOptions};
pub use trust_anchors::{
    PublicTrustAnchor, PublicTrustPreset, all_trust_presets, jp_public_document_anchor_ders,
    jp_public_document_anchors, jp_public_document_intermediate_ders,
    jp_public_document_intermediates, jpki_signing_anchors, moj_commercial_registration_anchors,
};
pub use trust_list::{
    PinningEntry, TrustListFreshness, TrustListPointer, TrustListPool, TrustListSnapshot,
    TrustListVerificationMeta, TrustServiceCategory, TrustServiceRecord, TrustServiceState,
    VerifiedTrustList, verify_lotl_pivot_chain, verify_pinned_der_entries,
};
pub use xml_util::{
    DEFAULT_MAX_XML_DEPTH, DoctypePolicy, ParsedXml, PreparedXml, XmlParseOptions,
    canonical_element_path, decode_xml_bytes_strict, looks_like_xml, parse_xml_with_options,
    sniff_head,
};
#[cfg(feature = "xslt")]
pub use xslt::{
    MemoryResourceResolver, OutputMethod, PureRustXslt1Engine, ResourceResolver, XsltEngine,
    XsltOptions, XsltOutput, normalize_rel_path,
};
