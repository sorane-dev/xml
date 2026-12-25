// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room Japanese official XML reader, pure-Rust XSLT 1.0 form renderer,
//! and optional `sorane-mark` `FenceRenderer` adapter.
//!
//! This crate is a thin Japanese public-document distribution facade over
//! [`sorane_xml`] with the `jp-gov` and `jp-trust-anchors` features enabled.
//!
//! # Examples
//!
//! Inspect a built-in Japanese official XML format (e-Tax):
//!
//! ```
//! use sorane_gov_xml::{DocKind, inspect};
//!
//! let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
//! <DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku">
//!   <IT><ZEIMUSHO>Test Tax Office</ZEIMUSHO></IT>
//! </DATA>"#;
//!
//! let doc = inspect(xml)?;
//! assert_eq!(doc.kind, DocKind::Etax);
//! assert_eq!(doc.format_id.as_deref(), Some("etax"));
//! assert!(!doc.to_markdown().is_empty());
//! # Ok::<(), sorane_gov_xml::GovXmlError>(())
//! ```
//!
//! Register a declarative `xml_view` v2 definition on [`FormatRegistry`]:
//!
//! ```
//! use sorane_gov_xml::{DocKind, FormatRegistry};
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
//! # Ok::<(), sorane_gov_xml::GovXmlError>(())
//! ```

#![forbid(unsafe_code)]

pub use sorane_xml::disarm;
pub use sorane_xml::error;
pub use sorane_xml::formats;
pub use sorane_xml::geo_ir;
pub use sorane_xml::ir;
#[cfg(feature = "sorane-mark")]
pub use sorane_xml::mark_adapter;
#[cfg(feature = "xslt")]
pub use sorane_xml::package;
pub use sorane_xml::pipeline;
pub use sorane_xml::registry;
pub use sorane_xml::render;
#[cfg(feature = "xslt")]
pub use sorane_xml::sandbox;
pub use sorane_xml::security_audit;
#[cfg(feature = "signature-verification")]
pub use sorane_xml::signature;
pub use sorane_xml::trust_anchors;
pub use sorane_xml::x509;
pub use sorane_xml::xml_util;
#[cfg(feature = "xslt")]
pub use sorane_xml::xslt;
#[cfg(feature = "zip")]
pub use sorane_xml::zip;

pub use sorane_xml::{
    DEFAULT_MAX_OUTPUT_DIM, DEFAULT_PRINT_CSS, DemGrid, DemMergeOptions, DemPointKind,
    DemPointKindCounts, DemTileMeta, DisarmAction, DisarmActionKind, DisarmOptions, DisarmProfile,
    DisarmReport, DisarmRequestOptions, DisarmedDocumentOutput, DisarmedXml, DocKind,
    DoctypePolicy, EdinetFact, EdinetFinancialPackage, EdinetStatement, EdinetStatementRow,
    EtaxFormRef, EtaxTypedDocument, FgdGmlOptions, FieldEntry, FormatRegistry, GeoBounds, GeoCoord,
    GeoDataset, GeoFeature, GeoGeometry, GovDocument, GovXmlError, InspectOptions, JpPintInvoice,
    JpPintLine, JpPintParty, KeyValue, LandXmlAlignment, LandXmlAlignmentSegment, LandXmlCrossSect,
    LandXmlCrossSectPoint, LandXmlModel, LandXmlOptions, LandXmlPoint2d, LandXmlPoint3d,
    LandXmlProfile, LandXmlProfileElement, LandXmlProfilePoint, LandXmlSpiral, LandXmlStaEquation,
    LandXmlTinSurface, LandXmlTinTriangle, Locale, MAX_DEM_TILES, PackageEntry, ParsedXml,
    PlateauBuilding, PlateauCityFeature, PlateauCityModel, PlateauFloodRisk, PreparedXml,
    ProcessDocumentOptions, ProcessedDocument, PublicTrustAnchor, PublicTrustPreset,
    SecurityFinding, SecurityFindingCode, SecuritySeverity, SignatureReference, SignatureSummary,
    SignatureVerificationSummary, TableColumn, TableSection, ValueFormat, ViewEntry,
    X509CertSummary, XmlDocument, XmlError, XmlFormatHandler, XmlParseOptions,
    XmlSecurityAuditOptions, XmlSecurityAuditReport, XmlViewDefinition, XmlViewMatch,
    all_trust_presets, audit_xml_security, audit_xml_security_with_options,
    build_jp_pint_invoice_xml, canonical_element_path, detect_kind, disarm_document,
    disarm_document_json_string, disarm_local_document_json_string, disarm_svg, disarm_xml,
    infer_xml_view, infer_xml_view_with_options, inspect, inspect_fhir_with_options,
    inspect_with_inspect_options, inspect_with_locale, inspect_with_options, is_fhir_json,
    is_hl7_v2, jp_public_document_anchor_ders, jp_public_document_anchors,
    jp_public_document_intermediate_ders, jp_public_document_intermediates, jpki_signing_anchors,
    looks_like_xml, match_xml_views, match_xml_views_parsed, match_xml_views_with_options,
    merge_dem_tiles, merge_fgd_gml_files, merge_fgd_gml_files_with_options,
    moj_commercial_registration_anchors, parse_dem_tile, parse_dem_tile_with_options,
    parse_edinet_package_files, parse_etax_typed, parse_fgd_gml, parse_fgd_gml_with_options,
    parse_jp_pint_invoice, parse_landxml, parse_landxml_parsed, parse_landxml_with_options,
    parse_plateau_citygml, parse_plateau_citygml_with_options, parse_xml_with_options,
    process_document, process_document_json_string, render_isometric_svg, sha256_hex, sniff_head,
    validate_srs_name,
};
#[cfg(feature = "zip")]
pub use sorane_xml::{
    DisarmedZip, ZipPackageKind, audit_zip_security, audit_zip_security_with_options,
    classify_zip_package, disarm_zip, inspect_zip, inspect_zip_with_inspect_options,
    inspect_zip_with_registry, inspect_zip_with_registry_and_options, is_egov_zip,
    is_excluded_container_entry, is_official_xml_package_zip, merge_dem_zip, parse_edinet_zip,
    parse_fgd_zip, parse_fgd_zip_with_options,
};
#[cfg(feature = "sorane-mark")]
pub use sorane_xml::{GovXmlFenceRenderer, SUPPORTED_FENCE_LANGUAGES, XmlFenceRenderer};
#[cfg(feature = "xslt")]
pub use sorane_xml::{
    MemoryResourceResolver, OutputMethod, PureRustXslt1Engine, RenderedFormDocument,
    ResourceResolver, STRICT_SANDBOX_CSP, SandboxOptions, SanitizedHtml, XsltEngine, XsltOptions,
    XsltOutput, build_sandboxed_iframe_tag, normalize_rel_path, render_xml_with_xsl,
    render_xml_with_xsl_with_registry, sanitize_form_html,
};
#[cfg(all(feature = "xslt", feature = "zip"))]
pub use sorane_xml::{
    RenderedPackage, preview_local_document_json_string, render_official_package,
    render_official_package_with_registry,
};
#[cfg(feature = "signature-verification")]
pub use sorane_xml::{VerifyOptions, verify_xml_signatures, verify_xml_signatures_with_trust};

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
