// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room Japanese official XML reader, pure-Rust XSLT 1.0 form renderer,
//! and optional `sorane-mark` `FenceRenderer` adapter.
//!
//! Supported formats:
//! - e-Gov / Japan Pension Service official notices and ZIP packages (including nested ZIPs & CP932 filenames)
//! - e-Gov standard Japanese law XML (`<Law>` / `<LawFullText>`)
//! - NTA e-Tax (`.xtx` / XML), electronic tax deduction certificates & payment reports (`TEG104`–`TEG913`, `HSZ361`–`HSZ941`), and local tax eLTAX
//! - MOJ Online Registration & Deposit XML and Cadastral Map XML (登記所備付地図 XML with North-up SVG)
//! - MynaPortal HL7 CDA 特定健診・電子処方箋, 医療費通知, HL7 FHIR R4 / JP Core clinical XML, and PMDA electronic package insert XML (医療用医薬品・医療機器 電子添文)
//! - JP PINT / Peppol BIS / UBL 2.1 trade documents, ISO 20022 / Zengin EDI (ZEDI) financial XML (`pain.001`/`002`, `pacs.008`, `camt.052`–`054`), and FSA EDINET / TDnet XBRL & iXBRL
//! - JMA disaster prevention XML & Atom feeds, L-Alert / Public Information Commons EDXL, and OASIS CAP 1.2/1.1 alerts
//! - JPO / WIPO ST.96 & ST.36 patent XML
//! - MLIT/MAFF/municipal CALS/EC XML, J-LandXML (LandXML 1.2), MLIT borehole logs (ボーリング柱状図 XML), GSI FGD/DKGD/DKGNI & MLIT KSJ GML, PLATEAU / CityGML 2.0 & 3.0 (i-UR), and KML/GPX
//! - Security SBOM & advisory XML (CycloneDX, SPDX RDF/XML, JVN iPedia RDF/XML, OVAL / XCCDF / SCAP)
//! - Academic/publishing XML (JATS/BITS, EPUB OPF/NCX, TEI P5), unified RSS/Atom feeds, IFCXML, DCAT RDF/XML, SAML 2.0 / XACML, and OOXML / ODF XML
//! - Bundled Japanese public-document CA trust anchors (`trust_anchors`)
//! - Declarative JSON XML view definitions (`xml_view`) and starter inference (`infer_xml_view`)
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

pub mod error;
pub mod formats;
pub mod geo_ir;
pub mod ir;
#[cfg(feature = "sorane-mark")]
pub mod mark_adapter;
#[cfg(feature = "xslt")]
pub mod package;
pub mod registry;
pub mod render;
#[cfg(feature = "xslt")]
pub mod sandbox;
pub mod security_audit;
#[cfg(feature = "signature-verification")]
pub mod signature;
pub mod trust_anchors;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
pub mod x509;
pub mod xml_util;
#[cfg(feature = "xslt")]
pub mod xslt;
#[cfg(feature = "zip")]
pub mod zip;

pub use error::GovXmlError;
#[cfg(feature = "zip")]
pub use formats::edinet_xbrl::parse_edinet_zip;
pub use formats::edinet_xbrl::{
    EdinetFact, EdinetFinancialPackage, EdinetStatement, EdinetStatementRow,
    parse_edinet_package_files,
};
#[cfg(feature = "zip")]
pub use formats::egov::{
    inspect_zip, inspect_zip_with_inspect_options, inspect_zip_with_registry,
    inspect_zip_with_registry_and_options,
};
pub use formats::etax::{EtaxFormRef, EtaxTypedDocument, parse_etax_typed};
pub use formats::fhir::{
    Locale, inspect_fhir_with_options, inspect_with_locale, is_fhir_json, is_hl7_v2,
};
#[cfg(feature = "zip")]
pub use formats::gsi_dem::merge_dem_zip;
pub use formats::gsi_dem::{
    DEFAULT_MAX_OUTPUT_DIM, DemGrid, DemMergeOptions, DemTileMeta, MAX_DEM_TILES, merge_dem_tiles,
    parse_dem_tile,
};
#[cfg(feature = "zip")]
pub use formats::gsi_gml::parse_fgd_zip;
pub use formats::gsi_gml::{merge_fgd_gml_files, parse_fgd_gml};
pub use formats::jp_pint::{
    JpPintInvoice, JpPintLine, JpPintParty, build_jp_pint_invoice_xml, parse_jp_pint_invoice,
};
pub use formats::landxml::{
    LandXmlAlignment, LandXmlAlignmentSegment, LandXmlCrossSect, LandXmlCrossSectPoint,
    LandXmlModel, LandXmlPoint2d, LandXmlPoint3d, LandXmlSpiral, LandXmlStaEquation,
    LandXmlTinSurface, LandXmlTinTriangle, parse_landxml,
};
pub use formats::plateau_citygml::{
    PlateauBuilding, PlateauCityModel, PlateauFloodRisk, parse_plateau_citygml,
    render_isometric_svg,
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
#[cfg(feature = "sorane-mark")]
pub use mark_adapter::{GovXmlFenceRenderer, SUPPORTED_FENCE_LANGUAGES};
#[cfg(feature = "xslt")]
pub use package::{RenderedFormDocument, render_xml_with_xsl, render_xml_with_xsl_with_registry};
#[cfg(all(feature = "xslt", feature = "zip"))]
pub use package::{
    RenderedPackage, render_official_package, render_official_package_with_registry,
};
pub use registry::{FormatRegistry, XmlFormatHandler};
pub use render::DEFAULT_PRINT_CSS;
#[cfg(feature = "xslt")]
pub use sandbox::{SandboxOptions, SanitizedHtml, build_sandboxed_iframe_tag, sanitize_form_html};
pub use security_audit::{
    SecurityFinding, SecurityFindingCode, SecuritySeverity, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, audit_xml_security, audit_xml_security_with_options,
};
#[cfg(feature = "zip")]
pub use security_audit::{audit_zip_security, audit_zip_security_with_options};
#[cfg(feature = "signature-verification")]
pub use signature::VerifyOptions;
#[cfg(feature = "signature-verification")]
pub use signature::xml::{verify_xml_signatures, verify_xml_signatures_with_trust};
pub use trust_anchors::{
    PublicTrustAnchor, PublicTrustPreset, all_trust_presets, jp_public_document_anchor_ders,
    jp_public_document_anchors, jp_public_document_intermediate_ders,
    jp_public_document_intermediates, jpki_signing_anchors, moj_commercial_registration_anchors,
};
pub use xml_util::{
    DoctypePolicy, ParsedXml, PreparedXml, XmlParseOptions, canonical_element_path, looks_like_xml,
    parse_xml_with_options, sniff_head,
};
#[cfg(feature = "xslt")]
pub use xslt::{
    MemoryResourceResolver, OutputMethod, PureRustXslt1Engine, ResourceResolver, XsltEngine,
    XsltOptions, XsltOutput, normalize_rel_path,
};
