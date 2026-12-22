// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room Japanese official XML reader, pure-Rust XSLT 1.0 form renderer,
//! and optional `sorane-mark` `FenceRenderer` adapter.
//!
//! Supported formats:
//! - e-Gov / Japan Pension Service official notices and ZIP packages (including nested ZIPs & CP932 filenames)
//! - e-Gov standard Japanese law XML (`<Law>` / `<LawFullText>`)
//! - NTA e-Tax (`.xtx` / XML), electronic tax deduction certificates & payment reports (`TEG800`–`TEG913`, `HSZ361`, `HSZ401`, `HSZ831`, `HSZ841`, `HSZ941`), and local tax eLTAX
//! - MOJ Online Registration & Deposit XML (登記完了証・登記識別情報通知・不動産/商業/法人/動産/債権譲渡登記・供託・電子公証)
//! - MynaPortal HL7 CDA 特定健診・電子処方箋, 医療費通知, and HL7 FHIR R4 / JP Core clinical XML
//! - JP PINT / UBL 2.1 Invoice & CreditNote, and ISO 20022 / Zengin EDI (ZEDI) financial XML (`pain.001`/`002`, `camt.052`–`054`)
//! - JMA disaster prevention XML and L-Alert / Public Information Commons EDXL
//! - JPO / WIPO ST.96 & ST.36 patent XML
//! - MLIT/MAFF/municipal CALS/EC electronic delivery XML
//! - Declarative JSON XML view definitions (`xml_view`)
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
pub mod ir;
#[cfg(feature = "sorane-mark")]
pub mod mark_adapter;
#[cfg(feature = "xslt")]
pub mod package;
pub mod registry;
pub mod render;
#[cfg(feature = "xslt")]
pub mod sandbox;
#[cfg(feature = "signature-verification")]
pub mod signature;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
pub mod x509;
pub mod xml_util;
#[cfg(feature = "xslt")]
pub mod xslt;
#[cfg(feature = "zip")]
pub mod zip;

pub use error::GovXmlError;
pub use formats::{
    detect_kind, inspect,
    xml_view::{
        TableColumn, ValueFormat, ViewEntry, XmlViewDefinition, XmlViewMatch, match_xml_views,
        match_xml_views_parsed, match_xml_views_with_options,
    },
};
pub use ir::{
    DocKind, FieldEntry, GovDocument, KeyValue, PackageEntry, SignatureReference, SignatureSummary,
    TableSection, X509CertSummary,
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
#[cfg(feature = "signature-verification")]
pub use signature::xml::{verify_xml_signatures, verify_xml_signatures_with_trust};
pub use xml_util::{
    DoctypePolicy, ParsedXml, PreparedXml, XmlParseOptions, canonical_element_path, looks_like_xml,
    parse_xml_with_options, sniff_head,
};
#[cfg(feature = "xslt")]
pub use xslt::{
    MemoryResourceResolver, OutputMethod, PureRustXslt1Engine, ResourceResolver, XsltEngine,
    XsltOptions, XsltOutput, normalize_rel_path,
};
