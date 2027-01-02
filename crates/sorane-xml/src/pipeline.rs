// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unified one-shot document processing and CDR orchestration pipeline.
//!
//! Designed for client-side WebAssembly workers and zero-trust backend ingestion services:
//! a single call performs static security auditing, structured IR/Markdown extraction,
//! optional sanitized HTML rendering, and Content Disarm & Reconstruction (CDR) with
//! before/after SHA-256 hashes and optional SARIF 2.1.0 output.

use serde::{Deserialize, Serialize};

use crate::{
    disarm::{DisarmOptions, DisarmProfile, DisarmReport, disarm_svg, disarm_xml, sha256_hex},
    error::GovXmlError,
    formats::{InspectOptions, inspect_with_inspect_options},
    ir::GovDocument,
    security_audit::{
        XmlSecurityAuditOptions, XmlSecurityAuditReport, audit_xml_security_with_options,
    },
    xml_util::{XmlParseOptions, sniff_head},
};

#[cfg(feature = "pdf")]
use crate::{
    disarm::disarm_pdf,
    security_audit::{audit_pdf_security_with_options, is_pdf_bytes},
};
#[cfg(feature = "zip")]
use crate::{disarm::disarm_zip, security_audit::audit_zip_security_with_options};

/// Pure-Rust standard Base64 encoder (RFC 4648) re-exported from `sorane-trust`.
pub(crate) use sorane_trust::base64_encode;

fn default_true() -> bool {
    true
}

/// Options controlling [`process_document`] and its JSON / WebAssembly wrappers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessDocumentOptions {
    /// CDR policy profile (`"strict"`, `"gov_document"`, or `"ai_ingest"`).
    #[serde(default)]
    pub profile: DisarmProfile,
    /// Include the structured [`GovDocument`] IR in the response.
    #[serde(default = "default_true")]
    pub include_document: bool,
    /// Include AI-readable Markdown rendered from the structured IR.
    #[serde(default = "default_true")]
    pub include_markdown: bool,
    /// Include sanitized HTML summary markup rendered from the structured IR.
    #[serde(default)]
    pub include_html: bool,
    /// Execute CDR disarming and include [`DisarmReport`].
    #[serde(default = "default_true")]
    pub include_disarm: bool,
    /// Include Base64-encoded reconstructed output bytes alongside [`DisarmReport`].
    #[serde(default)]
    pub include_disarm_output_base64: bool,
    /// Include a SARIF 2.1.0 JSON log string for the CDR run.
    #[serde(default)]
    pub include_sarif: bool,
    /// Optional byte-size cap applied to audit, inspection, and CDR steps.
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// Optional XML node count cap applied to audit, inspection, and CDR steps.
    #[serde(default)]
    pub max_nodes: Option<u32>,
}

impl Default for ProcessDocumentOptions {
    fn default() -> Self {
        Self {
            profile: DisarmProfile::GovDocument,
            include_document: true,
            include_markdown: true,
            include_html: false,
            include_disarm: true,
            include_disarm_output_base64: false,
            include_sarif: false,
            max_bytes: None,
            max_nodes: None,
        }
    }
}

impl ProcessDocumentOptions {
    /// Preset tuned for AI / WebMCP ingestion: `AiIngest` profile, structured IR + Markdown,
    /// and CDR audit report without Base64 output bytes.
    pub fn ai_ingest() -> Self {
        Self {
            profile: DisarmProfile::AiIngest,
            include_document: true,
            include_markdown: true,
            include_html: false,
            include_disarm: true,
            include_disarm_output_base64: false,
            include_sarif: false,
            max_bytes: None,
            max_nodes: None,
        }
    }

    /// Preset tuned for zero-trust client-to-backend submission: `Strict` profile with
    /// Base64-encoded disarmed output bytes and SARIF log.
    pub fn strict_cdr() -> Self {
        Self {
            profile: DisarmProfile::Strict,
            include_document: true,
            include_markdown: true,
            include_html: false,
            include_disarm: true,
            include_disarm_output_base64: true,
            include_sarif: true,
            max_bytes: None,
            max_nodes: None,
        }
    }

    fn xml_parse_options(&self) -> XmlParseOptions {
        let mut opts = XmlParseOptions::default();
        if let Some(max_bytes) = self.max_bytes {
            opts.max_bytes = max_bytes.min(crate::xml_util::DEFAULT_MAX_XML_BYTES);
        }
        if let Some(max_nodes) = self.max_nodes {
            opts.max_nodes = max_nodes.min(crate::xml_util::DEFAULT_MAX_XML_NODES);
        }
        opts
    }

    fn audit_options(&self) -> XmlSecurityAuditOptions {
        let mut opts = XmlSecurityAuditOptions::default();
        if let Some(max_bytes) = self.max_bytes {
            opts.max_bytes = max_bytes.min(crate::xml_util::DEFAULT_MAX_XML_BYTES);
        }
        if let Some(max_nodes) = self.max_nodes {
            opts.max_nodes = max_nodes.min(crate::xml_util::DEFAULT_MAX_XML_NODES);
        }
        opts
    }

    fn disarm_options(&self) -> DisarmOptions {
        DisarmOptions::for_profile(self.profile).with_xml_options(self.xml_parse_options())
    }
}

/// JSON options accepted by [`disarm_document_json_string`] and WASM `disarm_document_json`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmRequestOptions {
    /// CDR policy profile (`"strict"`, `"gov_document"`, or `"ai_ingest"`).
    #[serde(default)]
    pub profile: DisarmProfile,
    /// Include Base64-encoded reconstructed bytes in the JSON response (default: `true`).
    #[serde(default = "default_true")]
    pub include_output_base64: bool,
    /// Include a SARIF 2.1.0 JSON string in the response (default: `true`).
    #[serde(default = "default_true")]
    pub include_sarif: bool,
    /// Optional byte limit override (clamped to [`crate::xml_util::DEFAULT_MAX_XML_BYTES`]).
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// Optional node limit override (clamped to [`crate::xml_util::DEFAULT_MAX_XML_NODES`]).
    #[serde(default)]
    pub max_nodes: Option<u32>,
    /// Optional override for preserving safe local `<?xml-stylesheet?>` PIs.
    #[serde(default)]
    pub allow_safe_local_stylesheet_pi: Option<bool>,
    /// Optional override for 1-level nested ZIP disarming.
    #[serde(default)]
    pub allow_nested_zip: Option<bool>,
}

impl Default for DisarmRequestOptions {
    fn default() -> Self {
        Self {
            profile: DisarmProfile::GovDocument,
            include_output_base64: true,
            include_sarif: true,
            max_bytes: None,
            max_nodes: None,
            allow_safe_local_stylesheet_pi: None,
            allow_nested_zip: None,
        }
    }
}

impl DisarmRequestOptions {
    fn to_disarm_options(&self) -> DisarmOptions {
        let mut xml_opts = XmlParseOptions::default();
        if let Some(max_bytes) = self.max_bytes {
            xml_opts.max_bytes = max_bytes.min(crate::xml_util::DEFAULT_MAX_XML_BYTES);
        }
        if let Some(max_nodes) = self.max_nodes {
            xml_opts.max_nodes = max_nodes.min(crate::xml_util::DEFAULT_MAX_XML_NODES);
        }
        let mut opts = DisarmOptions::for_profile(self.profile).with_xml_options(xml_opts);
        if let Some(allow_pi) = self.allow_safe_local_stylesheet_pi {
            opts.allow_safe_local_stylesheet_pi = allow_pi;
        }
        if let Some(allow_nested) = self.allow_nested_zip {
            opts.allow_nested_zip = allow_nested;
        }
        opts
    }
}

/// Unified output of [`disarm_document`] across XML, SVG, and ZIP payloads.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedDocumentOutput {
    /// Detected payload kind: `"xml"`, `"svg"`, or `"zip"`.
    pub kind: &'static str,
    /// Recommended MIME type for reconstructed output bytes.
    pub mime_type: &'static str,
    /// Recommended file extension (without leading dot).
    pub extension: &'static str,
    /// Clean reconstructed output bytes.
    pub bytes: Vec<u8>,
    /// Cryptographic CDR audit manifest.
    pub report: DisarmReport,
}

/// Unified one-shot response returned by [`process_document`].
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessedDocument {
    /// Lowercase hex SHA-256 digest of the original input bytes.
    pub sha256: String,
    /// Detected payload kind: `"xml"`, `"svg"`, or `"zip"`.
    pub kind: String,
    /// Static security audit result over the original input bytes.
    pub security_audit: XmlSecurityAuditReport,
    /// Structured intermediate representation (`GovDocument`), when requested and parseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<GovDocument>,
    /// AI-readable Markdown rendered from the structured IR, when requested and parseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    /// Sanitized HTML summary markup, when requested and parseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitized_html: Option<String>,
    /// CDR manifest produced by disarming the input, when requested and successful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disarm_report: Option<DisarmReport>,
    /// Error message when CDR disarming rejected the input (e.g. internal DTD or UTF-7).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disarm_error: Option<String>,
    /// Base64-encoded reconstructed bytes, when `include_disarm_output_base64` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disarm_output_base64: Option<String>,
    /// MIME type of reconstructed output bytes (`application/xml`, `image/svg+xml`, `application/zip`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disarm_output_mime: Option<String>,
    /// Recommended file extension of reconstructed output bytes (`xml`, `svg`, `zip`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disarm_output_extension: Option<String>,
    /// SARIF 2.1.0 JSON log string for the CDR run, when `include_sarif` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif_json: Option<String>,
    /// Error message if structured IR inspection failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspect_error: Option<String>,
    /// Non-fatal pipeline diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn looks_like_svg_bytes(bytes: &[u8]) -> bool {
    let head = sniff_head(bytes, 4096);
    if let Some((local, ns)) = crate::xml_util::sniff_root_tag_and_ns(&head) {
        return local.eq_ignore_ascii_case("svg")
            || ns.as_deref() == Some("http://www.w3.org/2000/svg");
    }
    false
}

fn detect_payload_kind(bytes: &[u8]) -> &'static str {
    #[cfg(feature = "zip")]
    if crate::zip::is_zip_bytes(bytes) {
        return "zip";
    }
    #[cfg(feature = "pdf")]
    if is_pdf_bytes(bytes) {
        return "pdf";
    }
    if looks_like_svg_bytes(bytes) {
        return "svg";
    }
    "xml"
}

/// Auto-detect XML, SVG, ZIP, or PDF input and run Content Disarm & Reconstruction (CDR).
pub fn disarm_document(
    bytes: &[u8],
    options: &DisarmOptions,
) -> Result<DisarmedDocumentOutput, GovXmlError> {
    let kind = detect_payload_kind(bytes);
    match kind {
        #[cfg(feature = "zip")]
        "zip" => {
            let disarmed = disarm_zip(bytes, options)?;
            Ok(DisarmedDocumentOutput {
                kind: "zip",
                mime_type: "application/zip",
                extension: "zip",
                bytes: disarmed.bytes,
                report: disarmed.report,
            })
        }
        #[cfg(feature = "pdf")]
        "pdf" => {
            let disarmed = disarm_pdf(bytes, options)?;
            Ok(DisarmedDocumentOutput {
                kind: "pdf",
                mime_type: "application/pdf",
                extension: "pdf",
                bytes: disarmed.bytes,
                report: disarmed.report,
            })
        }
        "svg" => {
            let disarmed = disarm_svg(bytes, options)?;
            Ok(DisarmedDocumentOutput {
                kind: "svg",
                mime_type: "image/svg+xml",
                extension: "svg",
                bytes: disarmed.xml.into_bytes(),
                report: disarmed.report,
            })
        }
        _ => {
            let disarmed = disarm_xml(bytes, options)?;
            let (out_kind, mime_type, extension) = if disarmed.is_svg {
                ("svg", "image/svg+xml", "svg")
            } else {
                ("xml", "application/xml", "xml")
            };
            Ok(DisarmedDocumentOutput {
                kind: out_kind,
                mime_type,
                extension,
                bytes: disarmed.xml.into_bytes(),
                report: disarmed.report,
            })
        }
    }
}

/// Run the unified one-shot security audit, inspection/Markdown extraction, and CDR pipeline.
///
/// Errors during inspection or CDR disarming are captured in `inspect_error` / `disarm_error`
/// so callers always receive the input `sha256` and `security_audit` report even for hostile
/// inputs (such as XXE / Billion Laughs / UTF-7 / malicious PDF JS payloads).
pub fn process_document(bytes: &[u8], options: &ProcessDocumentOptions) -> ProcessedDocument {
    let sha256 = sha256_hex(bytes);
    let mut kind = detect_payload_kind(bytes);
    let audit_opts = options.audit_options();

    let security_audit = match kind {
        #[cfg(feature = "zip")]
        "zip" => audit_zip_security_with_options(bytes, &audit_opts),
        #[cfg(feature = "pdf")]
        "pdf" => audit_pdf_security_with_options(bytes, &audit_opts),
        _ => audit_xml_security_with_options(bytes, &audit_opts),
    };

    let mut document = None;
    let mut markdown = None;
    let mut sanitized_html = None;
    let mut inspect_error = None;
    let mut diagnostics = Vec::new();

    if options.include_document || options.include_markdown || options.include_html {
        let inspect_opts = InspectOptions::with_parse(options.xml_parse_options());
        match inspect_with_inspect_options(bytes, &inspect_opts) {
            Ok(doc) => {
                if options.include_markdown {
                    markdown = Some(doc.to_markdown());
                }
                if options.include_html {
                    sanitized_html = Some(doc.to_html());
                }
                if options.include_document {
                    document = Some(doc);
                }
            }
            Err(err) => {
                inspect_error = Some(err.to_string());
            }
        }
    }

    let mut disarm_report = None;
    let mut disarm_error = None;
    let mut disarm_output_base64 = None;
    let mut disarm_output_mime = None;
    let mut disarm_output_extension = None;
    let mut sarif_json = None;

    if options.include_disarm {
        let disarm_opts = options.disarm_options();
        match disarm_document(bytes, &disarm_opts) {
            Ok(disarmed) => {
                kind = disarmed.kind;
                if disarmed.report.signature_invalidated {
                    let msg = if kind == "pdf" {
                        "original PDF/PAdES signature was invalidated by CDR reconstruction; verify original bytes before disarming"
                    } else {
                        "original XMLDSig signature was invalidated by CDR reconstruction; verify original bytes before disarming"
                    };
                    diagnostics.push(msg.into());
                }
                if options.include_sarif {
                    sarif_json = Some(disarmed.report.to_sarif_json());
                }
                if options.include_disarm_output_base64 {
                    disarm_output_base64 = Some(base64_encode(&disarmed.bytes));
                }
                disarm_output_mime = Some(disarmed.mime_type.to_owned());
                disarm_output_extension = Some(disarmed.extension.to_owned());
                disarm_report = Some(disarmed.report);
            }
            Err(err) => {
                disarm_error = Some(err.to_string());
            }
        }
    }

    ProcessedDocument {
        sha256,
        kind: kind.to_owned(),
        security_audit,
        document,
        markdown,
        sanitized_html,
        disarm_report,
        disarm_error,
        disarm_output_base64,
        disarm_output_mime,
        disarm_output_extension,
        sarif_json,
        inspect_error,
        diagnostics,
    }
}

/// JSON helper shared by native callers and WASM `disarm_document_json`.
pub fn disarm_document_json_string(
    bytes: &[u8],
    options_json: Option<&str>,
) -> Result<String, GovXmlError> {
    let req: DisarmRequestOptions = match options_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| {
            GovXmlError::InvalidDefinition(format!("invalid disarm options JSON: {e}"))
        })?,
        _ => DisarmRequestOptions::default(),
    };
    let disarmed = disarm_document(bytes, &req.to_disarm_options())?;
    let mut payload = serde_json::json!({
        "kind": disarmed.kind,
        "mime_type": disarmed.mime_type,
        "extension": disarmed.extension,
        "report": disarmed.report,
    });
    if req.include_output_base64 {
        payload["output_base64"] = serde_json::Value::String(base64_encode(&disarmed.bytes));
    }
    if req.include_sarif {
        payload["sarif_json"] = serde_json::Value::String(disarmed.report.to_sarif_json());
    }
    serde_json::to_string(&payload).map_err(|e| {
        GovXmlError::InvalidDefinition(format!("failed to serialize disarm result: {e}"))
    })
}

/// JSON helper shared by native callers and WASM `process_document_json`.
pub fn process_document_json_string(
    bytes: &[u8],
    options_json: Option<&str>,
) -> Result<String, GovXmlError> {
    let opts: ProcessDocumentOptions = match options_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| {
            GovXmlError::InvalidDefinition(format!("invalid process options JSON: {e}"))
        })?,
        _ => ProcessDocumentOptions::default(),
    };
    let processed = process_document(bytes, &opts);
    serde_json::to_string(&processed).map_err(|e| {
        GovXmlError::InvalidDefinition(format!("failed to serialize processed document: {e}"))
    })
}

/// JSON helper shared by native tests and WASM `disarm_local_document_json`.
pub fn disarm_local_document_json_string(
    bytes: &[u8],
    kind: &str,
    profile: &str,
) -> Result<String, GovXmlError> {
    let parsed_profile = DisarmProfile::parse(profile).unwrap_or(DisarmProfile::GovDocument);
    let opts = DisarmOptions::for_profile(parsed_profile);
    let disarmed = match kind {
        #[cfg(feature = "zip")]
        "zip" => {
            let out = disarm_zip(bytes, &opts)?;
            DisarmedDocumentOutput {
                kind: "zip",
                mime_type: "application/zip",
                extension: "zip",
                bytes: out.bytes,
                report: out.report,
            }
        }
        #[cfg(feature = "pdf")]
        "pdf" => {
            let out = disarm_pdf(bytes, &opts)?;
            DisarmedDocumentOutput {
                kind: "pdf",
                mime_type: "application/pdf",
                extension: "pdf",
                bytes: out.bytes,
                report: out.report,
            }
        }
        "svg" => {
            let out = disarm_svg(bytes, &opts)?;
            DisarmedDocumentOutput {
                kind: "svg",
                mime_type: "image/svg+xml",
                extension: "svg",
                bytes: out.xml.into_bytes(),
                report: out.report,
            }
        }
        "xml" => {
            let detected = detect_payload_kind(bytes);
            if detected == "svg" {
                let out = disarm_svg(bytes, &opts)?;
                DisarmedDocumentOutput {
                    kind: "svg",
                    mime_type: "image/svg+xml",
                    extension: "svg",
                    bytes: out.xml.into_bytes(),
                    report: out.report,
                }
            } else {
                let out = disarm_xml(bytes, &opts)?;
                DisarmedDocumentOutput {
                    kind: "xml",
                    mime_type: "application/xml",
                    extension: "xml",
                    bytes: out.xml.into_bytes(),
                    report: out.report,
                }
            }
        }
        _ => {
            return Err(GovXmlError::Unsupported(format!(
                "unsupported local viewer disarm format: {kind}"
            )));
        }
    };
    let sarif_json = disarmed.report.to_sarif_json();
    let payload = serde_json::json!({
        "kind": disarmed.kind,
        "mime_type": disarmed.mime_type,
        "extension": disarmed.extension,
        "report": disarmed.report,
        "sarif_json": sarif_json,
        "output_base64": base64_encode(&disarmed.bytes),
    });
    serde_json::to_string(&payload).map_err(|e| {
        GovXmlError::InvalidDefinition(format!("failed to serialize disarm result: {e}"))
    })
}

#[cfg(all(feature = "xslt", feature = "zip"))]
fn compact_summary(doc: &GovDocument) -> GovDocument {
    let mut copy = doc.clone();
    // Avoid duplicating large inline SVG maps in the WebMCP/IR summary payload;
    // the visual preview HTML already carries the rendered SVG.
    copy.preview_svg = None;
    copy
}

#[cfg(all(feature = "xslt", feature = "zip"))]
fn classify_attachment_mime(path: &str, kind_hint: &str) -> Option<(&'static str, &'static str)> {
    let lower = path.to_ascii_lowercase();
    if kind_hint == "pdf" || lower.ends_with(".pdf") {
        return Some(("pdf", "application/pdf"));
    }
    if lower.ends_with(".png") {
        return Some(("image", "image/png"));
    }
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        return Some(("image", "image/jpeg"));
    }
    if lower.ends_with(".gif") {
        return Some(("image", "image/gif"));
    }
    if lower.ends_with(".webp") {
        return Some(("image", "image/webp"));
    }
    if lower.ends_with(".docx") {
        return Some((
            "ooxml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ));
    }
    if lower.ends_with(".xlsx") {
        return Some((
            "ooxml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ));
    }
    if lower.ends_with(".pptx") {
        return Some((
            "ooxml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ));
    }
    if lower.ends_with(".docm") {
        return Some(("ooxml", "application/vnd.ms-word.document.macroEnabled.12"));
    }
    if lower.ends_with(".xlsm") {
        return Some(("ooxml", "application/vnd.ms-excel.sheet.macroEnabled.12"));
    }
    if lower.ends_with(".pptm") {
        return Some((
            "ooxml",
            "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
        ));
    }
    if kind_hint == "csv" || lower.ends_with(".csv") {
        return Some(("text", "text/csv;charset=utf-8"));
    }
    if lower.ends_with(".txt") || lower.ends_with(".tsv") {
        return Some(("text", "text/plain;charset=utf-8"));
    }
    None
}

/// Extract a single file entry from a ZIP package (including 1-level nested ZIPs)
/// using the same Zip-Slip and size limits as [`crate::render_official_package`].
#[cfg(feature = "zip")]
pub fn extract_local_zip_entry_bytes(
    zip_bytes: &[u8],
    entry_path: &str,
) -> Result<Vec<u8>, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let expanded = archive.expand_nested_zips(1)?;
    expanded
        .into_iter()
        .find(|(path, _)| path == entry_path)
        .map(|(_, data)| data)
        .ok_or_else(|| GovXmlError::Zip(format!("ZIP entry '{entry_path}' not found")))
}

/// Extract a single embedded file payload from a PDF document (`/EmbeddedFiles` / `/Filespec`).
#[cfg(feature = "pdf")]
pub fn extract_local_pdf_embedded_bytes(
    pdf_bytes: &[u8],
    entry_name: &str,
) -> Result<Vec<u8>, GovXmlError> {
    let info = crate::pdf::inspect_pdf(pdf_bytes)?;
    info.embedded_files
        .into_iter()
        .find(|ef| ef.name == entry_name)
        .map(|ef| ef.bytes)
        .ok_or_else(|| {
            GovXmlError::InvalidDefinition(format!("PDF embedded file '{entry_name}' not found"))
        })
}

/// JSON helper shared by native tests and WASM `preview_local_document_json`.
///
/// Preserves existing keys (`documents[].path`, `documents[].html`, `documents[].structured`,
/// `diagnostics`) while enriching the response with `sha256`, `security_audit`, per-document
/// AI-readable `markdown`, structured `summary` IR, and ZIP/PDF `attachments` metadata.
#[cfg(all(feature = "xslt", feature = "zip"))]
pub fn preview_local_document_json_string(bytes: &[u8], kind: &str) -> Result<String, GovXmlError> {
    let sha256 = sha256_hex(bytes);
    let report = match kind {
        "xml" => {
            let security_audit = crate::audit_xml_security(bytes);
            let document = crate::inspect(bytes)?;
            let markdown = document.to_markdown();
            let summary = compact_summary(&document);
            serde_json::json!({
                "sha256": sha256,
                "security_audit": security_audit,
                "documents": [{
                    "title": document.title,
                    "doc_kind": document.kind.as_str(),
                    "html": document.printable_html(false),
                    "structured": true,
                    "markdown": markdown,
                    "summary": summary,
                }],
            })
        }
        #[cfg(feature = "pdf")]
        "pdf" => {
            let security_audit = crate::audit_pdf_security(bytes);
            let (info, summary_doc, rendered_pages) =
                crate::pdf::inspect_and_render_first_page(bytes)?;
            let pages_html = crate::pdf::render_pdf_pages_html(&info, &rendered_pages);
            let markdown = summary_doc.to_markdown();
            let summary = compact_summary(&summary_doc);

            let mut documents = vec![
                serde_json::json!({
                    "path": "pdf-pages.svg",
                    "title": format!("{} (ページ表示・{}ページ)", summary_doc.title, info.page_count),
                    "doc_kind": summary_doc.kind.as_str(),
                    "html": pages_html,
                    "structured": false,
                    "markdown": markdown,
                    "summary": summary,
                }),
                serde_json::json!({
                    "path": "pdf-metadata",
                    "title": format!("{} (メタデータ・抽出テキスト)", summary_doc.title),
                    "doc_kind": summary_doc.kind.as_str(),
                    "html": summary_doc.printable_html(false),
                    "structured": true,
                    "markdown": markdown,
                    "summary": summary,
                }),
            ];

            let mut diagnostics = info.diagnostics.clone();
            let mut attachments = Vec::new();
            for ef in &info.embedded_files {
                if ef.is_xml {
                    match crate::inspect(&ef.bytes) {
                        Ok(embedded_doc) => {
                            let emb_md = embedded_doc.to_markdown();
                            let emb_summary = compact_summary(&embedded_doc);
                            documents.push(serde_json::json!({
                                "path": ef.name,
                                "title": format!("{} (埋込XML: {})", embedded_doc.title, ef.name),
                                "doc_kind": embedded_doc.kind.as_str(),
                                "html": embedded_doc.printable_html(false),
                                "structured": true,
                                "markdown": emb_md,
                                "summary": emb_summary,
                            }));
                        }
                        Err(err) => {
                            diagnostics.push(format!(
                                "PDF 埋込 XML '{}' の構造化解析をスキップしました: {err}",
                                ef.name
                            ));
                        }
                    }
                }
                let (att_kind, att_mime) = classify_attachment_mime(&ef.name, "").unwrap_or((
                    "binary",
                    ef.mime_type
                        .as_deref()
                        .unwrap_or("application/octet-stream"),
                ));
                let safe_mime = if att_kind == "image" {
                    att_mime
                } else {
                    ef.mime_type.as_deref().unwrap_or(att_mime)
                };
                attachments.push(serde_json::json!({
                    "path": ef.name,
                    "kind": att_kind,
                    "artifact_kind": ef.artifact_kind,
                    "mime_type": safe_mime,
                    "size_bytes": ef.size_bytes,
                    "sha256": ef.sha256,
                    "description": ef.description,
                    "source": "pdf",
                }));
            }

            serde_json::json!({
                "sha256": sha256,
                "security_audit": security_audit,
                "pdf_info": info,
                "rendered_page_count": rendered_pages.len(),
                "documents": documents,
                "attachments": attachments,
                "diagnostics": diagnostics,
            })
        }
        "zip" => {
            let security_audit = crate::audit_zip_security(bytes);
            let package = crate::render_official_package(
                bytes,
                &crate::PureRustXslt1Engine::new(),
                &crate::XsltOptions::default(),
                &crate::SandboxOptions::default(),
            )?;
            let documents = package
                .documents
                .into_iter()
                .map(|document| {
                    let structured = !document.rendered_via_xslt;
                    let summary_html = document.summary.printable_html(false);
                    let html = if structured {
                        summary_html.clone()
                    } else {
                        document.sanitized_html.html
                    };
                    let markdown = document.summary.to_markdown();
                    let summary = compact_summary(&document.summary);
                    serde_json::json!({
                        "path": document.path,
                        "title": document.title,
                        "doc_kind": document.doc_kind.as_str(),
                        "html": html,
                        "structured": structured,
                        "rendered_via_xslt": document.rendered_via_xslt,
                        "stylesheet_used": document.stylesheet_used,
                        "structured_html": if document.rendered_via_xslt { Some(summary_html) } else { None },
                        "markdown": markdown,
                        "summary": summary,
                    })
                })
                .collect::<Vec<_>>();
            let attachments = package
                .package_entries
                .into_iter()
                .filter_map(|entry| {
                    let (attachment_kind, mime_type) =
                        classify_attachment_mime(&entry.path, &entry.kind_hint)?;
                    Some(serde_json::json!({
                        "path": entry.path,
                        "kind": attachment_kind,
                        "mime_type": mime_type,
                        "size_bytes": entry.size_bytes,
                    }))
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "sha256": sha256,
                "security_audit": security_audit,
                "documents": documents,
                "attachments": attachments,
                "diagnostics": package.diagnostics,
            })
        }
        #[cfg(feature = "ooxml")]
        "ooxml" => {
            let ooxml_audit = crate::audit_ooxml(bytes);
            if ooxml_audit.is_encrypted {
                let html = "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>暗号化 OOXML 添付ファイル</title></head><body><article class=\"ooxml-doc\"><div class=\"ooxml-banner ooxml-banner-warn\" role=\"alert\"><strong>パスワード保護（暗号化）された OOXML ファイルです:</strong> 電子申請の添付ファイルはパスワードを解除してから提出してください。</div></article></body></html>";
                serde_json::json!({
                    "sha256": sha256,
                    "security_audit": ooxml_audit,
                    "documents": [{
                        "path": "ooxml-encrypted.html",
                        "title": "暗号化 OOXML（パスワード保護）",
                        "doc_kind": "office-xml",
                        "html": html,
                        "structured": false,
                        "markdown": "# 暗号化 OOXML\n\nパスワード保護された OOXML ファイルのため内容をプレビューできません。",
                        "summary": null,
                    }],
                    "diagnostics": ["password-protected OOXML container (EncryptedPackage) detected"],
                })
            } else {
                let inspected = crate::inspect_ooxml(bytes)?;
                let summary_doc = crate::gov_document_from_ooxml(&inspected);
                let markdown = summary_doc.to_markdown();
                let summary = compact_summary(&summary_doc);
                let rendered = crate::render_ooxml_html(bytes)?;
                let mut diagnostics = inspected.diagnostics.clone();
                diagnostics.extend(rendered.diagnostics.iter().cloned());
                serde_json::json!({
                    "sha256": sha256,
                    "security_audit": ooxml_audit,
                    "ooxml_info": {
                        "kind": inspected.kind.as_str(),
                        "label": inspected.kind.label(),
                        "part_count": inspected.part_paths.len(),
                        "media_count": inspected.media_assets.len(),
                        "unrendered_count": rendered.unrendered_objects.len(),
                    },
                    "ooxml_envelope": rendered.envelope,
                    "documents": [
                        {
                            "path": "ooxml-render.html",
                            "title": format!("{} (Strict-CSP プレビュー)", rendered.title),
                            "doc_kind": summary_doc.kind.as_str(),
                            "html": rendered.document_html,
                            "structured": false,
                            "markdown": markdown,
                            "summary": summary,
                        },
                        {
                            "path": "ooxml-metadata",
                            "title": format!("{} (メタデータ・抽出テキスト)", rendered.title),
                            "doc_kind": summary_doc.kind.as_str(),
                            "html": summary_doc.printable_html(false),
                            "structured": true,
                            "markdown": markdown,
                            "summary": summary,
                        },
                    ],
                    "diagnostics": diagnostics,
                })
            }
        }
        _ => {
            return Err(GovXmlError::Unsupported(
                "unsupported local viewer preview format".into(),
            ));
        }
    };
    serde_json::to_string(&report).map_err(|e| {
        GovXmlError::InvalidDefinition(format!("failed to serialize preview result: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
