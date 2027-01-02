// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static XXE, XInclude, XSLT, external-reference, encoding, ZIP, and XML Signature Wrapping
//! (XSW) security auditing for untrusted XML documents and ZIP packages.

mod dom;
mod lexical;
#[cfg(feature = "pdf")]
pub(crate) mod pdf;
#[cfg(feature = "zip")]
mod zip;

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::xml_util::{
    DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_XML_NODES, DoctypePolicy, XmlParseOptions, decode_xml_bytes,
    parse_xml_with_options, strip_external_doctype,
};
use dom::dom_scan;
use lexical::lexical_scan;

#[cfg(feature = "pdf")]
pub use pdf::{audit_pdf_security, audit_pdf_security_with_options, is_pdf_bytes};
#[cfg(feature = "zip")]
pub use zip::{audit_zip_security, audit_zip_security_with_options};

/// Severity rating of a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    /// Informational or minor hardening issue.
    Low,
    /// Potential attack surface or bypass risk that should be reviewed.
    Medium,
    /// High-risk construct such as internal DTD subsets, XInclude, or XSW anomalies.
    High,
    /// Critical attack vector such as external entities, parameter entities, or XSLT SSRF/RCE.
    Critical,
}

impl SecuritySeverity {
    /// Stable lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Machine-readable category of an XML / ZIP / PDF security audit finding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityFindingCode {
    /// `<!DOCTYPE ... SYSTEM/PUBLIC ...>` external DTD reference.
    DoctypeExternalSystem,
    /// `<!DOCTYPE ... [...]>` internal DTD subset declaration.
    DoctypeInternalSubset,
    /// `<!ENTITY ... SYSTEM/PUBLIC ...>` external entity declaration.
    ExternalEntityDeclaration,
    /// `<!ENTITY % ...>` parameter entity declaration (blind/OOB XXE vector).
    ParameterEntityDeclaration,
    /// Recursive or high-count entity declarations indicative of Billion Laughs / blowup DoS.
    EntityExpansionRisk,
    /// `<xi:include>` directive capable of pulling external files or resources.
    XIncludeDirective,
    /// External URI in `xsi:schemaLocation` or `xsi:noNamespaceSchemaLocation`.
    ExternalSchemaLocation,
    /// External or traversal URI in `<?xml-stylesheet href="..."?>`.
    ExternalStylesheetPi,
    /// External or traversal URI in `xml:base` attribute.
    ExternalXmlBase,
    /// Active auto-loading/embedding or dangerous-scheme XLink reference (`xlink:href`).
    ExternalXlinkReference,
    /// External or traversal URI in XSLT `<xsl:include>`, `<xsl:import>`, or `document(...)`.
    XsltExternalDocument,
    /// Dangerous XSLT extension namespace or element (`msxsl:script`, Xalan Java, Saxon, PHP, write).
    XsltScriptExtension,
    /// Repeated `ID`/`Id`/`id`/`xml:id`/`wsu:Id` attribute value across multiple elements.
    DuplicateIdAttribute,
    /// XML Signature Wrapping (XSW) indicators when `<ds:Signature>` is present.
    SignatureWrappingRisk,
    /// Dangerous or obfuscated encoding such as UTF-7 (`+ADw-` or declared `encoding="utf-7"`).
    UnsafeXmlEncoding,
    /// Input exceeded configured byte size budget.
    InputSizeLimitExceeded,
    /// Input failed well-formed XML parsing even after stripping external DOCTYPEs.
    MalformedXml,
    /// ZIP entry path attempted traversal or unsafe path escape (Zip-Slip).
    ZipEntryUnsafePath,
    /// ZIP archive exceeded entry count or decompressed size budgets (ZIP bomb).
    ZipBombRisk,
    /// Embedded PDF `/JavaScript` or `/JS` script action.
    PdfJavaScript,
    /// Active PDF action (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, `/RichMedia`).
    PdfActiveAction,
    /// Dynamic PDF `/XFA` XML form stream.
    PdfXfaForm,
    /// External `/URI` link action inside a PDF.
    PdfExternalUri,
    /// Embedded file attachment (`/EmbeddedFiles` / `/FileAttachment`) inside a PDF.
    PdfEmbeddedFile,
    /// PDF encryption dictionary (`/Encrypt`) detected.
    PdfEncrypted,
    /// Post-signature incremental PDF update modifies non-DSS/non-DocTimeStamp objects (Shadow Attack risk).
    PdfShadowUpdateRisk,
    /// Malformed, truncated, or unparseable PDF structure.
    MalformedPdf,
}

impl SecurityFindingCode {
    /// Default severity associated with this finding code.
    pub const fn severity(self) -> SecuritySeverity {
        match self {
            Self::DoctypeExternalSystem
            | Self::ExternalEntityDeclaration
            | Self::ParameterEntityDeclaration
            | Self::XsltExternalDocument
            | Self::XsltScriptExtension
            | Self::ZipEntryUnsafePath
            | Self::PdfJavaScript => SecuritySeverity::Critical,
            Self::DoctypeInternalSubset
            | Self::EntityExpansionRisk
            | Self::XIncludeDirective
            | Self::ExternalStylesheetPi
            | Self::ExternalXmlBase
            | Self::ExternalXlinkReference
            | Self::DuplicateIdAttribute
            | Self::SignatureWrappingRisk
            | Self::UnsafeXmlEncoding
            | Self::InputSizeLimitExceeded
            | Self::MalformedXml
            | Self::ZipBombRisk
            | Self::PdfActiveAction
            | Self::PdfXfaForm
            | Self::PdfShadowUpdateRisk
            | Self::MalformedPdf => SecuritySeverity::High,
            Self::ExternalSchemaLocation
            | Self::PdfExternalUri
            | Self::PdfEmbeddedFile
            | Self::PdfEncrypted => SecuritySeverity::Medium,
        }
    }

    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DoctypeExternalSystem => "doctype_external_system",
            Self::DoctypeInternalSubset => "doctype_internal_subset",
            Self::ExternalEntityDeclaration => "external_entity_declaration",
            Self::ParameterEntityDeclaration => "parameter_entity_declaration",
            Self::EntityExpansionRisk => "entity_expansion_risk",
            Self::XIncludeDirective => "x_include_directive",
            Self::ExternalSchemaLocation => "external_schema_location",
            Self::ExternalStylesheetPi => "external_stylesheet_pi",
            Self::ExternalXmlBase => "external_xml_base",
            Self::ExternalXlinkReference => "external_xlink_reference",
            Self::XsltExternalDocument => "xslt_external_document",
            Self::XsltScriptExtension => "xslt_script_extension",
            Self::DuplicateIdAttribute => "duplicate_id_attribute",
            Self::SignatureWrappingRisk => "signature_wrapping_risk",
            Self::UnsafeXmlEncoding => "unsafe_xml_encoding",
            Self::InputSizeLimitExceeded => "input_size_limit_exceeded",
            Self::MalformedXml => "malformed_xml",
            Self::ZipEntryUnsafePath => "zip_entry_unsafe_path",
            Self::ZipBombRisk => "zip_bomb_risk",
            Self::PdfJavaScript => "pdf_java_script",
            Self::PdfActiveAction => "pdf_active_action",
            Self::PdfXfaForm => "pdf_xfa_form",
            Self::PdfExternalUri => "pdf_external_uri",
            Self::PdfEmbeddedFile => "pdf_embedded_file",
            Self::PdfEncrypted => "pdf_encrypted",
            Self::PdfShadowUpdateRisk => "pdf_shadow_update_risk",
            Self::MalformedPdf => "malformed_pdf",
        }
    }
}

/// Single finding emitted by [`audit_xml_security`] or `audit_zip_security`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    /// Machine-readable finding code.
    pub code: SecurityFindingCode,
    /// Severity rating.
    pub severity: SecuritySeverity,
    /// Human-readable description of the risk.
    pub message: String,
    /// Optional entry path or element/line location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional truncated excerpt from the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// Tuning options for [`audit_xml_security_with_options`] and `audit_zip_security_with_options`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlSecurityAuditOptions {
    /// Maximum byte size accepted per XML payload (and per ZIP archive input check).
    pub max_bytes: usize,
    /// Maximum DOM node count allowed during AST inspection.
    pub max_nodes: u32,
    /// Whether to report external URIs inside `xsi:schemaLocation` / `xsi:noNamespaceSchemaLocation`.
    pub check_external_schema_location: bool,
}

impl Default for XmlSecurityAuditOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_XML_BYTES,
            max_nodes: DEFAULT_MAX_XML_NODES,
            check_external_schema_location: true,
        }
    }
}

impl XmlSecurityAuditOptions {
    /// Override the maximum input byte budget.
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Override the maximum XML node budget.
    pub const fn with_max_nodes(mut self, max_nodes: u32) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    /// Enable or disable reporting external `xsi:schemaLocation` references.
    pub const fn with_check_external_schema_location(mut self, enabled: bool) -> Self {
        self.check_external_schema_location = enabled;
        self
    }
}

/// Structured security audit report for an XML document or ZIP archive.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlSecurityAuditReport {
    /// `true` when no `Critical` or `High` findings were detected.
    pub safe: bool,
    /// `true` when strict parsing (`DoctypePolicy::RejectAll`, `allow_dtd = false`) rejected the input.
    pub blocked_by_strict_parser: bool,
    /// Raw input length in bytes.
    pub input_bytes: usize,
    /// Best-effort encoding detected from BOM or XML declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_encoding: Option<String>,
    /// All findings discovered during lexical, parser, DOM, and archive checks.
    pub findings: Vec<SecurityFinding>,
}

impl XmlSecurityAuditReport {
    /// Return `true` if any finding has [`SecuritySeverity::Critical`].
    pub fn has_critical(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == SecuritySeverity::Critical)
    }

    /// Return `true` if any finding has [`SecuritySeverity::High`] or [`SecuritySeverity::Critical`].
    pub fn has_high_or_above(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(
                f.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        })
    }

    /// Render this audit report as concise Markdown suitable for CLI or CI logs.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let status = if self.safe { "SAFE" } else { "UNSAFE" };
        let _ = writeln!(out, "# XML Security Audit: {status}\n");
        let _ = writeln!(out, "- Input bytes: {}", self.input_bytes);
        if let Some(enc) = &self.detected_encoding {
            let _ = writeln!(out, "- Detected encoding: `{enc}`");
        }
        let _ = writeln!(
            out,
            "- Blocked by strict parser: {}",
            self.blocked_by_strict_parser
        );
        let _ = writeln!(out, "- Findings: {}\n", self.findings.len());
        if self.findings.is_empty() {
            out.push_str("No security findings detected.\n");
            return out;
        }
        out.push_str("| Severity | Code | Location | Message |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for f in &self.findings {
            let loc = f
                .location
                .as_deref()
                .unwrap_or("-")
                .replace('|', "\\|")
                .replace('\n', " ");
            let msg = f.message.replace('|', "\\|").replace('\n', " ");
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} |",
                f.severity.as_str(),
                f.code.as_str(),
                loc,
                msg
            );
        }
        out
    }
}

/// Audit raw XML (or XSL / SVG / XHTML) bytes for XXE, XInclude, XSLT, and XSW risks
/// using [`XmlSecurityAuditOptions::default`].
pub fn audit_xml_security(bytes: &[u8]) -> XmlSecurityAuditReport {
    audit_xml_security_with_options(bytes, &XmlSecurityAuditOptions::default())
}

/// Audit raw XML bytes using caller-supplied [`XmlSecurityAuditOptions`].
pub fn audit_xml_security_with_options(
    bytes: &[u8],
    options: &XmlSecurityAuditOptions,
) -> XmlSecurityAuditReport {
    let mut findings = Vec::new();
    if bytes.len() > options.max_bytes {
        findings.push(finding(
            SecurityFindingCode::InputSizeLimitExceeded,
            format!(
                "input size ({} bytes) exceeds configured limit ({} bytes)",
                bytes.len(),
                options.max_bytes
            ),
            None,
            None,
        ));
        return XmlSecurityAuditReport {
            safe: false,
            blocked_by_strict_parser: true,
            input_bytes: bytes.len(),
            detected_encoding: None,
            findings,
        };
    }

    let detected_encoding = detect_encoding_label(bytes);
    if is_utf7_payload(bytes, detected_encoding.as_deref()) {
        findings.push(finding(
            SecurityFindingCode::UnsafeXmlEncoding,
            "UTF-7 encoding detected; UTF-7 can bypass naïve XML security filters".into(),
            Some("prolog".into()),
            snippet_prefix_ascii(bytes, 80),
        ));
    }
    if crate::xml_util::is_utf32_bom(bytes) {
        findings.push(finding(
            SecurityFindingCode::UnsafeXmlEncoding,
            "UTF-32 BOM detected; UTF-32 can bypass naïve XML security filters".into(),
            Some("prolog".into()),
            snippet_prefix_ascii(bytes, 80),
        ));
    }

    let decoded = decode_xml_bytes(bytes);
    if let Some(conflict) = bom_encoding_conflict(bytes, &decoded) {
        findings.push(finding(
            SecurityFindingCode::UnsafeXmlEncoding,
            conflict,
            Some("prolog".into()),
            snippet_prefix_ascii(bytes, 80),
        ));
    }
    if let Some(malformed_enc) = declared_utf8_malformed_bytes(bytes) {
        findings.push(finding(
            SecurityFindingCode::UnsafeXmlEncoding,
            malformed_enc,
            Some("prolog".into()),
            snippet_prefix_ascii(bytes, 80),
        ));
    }
    lexical_scan(&decoded, &mut findings);

    let strict_opts = XmlParseOptions::new(options.max_bytes, options.max_nodes)
        .with_doctype_policy(DoctypePolicy::RejectAll);
    let blocked_by_strict_parser = parse_xml_with_options(&decoded, strict_opts).is_err();

    let has_dtd_finding = findings.iter().any(|f| {
        matches!(
            f.code,
            SecurityFindingCode::DoctypeExternalSystem
                | SecurityFindingCode::DoctypeInternalSubset
                | SecurityFindingCode::ExternalEntityDeclaration
                | SecurityFindingCode::ParameterEntityDeclaration
                | SecurityFindingCode::EntityExpansionRisk
        )
    });

    let stripped = strip_external_doctype(&decoded);
    let dom_opts = XmlParseOptions::new(options.max_bytes, options.max_nodes)
        .with_doctype_policy(DoctypePolicy::StripExternal);
    let mut dom_scan_ok = false;
    match parse_xml_with_options(&stripped, dom_opts) {
        Ok(doc) => {
            dom_scan_ok = true;
            dom_scan(&doc, options, &mut findings);
        }
        Err(err) => {
            if !has_dtd_finding {
                findings.push(finding(
                    SecurityFindingCode::MalformedXml,
                    format!("XML failed well-formed parsing: {err}"),
                    None,
                    None,
                ));
            }
        }
    }

    let safe = dom_scan_ok
        && !findings.iter().any(|f| {
            matches!(
                f.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        });
    XmlSecurityAuditReport {
        safe,
        blocked_by_strict_parser,
        input_bytes: bytes.len(),
        detected_encoding,
        findings,
    }
}

pub(super) fn finding(
    code: SecurityFindingCode,
    message: String,
    location: Option<String>,
    snippet: Option<String>,
) -> SecurityFinding {
    SecurityFinding {
        code,
        severity: code.severity(),
        message,
        location,
        snippet,
    }
}

fn bom_encoding_conflict(bytes: &[u8], decoded: &str) -> Option<String> {
    if crate::xml_util::is_utf32_bom(bytes) {
        return None;
    }
    let declared = crate::xml_util::sniff_xml_declared_encoding(decoded.as_bytes())?;
    let decl_lower = declared.trim().to_ascii_lowercase();
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        if !matches!(decl_lower.as_str(), "utf-8" | "utf8") {
            return Some(format!(
                "UTF-8 BOM conflicts with declared XML encoding '{declared}'"
            ));
        }
    } else if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0x3C, 0x00, 0x3F, 0x00]) {
        if !matches!(decl_lower.as_str(), "utf-16" | "utf-16le") {
            return Some(format!(
                "UTF-16LE BOM/signature conflicts with declared XML encoding '{declared}'"
            ));
        }
    } else if (bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0x00, 0x3C, 0x00, 0x3F]))
        && !matches!(decl_lower.as_str(), "utf-16" | "utf-16be")
    {
        return Some(format!(
            "UTF-16BE BOM/signature conflicts with declared XML encoding '{declared}'"
        ));
    }
    None
}

fn declared_utf8_malformed_bytes(bytes: &[u8]) -> Option<String> {
    if crate::xml_util::is_utf32_bom(bytes)
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0x3C, 0x00, 0x3F, 0x00])
        || bytes.starts_with(&[0x00, 0x3C, 0x00, 0x3F])
    {
        return None;
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let declared = crate::xml_util::sniff_xml_declared_encoding(rest)?;
    let lower = declared.trim().to_ascii_lowercase();
    match lower.as_str() {
        "utf-8" | "utf8" if std::str::from_utf8(rest).is_err() => Some(format!(
            "XML declares encoding '{declared}' but contains malformed UTF-8 byte sequences"
        )),
        "us-ascii" if !rest.is_ascii() => Some(format!(
            "XML declares encoding '{declared}' but contains non-ASCII bytes"
        )),
        _ => None,
    }
}

fn detect_encoding_label(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some("UTF-32LE".into());
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Some("UTF-32BE".into());
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some("UTF-8".into());
    }
    if bytes.starts_with(&[0xFF, 0xFE])
        || (bytes.len() >= 4
            && bytes[0] == b'<'
            && bytes[1] == 0
            && (bytes[2].is_ascii_alphabetic() || matches!(bytes[2], b'?' | b'!'))
            && bytes[3] == 0)
    {
        return Some("UTF-16LE".into());
    }
    if bytes.starts_with(&[0xFE, 0xFF])
        || (bytes.len() >= 4
            && bytes[0] == 0
            && bytes[1] == b'<'
            && bytes[2] == 0
            && (bytes[3].is_ascii_alphabetic() || matches!(bytes[3], b'?' | b'!')))
    {
        return Some("UTF-16BE".into());
    }
    if let Some(decl) = crate::xml_util::sniff_xml_declared_encoding(bytes) {
        return Some(decl);
    }
    if bytes
        .windows(3)
        .any(|w| matches!(w, b"\x1b$B" | b"\x1b(B" | b"\x1b$@" | b"\x1b$("))
    {
        return Some("ISO-2022-JP".into());
    }
    if std::str::from_utf8(bytes).is_ok() {
        Some("UTF-8".into())
    } else {
        Some("Shift_JIS".into())
    }
}

fn is_utf7_payload(bytes: &[u8], declared: Option<&str>) -> bool {
    if let Some(enc) = declared
        && enc.eq_ignore_ascii_case("utf-7")
    {
        return true;
    }
    if bytes.starts_with(b"+/v8")
        || bytes.starts_with(b"+/v9")
        || bytes.starts_with(b"+/v+")
        || bytes.starts_with(b"+/v/")
    {
        return true;
    }
    let head = &bytes[..bytes.len().min(4096)];
    let trimmed_start = head
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(head.len());
    let trimmed = &head[trimmed_start..];
    trimmed.starts_with(b"+ADw")
        || trimmed.starts_with(b"+ADx")
        || trimmed.starts_with(b"+ADy")
        || trimmed.starts_with(b"+ADz")
        || head
            .windows(6)
            .any(|w| w.eq_ignore_ascii_case(b"utf-7\"") || w.eq_ignore_ascii_case(b"utf-7'"))
}

fn snippet_prefix_ascii(bytes: &[u8], max_len: usize) -> Option<String> {
    let slice = &bytes[..bytes.len().min(max_len)];
    Some(String::from_utf8_lossy(slice).trim().to_owned())
}

pub(super) fn truncated_snippet(s: &str, max_chars: usize) -> String {
    let compact: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        format!("{compact}…")
    } else {
        compact
    }
}
