// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static XXE, XInclude, XSLT, external-reference, encoding, ZIP, and XML Signature Wrapping
//! (XSW) security auditing for untrusted XML documents and ZIP packages.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use serde::{Deserialize, Serialize};

#[cfg(feature = "zip")]
use crate::error::GovXmlError;
use crate::xml_util::{
    DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_XML_NODES, DoctypePolicy, XMLDSIG_NS, XmlParseOptions,
    decode_xml_bytes, parse_xml_with_options, strip_external_doctype,
};

const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const MSXSL_NS: &str = "urn:schemas-microsoft-com:xslt";
const EXSL_COMMON_NS: &str = "http://exslt.org/common";
const XALAN_REDIRECT_NS: &str = "http://xml.apache.org/xalan/redirect";
const SAML2_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAML1_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:1.0:assertion";
const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

const DANGEROUS_XSLT_NS_PREFIXES: &[&str] = &[
    "urn:schemas-microsoft-com:xslt",
    "http://xml.apache.org/xalan/java",
    "http://xml.apache.org/xalan/redirect",
    "http://saxon.sf.net",
    "http://icl.com/saxon",
    "http://php.net/xsl",
    "http://exslt.org/common",
    "http://exslt.org/dynamic",
    "http://exslt.org/functions",
    "http://xmlsoft.org/xslt",
    "http://www.jclark.com/xt",
    "java:",
];

fn is_dangerous_xslt_ns(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    DANGEROUS_XSLT_NS_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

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

/// Machine-readable category of an XML / ZIP security audit finding.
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
            | Self::ZipEntryUnsafePath => SecuritySeverity::Critical,
            Self::DoctypeInternalSubset
            | Self::EntityExpansionRisk
            | Self::XIncludeDirective
            | Self::ExternalStylesheetPi
            | Self::DuplicateIdAttribute
            | Self::SignatureWrappingRisk
            | Self::UnsafeXmlEncoding
            | Self::InputSizeLimitExceeded
            | Self::MalformedXml
            | Self::ZipBombRisk => SecuritySeverity::High,
            Self::ExternalSchemaLocation => SecuritySeverity::Medium,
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
            Self::XsltExternalDocument => "xslt_external_document",
            Self::XsltScriptExtension => "xslt_script_extension",
            Self::DuplicateIdAttribute => "duplicate_id_attribute",
            Self::SignatureWrappingRisk => "signature_wrapping_risk",
            Self::UnsafeXmlEncoding => "unsafe_xml_encoding",
            Self::InputSizeLimitExceeded => "input_size_limit_exceeded",
            Self::MalformedXml => "malformed_xml",
            Self::ZipEntryUnsafePath => "zip_entry_unsafe_path",
            Self::ZipBombRisk => "zip_bomb_risk",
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

    let decoded = decode_xml_bytes(bytes);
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

/// Audit a ZIP package (e.g., e-Gov archive, OOXML `.docx`/`.xlsx`, ODF, nested ZIP)
/// for Zip-Slip, ZIP bombs, and XXE/XSLT/XSW issues inside contained XML-like entries.
#[cfg(feature = "zip")]
pub fn audit_zip_security(bytes: &[u8]) -> XmlSecurityAuditReport {
    audit_zip_security_with_options(bytes, &XmlSecurityAuditOptions::default())
}

/// Audit a ZIP package using caller-supplied [`XmlSecurityAuditOptions`].
#[cfg(feature = "zip")]
pub fn audit_zip_security_with_options(
    bytes: &[u8],
    options: &XmlSecurityAuditOptions,
) -> XmlSecurityAuditReport {
    let mut findings = Vec::new();
    let mut blocked_by_strict_parser = false;
    let mut all_safe = true;

    let archive = match crate::zip::ZipArchive::open(bytes) {
        Ok(a) => a,
        Err(err) => {
            push_zip_error(&mut findings, err);
            return XmlSecurityAuditReport {
                safe: false,
                blocked_by_strict_parser: true,
                input_bytes: bytes.len(),
                detected_encoding: Some("zip".into()),
                findings,
            };
        }
    };

    let expanded = match archive.expand_nested_zips(1) {
        Ok(items) => items,
        Err(err) => {
            push_zip_error(&mut findings, err);
            return XmlSecurityAuditReport {
                safe: false,
                blocked_by_strict_parser: true,
                input_bytes: bytes.len(),
                detected_encoding: Some("zip".into()),
                findings,
            };
        }
    };

    for (path, entry_bytes) in &expanded {
        if !should_audit_zip_entry(path, entry_bytes) {
            continue;
        }
        let sub = audit_xml_security_with_options(entry_bytes, options);
        blocked_by_strict_parser |= sub.blocked_by_strict_parser;
        all_safe &= sub.safe;
        for mut f in sub.findings {
            f.location = Some(match f.location {
                Some(loc) => format!("{path}: {loc}"),
                None => path.clone(),
            });
            findings.push(f);
        }
    }

    let safe = all_safe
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
        detected_encoding: Some("zip".into()),
        findings,
    }
}

#[cfg(feature = "zip")]
fn push_zip_error(findings: &mut Vec<SecurityFinding>, err: GovXmlError) {
    match err {
        GovXmlError::SizeLimit(msg) => findings.push(finding(
            SecurityFindingCode::ZipBombRisk,
            msg,
            Some("archive".into()),
            None,
        )),
        GovXmlError::Zip(msg) => {
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("traversal")
                || lower.contains("unsafe")
                || lower.contains("absolute")
                || lower.contains("..")
            {
                SecurityFindingCode::ZipEntryUnsafePath
            } else {
                SecurityFindingCode::ZipBombRisk
            };
            findings.push(finding(code, msg, Some("archive".into()), None));
        }
        other => findings.push(finding(
            SecurityFindingCode::MalformedXml,
            other.to_string(),
            Some("archive".into()),
            None,
        )),
    }
}

#[cfg(feature = "zip")]
fn should_audit_zip_entry(path: &str, bytes: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    const XML_EXTS: &[&str] = &[
        ".xml", ".xsl", ".xslt", ".svg", ".xhtml", ".rels", ".xtx", ".gml", ".kml", ".gpx",
        ".xbrl", ".xsd",
    ];
    XML_EXTS.iter().any(|ext| lower.ends_with(ext)) || crate::xml_util::looks_like_xml(bytes)
}

fn finding(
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

fn detect_encoding_label(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some("UTF-8".into());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0x3C, 0x00, 0x3F, 0x00]) {
        return Some("UTF-16LE".into());
    }
    if bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0x00, 0x3C, 0x00, 0x3F]) {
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
    head[trimmed_start..].starts_with(b"+ADw-")
        || head
            .windows(6)
            .any(|w| w.eq_ignore_ascii_case(b"utf-7\"") || w.eq_ignore_ascii_case(b"utf-7'"))
}

fn snippet_prefix_ascii(bytes: &[u8], max_len: usize) -> Option<String> {
    let slice = &bytes[..bytes.len().min(max_len)];
    Some(String::from_utf8_lossy(slice).trim().to_owned())
}

fn truncated_snippet(s: &str, max_chars: usize) -> String {
    let compact: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        format!("{compact}…")
    } else {
        compact
    }
}

fn lexical_scan(xml: &str, findings: &mut Vec<SecurityFinding>) {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut entity_count = 0usize;
    let mut entity_refs_other = false;
    let mut line = 1usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            let end = find_bytes(bytes, i + 9, b"]]>").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<?xml-stylesheet") {
            let end = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            let pi = &xml[i..end];
            if let Some(href) = extract_attr_value(pi, "href")
                && is_external_or_traversal_uri(&href)
            {
                findings.push(finding(
                    SecurityFindingCode::ExternalStylesheetPi,
                    format!("xml-stylesheet PI references external or traversal URI '{href}'"),
                    Some(format!("line {line}")),
                    Some(truncated_snippet(pi, 160)),
                ));
            }
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!doctype") {
            let decl_start = i;
            let decl_line = line;
            let (end, has_internal_subset) = scan_doctype(bytes, i);
            let decl = &xml[decl_start..end];
            let has_external = has_keyword_outside_quotes(decl, "SYSTEM")
                || has_keyword_outside_quotes(decl, "PUBLIC");
            if has_external {
                findings.push(finding(
                    SecurityFindingCode::DoctypeExternalSystem,
                    "DOCTYPE declaration references an external SYSTEM or PUBLIC DTD".into(),
                    Some(format!("line {decl_line}")),
                    Some(truncated_snippet(decl, 180)),
                ));
            }
            if has_internal_subset {
                findings.push(finding(
                    SecurityFindingCode::DoctypeInternalSubset,
                    "DOCTYPE declaration contains an internal DTD subset [...]".into(),
                    Some(format!("line {decl_line}")),
                    Some(truncated_snippet(decl, 180)),
                ));
                // Also scan entity declarations inside the internal subset.
                scan_entities_in_slice(
                    &xml[decl_start..end],
                    decl_line,
                    &mut entity_count,
                    &mut entity_refs_other,
                    findings,
                );
            }
            line += bytes[decl_start..end]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!entity") {
            let end = scan_markup_decl_end(bytes, i + 8);
            let decl = &xml[i..end];
            record_entity_decl(
                decl,
                line,
                &mut entity_count,
                &mut entity_refs_other,
                findings,
            );
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        i += 1;
    }

    if (entity_count >= 2 && entity_refs_other) || entity_count >= 4 {
        findings.push(finding(
            SecurityFindingCode::EntityExpansionRisk,
            format!(
                "detected {entity_count} entity declarations with potential nested expansion (Billion Laughs / blowup DoS risk)"
            ),
            Some("dtd".into()),
            None,
        ));
    }
}

fn scan_entities_in_slice(
    slice: &str,
    base_line: usize,
    entity_count: &mut usize,
    entity_refs_other: &mut bool,
    findings: &mut Vec<SecurityFinding>,
) {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    let mut line = base_line;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            let end = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!entity") {
            let end = scan_markup_decl_end(bytes, i + 8);
            record_entity_decl(
                &slice[i..end],
                line,
                entity_count,
                entity_refs_other,
                findings,
            );
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        i += 1;
    }
}

fn record_entity_decl(
    decl: &str,
    line: usize,
    entity_count: &mut usize,
    entity_refs_other: &mut bool,
    findings: &mut Vec<SecurityFinding>,
) {
    *entity_count += 1;
    let after_kw = decl.get(8..).unwrap_or("").trim_start();
    let is_param = after_kw.starts_with('%')
        && after_kw
            .as_bytes()
            .get(1)
            .is_some_and(u8::is_ascii_whitespace);
    if is_param {
        findings.push(finding(
            SecurityFindingCode::ParameterEntityDeclaration,
            "parameter entity declaration (<!ENTITY % ...>) is a blind/OOB XXE vector".into(),
            Some(format!("line {line}")),
            Some(truncated_snippet(decl, 160)),
        ));
    }
    if has_keyword_outside_quotes(decl, "SYSTEM") || has_keyword_outside_quotes(decl, "PUBLIC") {
        findings.push(finding(
            SecurityFindingCode::ExternalEntityDeclaration,
            "external entity declaration references an external SYSTEM or PUBLIC resource".into(),
            Some(format!("line {line}")),
            Some(truncated_snippet(decl, 160)),
        ));
    }
    if quoted_values_reference_named_entity(decl) {
        *entity_refs_other = true;
    }
}

fn quoted_values_reference_named_entity(decl: &str) -> bool {
    let bytes = decl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let val = &decl[start..i];
            if contains_non_predefined_entity_ref(val) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_non_predefined_entity_ref(s: &str) -> bool {
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        let after = &rest[pos + 1..];
        let Some(semi) = after.find(';') else {
            break;
        };
        let name = &after[..semi];
        if !name.is_empty()
            && !name.starts_with('#')
            && !matches!(name, "amp" | "lt" | "gt" | "quot" | "apos")
        {
            return true;
        }
        rest = &after[semi + 1..];
    }
    // Parameter entity references inside entity values (e.g., %pe;)
    let mut rest = s;
    while let Some(pos) = rest.find('%') {
        let after = &rest[pos + 1..];
        if let Some(semi) = after.find(';')
            && semi > 0
            && after[..semi]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return true;
        }
        rest = after;
    }
    false
}

fn dom_scan(
    doc: &roxmltree::Document<'_>,
    options: &XmlSecurityAuditOptions,
    findings: &mut Vec<SecurityFinding>,
) {
    let root = doc.root_element();
    let is_xslt = root.tag_name().namespace() == Some(XSLT_NS)
        || matches!(root.tag_name().name(), "stylesheet" | "transform")
            && root.namespaces().any(|ns| ns.uri() == XSLT_NS);
    let mut has_signature = false;
    let mut saml_assertions = 0usize;
    let mut issued_bodies = 0usize;
    let is_issued_doc = root.tag_name().namespace().is_none() && root.has_tag_name("DOC");

    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut reported_dup_ids: BTreeSet<String> = BTreeSet::new();
    let mut reported_ext_ns: BTreeSet<String> = BTreeSet::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name();
        let ns = tag.namespace();
        let local = tag.name();

        if local == "Signature" && (ns == Some(XMLDSIG_NS) || ns.is_none()) {
            has_signature = true;
        }
        if matches!(ns, Some(SAML2_ASSERTION_NS | SAML1_ASSERTION_NS)) && local == "Assertion" {
            saml_assertions += 1;
        }
        if is_issued_doc
            && node.parent_element().map(|p| p.id()) == Some(root.id())
            && local == "BODY"
        {
            issued_bodies += 1;
        }

        // XInclude directive check.
        if (ns == Some(XINCLUDE_NS) && local == "include")
            || (local == "include" && ns.is_none() && has_xi_prefix_in_scope(node))
        {
            let href = node.attribute("href").unwrap_or("");
            findings.push(finding(
                SecurityFindingCode::XIncludeDirective,
                format!("XInclude directive detected (href='{href}')"),
                Some(format!("<{local}>")),
                None,
            ));
        }

        // Duplicate ID attribute check (ID, Id, id, xml:id, wsu:Id).
        for attr in node.attributes() {
            let attr_name = attr.name();
            let attr_ns = attr.namespace();
            if matches!(attr_name, "ID" | "Id" | "id")
                && (attr_ns.is_none()
                    || attr_ns == Some("http://www.w3.org/XML/1998/namespace")
                    || attr_ns == Some(WSU_NS))
                && !attr.value().is_empty()
            {
                let count = ids.entry(attr.value().to_owned()).or_insert(0);
                *count += 1;
                if *count == 2 && reported_dup_ids.insert(attr.value().to_owned()) {
                    findings.push(finding(
                        SecurityFindingCode::DuplicateIdAttribute,
                        format!(
                            "duplicate ID attribute value '{}' across multiple elements",
                            attr.value()
                        ),
                        Some(format!("<{local}>")),
                        None,
                    ));
                }
            }

            // External xsi:schemaLocation / xsi:noNamespaceSchemaLocation.
            if options.check_external_schema_location
                && (attr_ns == Some(XSI_NS)
                    || attr_name == "schemaLocation"
                    || attr_name == "noNamespaceSchemaLocation")
                && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
            {
                for token in attr.value().split_whitespace() {
                    if is_external_schema_uri(token) {
                        findings.push(finding(
                            SecurityFindingCode::ExternalSchemaLocation,
                            format!("external schema location URI '{token}'"),
                            Some(format!("<{local} {attr_name}>")),
                            None,
                        ));
                    }
                }
            }
        }

        // XSLT-specific dangerous constructs.
        if is_xslt {
            if ns == Some(XSLT_NS)
                && matches!(local, "include" | "import")
                && let Some(href) = node.attribute("href")
                && is_external_or_traversal_uri(href)
            {
                findings.push(finding(
                    SecurityFindingCode::XsltExternalDocument,
                    format!("XSLT <xsl:{local}> references external or traversal URI '{href}'"),
                    Some(format!("<xsl:{local}>")),
                    None,
                ));
            }

            if ns == Some(MSXSL_NS) && local == "script" {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    "XSLT contains <msxsl:script> embedded code extension".into(),
                    Some("<msxsl:script>".into()),
                    None,
                ));
            }
            if (ns == Some(EXSL_COMMON_NS) && local == "document")
                || (ns == Some(XALAN_REDIRECT_NS) && local == "write")
                || (ns == Some(XSLT_NS) && matches!(local, "result-document" | "evaluate"))
            {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    format!("XSLT contains dangerous extension or I/O element <{local}>"),
                    Some(format!("<{local}>")),
                    None,
                ));
            }
            if let Some(uri) = ns
                && is_dangerous_xslt_ns(uri)
                && reported_ext_ns.insert(uri.to_owned())
            {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    format!("XSLT invokes dangerous extension namespace '{uri}'"),
                    Some(format!("<{local}>")),
                    None,
                ));
            }
            for declared_ns in node.namespaces() {
                let uri = declared_ns.uri();
                if is_dangerous_xslt_ns(uri) && reported_ext_ns.insert(uri.to_owned()) {
                    findings.push(finding(
                        SecurityFindingCode::XsltScriptExtension,
                        format!("XSLT declares dangerous extension namespace '{uri}'"),
                        Some(format!("xmlns:{}", declared_ns.name().unwrap_or(""))),
                        None,
                    ));
                }
            }

            // Inspect all attributes (including AVTs `{...}` on literal result elements).
            for attr in node.attributes() {
                let check_val = if ns == Some(XSLT_NS)
                    && matches!(attr.name(), "select" | "test" | "match" | "use")
                {
                    true
                } else {
                    attr.value().contains('{')
                };
                if check_val && let Some(uri) = find_external_document_call(attr.value()) {
                    findings.push(finding(
                        SecurityFindingCode::XsltExternalDocument,
                        format!(
                            "XSLT external resource function call references unsafe URI or dynamic target '{uri}'"
                        ),
                        Some(format!("<{local} @{}>", attr.name())),
                        Some(truncated_snippet(attr.value(), 160)),
                    ));
                }
            }
        }
    }

    // XML Signature Wrapping (XSW) risk indicators.
    if has_signature {
        if !reported_dup_ids.is_empty() {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                "XMLDSig <Signature> coexists with duplicate ID attributes (XSW risk)".into(),
                Some("Signature".into()),
                None,
            ));
        }
        if saml_assertions > 1 {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                format!(
                    "XMLDSig <Signature> coexists with {saml_assertions} SAML <Assertion> elements (XSW risk)"
                ),
                Some("Assertion".into()),
                None,
            ));
        }
        if issued_bodies > 1 {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                format!(
                    "XMLDSig <Signature> coexists with {issued_bodies} <BODY> elements inside <DOC> (XSW risk)"
                ),
                Some("BODY".into()),
                None,
            ));
        }
    }
}

fn has_xi_prefix_in_scope(node: roxmltree::Node<'_, '_>) -> bool {
    node.namespaces().any(|ns| {
        ns.name() == Some("xi")
            && ns
                .uri()
                .eq_ignore_ascii_case("http://www.w3.org/2001/XInclude")
    })
}

fn find_external_document_call(expr: &str) -> Option<String> {
    const FUNCS: &[&str] = &["document", "doc", "unparsed-text", "collection"];
    let lower = expr.to_ascii_lowercase();
    for &func in FUNCS {
        let mut rest = expr;
        let mut lower_rest = lower.as_str();
        while let Some(pos) = lower_rest.find(func) {
            let prev_ok = pos == 0
                || !matches!(
                    lower_rest.as_bytes()[pos - 1],
                    b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b':'
                );
            let after = &rest[pos + func.len()..];
            let trimmed = after.trim_start();
            if prev_ok && let Some(inner) = trimmed.strip_prefix('(') {
                let arg = inner.trim_start();
                if let Some(q @ ('\'' | '"')) = arg.chars().next() {
                    let val_start = &arg[1..];
                    if let Some(end_q) = val_start.find(q) {
                        let uri = &val_start[..end_q];
                        if is_external_or_traversal_uri(uri) {
                            return Some(uri.to_owned());
                        }
                    } else {
                        return Some(format!("{func}(...)"));
                    }
                } else if !arg.starts_with(')') {
                    // Dynamic/non-literal argument (e.g. variable or concat(...)).
                    return Some(truncated_snippet(arg, 60));
                }
            }
            rest = after;
            lower_rest = &lower_rest[pos + func.len()..];
        }
    }
    None
}

fn is_external_or_traversal_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("ftp://")
        || lower.starts_with("jar:")
        || lower.starts_with("gopher:")
        || lower.starts_with("php:")
        || lower.starts_with("expect:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_external_schema_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("ftp://")
        || lower.starts_with("jar:")
        || lower.starts_with("gopher:")
        || lower.starts_with("php:")
        || lower.starts_with("expect:")
        || lower.starts_with("//")
}

fn extract_attr_value(tag_or_pi: &str, name: &str) -> Option<String> {
    let bytes = tag_or_pi.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let key = &tag_or_pi[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&q @ (b'"' | b'\'')) = bytes.get(i) else {
            continue;
        };
        i += 1;
        let vstart = i;
        while i < bytes.len() && bytes[i] != q {
            i += 1;
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(tag_or_pi[vstart..i].to_owned());
        }
        if i < bytes.len() {
            i += 1;
        }
    }
    None
}

fn scan_doctype(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut i = start + 9;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut has_subset = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            i = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            i = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => {
                bracket_depth += 1;
                has_subset = true;
            }
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if bracket_depth == 0 => return (i + 1, has_subset),
            _ => {}
        }
        i += 1;
    }
    (bytes.len(), has_subset)
}

fn scan_markup_decl_end(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn has_keyword_outside_quotes(decl: &str, keyword: &str) -> bool {
    let bytes = decl.as_bytes();
    let kw = keyword.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            _ if bracket_depth == 0
                && i + kw.len() <= bytes.len()
                && bytes[i..i + kw.len()].eq_ignore_ascii_case(kw) =>
            {
                let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let next = i + kw.len();
                let next_ok = next == bytes.len()
                    || bytes[next].is_ascii_whitespace()
                    || matches!(bytes[next], b'>' | b'[');
                if prev_ok && next_ok {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_bytes(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}
