// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static security and e-filing disclosure auditor for OOXML (`.docx` / `.xlsx` / `.pptx`).
//!
//! Detects high-risk threats (VBA macros, active external relationships / remote templates,
//! DDE / DDEAUTO fields, embedded OLE / ActiveX, XXE / DTD / XInclude inside OPC XML parts,
//! Zip Slip, duplicate shadowed entry paths, ZIP bombs, and encrypted CFB containers) as well
//! as e-filing review diagnostics (track changes, comments, hidden sheets/rows/columns/slides,
//! legacy EMF/WMF/VML metafiles, and extension mismatches).

use serde::{Deserialize, Serialize};

use crate::{
    error::OoxmlError,
    opc::{
        ContentTypes, OoxmlKind, OpcLimits, OpcPackage, decode_xml_strict, is_cfb_container,
        is_cfb_encrypted_ooxml, is_dangerous_xlink_scheme, is_external_or_traversal_uri,
        looks_like_xml_or_utf7, parse_roxml_bounded_with_depth, scan_xml_lexical_risks, sha256_hex,
    },
};

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
const XINCLUDE_2003_NS: &str = "http://www.w3.org/2003/XInclude";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Severity rating of an [`OoxmlFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OoxmlSeverity {
    /// Review disclosure or informational diagnostic (e.g. comments, track changes, external hyperlink).
    Low,
    /// Potential policy or spoofing concern (e.g. hidden Excel sheet, extension mismatch).
    Medium,
    /// High-risk construct or unreadable encrypted/malformed package (blocks safe ingestion).
    High,
    /// Critical active attack vector (VBA macros, active external template/link, DDE, XXE, Zip Slip).
    Critical,
}

impl OoxmlSeverity {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Machine-readable category of an OOXML security or review finding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OoxmlFindingCode {
    /// Password-protected CFB `EncryptedPackage` or encrypted ZIP entry detected.
    EncryptedOoxml,
    /// VBA macro binary (`vbaProject.bin`) or macro-enabled OOXML content type detected.
    VbaMacroPresent,
    /// Active external OPC relationship (e.g. remote template, external data link, external OLE/image,
    /// or dangerous hyperlink URI scheme).
    ExternalActiveRelationship,
    /// Ordinary external hyperlink (`TargetMode="External"` with `http(s):` / `mailto:`).
    ExternalHyperlink,
    /// DDE / DDEAUTO / external field execution construct in Word or Excel.
    DdeField,
    /// Embedded OLE object (`embeddings/*`) or ActiveX control (`activeX/*`).
    EmbeddedOleObject,
    /// XXE / DTD / ENTITY / XInclude / UTF-7 risk inside an OPC XML or `.rels` part.
    XmlSecurityRisk,
    /// Malformed or unparseable XML part inside the OPC archive.
    MalformedXmlPart,
    /// ZIP structural error, path traversal (Zip Slip), duplicate shadowed path, or legacy binary container.
    ZipSecurityRisk,
    /// Entry count, per-entry, or cumulative uncompressed size limit exceeded (ZIP bomb risk).
    SizeLimitExceeded,
    /// Word tracked changes (`<w:ins>`, `<w:del>`, `<w:moveFrom>`, `<w:moveTo>`) detected.
    TrackChangesPresent,
    /// Document comments part detected.
    CommentsPresent,
    /// Excel worksheet marked `state="hidden"` or `state="veryHidden"`.
    HiddenSheetPresent,
    /// Excel worksheet contains hidden rows or columns.
    HiddenRowsOrColumns,
    /// PowerPoint slide marked `show="0"` (hidden).
    HiddenSlidePresent,
    /// Legacy vector metafile (`.emf`, `.wmf`) or VML drawing part detected.
    LegacyMetafilePresent,
    /// Supplied filename extension disagrees with detected OOXML type or macro status.
    ExtensionMismatch,
}

impl OoxmlFindingCode {
    /// Default severity rating for this finding code.
    pub const fn severity(self) -> OoxmlSeverity {
        match self {
            Self::VbaMacroPresent
            | Self::ExternalActiveRelationship
            | Self::DdeField
            | Self::XmlSecurityRisk
            | Self::ZipSecurityRisk => OoxmlSeverity::Critical,
            Self::EncryptedOoxml
            | Self::EmbeddedOleObject
            | Self::MalformedXmlPart
            | Self::SizeLimitExceeded => OoxmlSeverity::High,
            Self::HiddenSheetPresent | Self::ExtensionMismatch => OoxmlSeverity::Medium,
            Self::ExternalHyperlink
            | Self::TrackChangesPresent
            | Self::CommentsPresent
            | Self::HiddenRowsOrColumns
            | Self::HiddenSlidePresent
            | Self::LegacyMetafilePresent => OoxmlSeverity::Low,
        }
    }

    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EncryptedOoxml => "encrypted_ooxml",
            Self::VbaMacroPresent => "vba_macro_present",
            Self::ExternalActiveRelationship => "external_active_relationship",
            Self::ExternalHyperlink => "external_hyperlink",
            Self::DdeField => "dde_field",
            Self::EmbeddedOleObject => "embedded_ole_object",
            Self::XmlSecurityRisk => "xml_security_risk",
            Self::MalformedXmlPart => "malformed_xml_part",
            Self::ZipSecurityRisk => "zip_security_risk",
            Self::SizeLimitExceeded => "size_limit_exceeded",
            Self::TrackChangesPresent => "track_changes_present",
            Self::CommentsPresent => "comments_present",
            Self::HiddenSheetPresent => "hidden_sheet_present",
            Self::HiddenRowsOrColumns => "hidden_rows_or_columns",
            Self::HiddenSlidePresent => "hidden_slide_present",
            Self::LegacyMetafilePresent => "legacy_metafile_present",
            Self::ExtensionMismatch => "extension_mismatch",
        }
    }
}

/// A single security or e-filing review finding emitted by [`audit_ooxml`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlFinding {
    /// Machine-readable finding code.
    pub code: OoxmlFindingCode,
    /// Severity level.
    pub severity: OoxmlSeverity,
    /// OPC part path where the finding was detected (if applicable).
    pub location: Option<String>,
    /// Human-readable description of the finding.
    pub message: String,
}

/// Configuration options for [`audit_ooxml_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlAuditOptions {
    /// Bounded OPC archive and XML node limits.
    pub limits: OpcLimits,
    /// Optional caller-supplied filename (used only for extension-spoofing checks).
    pub filename: Option<String>,
}

/// Security and e-filing disclosure audit report for an OOXML attachment.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlAuditReport {
    /// `true` iff no `Critical` or `High` findings were detected.
    pub safe: bool,
    /// Input byte length.
    pub input_bytes: usize,
    /// Lowercase hex SHA-256 of the input bytes.
    pub input_sha256: String,
    /// Detected OOXML document kind (`None` if package could not be opened).
    pub kind: Option<OoxmlKind>,
    /// Whether the package is password-protected / encrypted.
    pub is_encrypted: bool,
    /// Whether VBA macros or macro-enabled OOXML content types were detected.
    pub has_macros: bool,
    /// Whether active external relationships or unsafe URI schemes were detected.
    pub has_external_active_refs: bool,
    /// Whether DDE / DDEAUTO / external field execution constructs were detected.
    pub has_dde: bool,
    /// Whether embedded OLE or ActiveX parts were detected.
    pub has_ole_or_activex: bool,
    /// Whether Word track changes were detected.
    pub has_track_changes: bool,
    /// Whether comments parts were detected.
    pub has_comments: bool,
    /// Whether hidden sheets, rows, columns, or slides were detected.
    pub has_hidden_content: bool,
    /// Whether legacy EMF/WMF/VML metafiles were detected.
    pub has_legacy_metafiles: bool,
    /// All findings in deterministic order.
    pub findings: Vec<OoxmlFinding>,
}

/// Audit raw OOXML bytes using default [`OoxmlAuditOptions`].
pub fn audit_ooxml(bytes: &[u8]) -> OoxmlAuditReport {
    audit_ooxml_with_options(bytes, &OoxmlAuditOptions::default())
}

/// Audit raw OOXML bytes using caller-supplied [`OoxmlAuditOptions`].
pub fn audit_ooxml_with_options(bytes: &[u8], options: &OoxmlAuditOptions) -> OoxmlAuditReport {
    let input_sha256 = sha256_hex(bytes);
    let mut findings = Vec::new();

    if is_cfb_encrypted_ooxml(bytes) {
        push_finding(
            &mut findings,
            OoxmlFindingCode::EncryptedOoxml,
            Some("container".into()),
            "password-protected OOXML container (EncryptedPackage) detected; remove password before e-filing submission",
        );
        return finalize_report(bytes.len(), input_sha256, None, true, findings);
    }

    if is_cfb_container(bytes) {
        push_finding(
            &mut findings,
            OoxmlFindingCode::ZipSecurityRisk,
            Some("container".into()),
            "legacy binary OLE2/CFB Office format (.doc/.xls/.ppt) detected; OOXML (.docx/.xlsx/.pptx) is required",
        );
        return finalize_report(bytes.len(), input_sha256, None, false, findings);
    }

    let pkg = match OpcPackage::open(bytes, &options.limits) {
        Ok(p) => p,
        Err(err) => {
            let is_encrypted = matches!(err, OoxmlError::EncryptedPackage(_));
            let code = match err {
                OoxmlError::EncryptedPackage(_) => OoxmlFindingCode::EncryptedOoxml,
                OoxmlError::SizeLimit(_) => OoxmlFindingCode::SizeLimitExceeded,
                _ => OoxmlFindingCode::ZipSecurityRisk,
            };
            push_finding(&mut findings, code, Some("archive".into()), err.to_string());
            return finalize_report(bytes.len(), input_sha256, None, is_encrypted, findings);
        }
    };

    for dup in pkg.duplicate_paths() {
        push_finding(
            &mut findings,
            OoxmlFindingCode::ZipSecurityRisk,
            Some(dup.clone()),
            format!("duplicate OPC entry path '{dup}' detected (case-insensitive shadowing risk)"),
        );
    }

    let mut remaining_budget = options.limits.max_total_bytes;

    let content_types = if pkg.has_part("[Content_Types].xml") {
        match pkg.parse_content_types(&mut remaining_budget) {
            Ok(ct) => ct,
            Err(err) => {
                push_part_error(&mut findings, "[Content_Types].xml", err);
                ContentTypes::default()
            }
        }
    } else {
        push_finding(
            &mut findings,
            OoxmlFindingCode::ZipSecurityRisk,
            Some("[Content_Types].xml".into()),
            "missing required OPC [Content_Types].xml part",
        );
        ContentTypes::default()
    };

    if content_types.has_macro_content_type() {
        push_finding(
            &mut findings,
            OoxmlFindingCode::VbaMacroPresent,
            Some("[Content_Types].xml".into()),
            "macro-enabled OOXML or VBA/ActiveX content type declared in [Content_Types].xml",
        );
    }

    let root_rels = match pkg.parse_rels("_rels/.rels", &mut remaining_budget) {
        Ok(rels) => rels,
        Err(err) => {
            push_part_error(&mut findings, "_rels/.rels", err);
            Vec::new()
        }
    };

    let (kind, _) = pkg.classify(&content_types, &root_rels);

    // Reset cumulative budget for the single-pass full part scan so `[Content_Types].xml`
    // and `_rels/.rels` are not double-counted.
    remaining_budget = options.limits.max_total_bytes;

    for path in pkg.part_paths_sorted() {
        let lower = path.to_ascii_lowercase();
        let declared_ct = content_types
            .content_type_for(&path)
            .unwrap_or("")
            .to_ascii_lowercase();

        if lower.ends_with("vbaproject.bin")
            || lower.ends_with("vbadata.xml")
            || lower.starts_with("xl/macrosheets/")
            || declared_ct.contains("vbaproject")
            || declared_ct.contains("macrosheet")
        {
            push_finding(
                &mut findings,
                OoxmlFindingCode::VbaMacroPresent,
                Some(path.clone()),
                format!("VBA or XLM macro part '{path}' detected inside OOXML package"),
            );
        }

        if lower.starts_with("embeddings/")
            || lower.contains("/embeddings/")
            || lower.starts_with("activex/")
            || lower.contains("/activex/")
            || declared_ct.contains("oleobject")
            || declared_ct.contains("activex")
        {
            push_finding(
                &mut findings,
                OoxmlFindingCode::EmbeddedOleObject,
                Some(path.clone()),
                format!("embedded OLE or ActiveX part '{path}' detected"),
            );
        }

        if lower.ends_with(".emf") || lower.ends_with(".wmf") || lower.ends_with(".vml") {
            push_finding(
                &mut findings,
                OoxmlFindingCode::LegacyMetafilePresent,
                Some(path.clone()),
                format!("legacy vector metafile or VML part '{path}' detected"),
            );
        }

        if is_comments_part(&lower) {
            push_finding(
                &mut findings,
                OoxmlFindingCode::CommentsPresent,
                Some(path.clone()),
                format!("document comments part '{path}' present (review disclosure notice)"),
            );
        }

        let is_rels_part = lower.ends_with(".rels") || declared_ct.contains("relationships+xml");
        let is_declared_xml = is_rels_part
            || lower.ends_with(".xml")
            || lower.ends_with(".vml")
            || lower.ends_with(".svg")
            || lower.ends_with(".xsl")
            || lower.ends_with(".xslt")
            || lower.ends_with(".xsd")
            || declared_ct.contains("+xml")
            || declared_ct.contains("/xml")
            || declared_ct.contains("vmldrawing");

        let raw = match pkg.read_part_with_budget(&path, &mut remaining_budget) {
            Ok(b) => b,
            Err(err) => {
                // Report read/CRC/compression/encryption/limit errors on all parts (not just
                // declared XML) so corrupted or concealed payloads cannot bypass auditing.
                push_part_error(&mut findings, &path, err);
                continue;
            }
        };

        if !is_declared_xml && !looks_like_xml_or_utf7(&raw) {
            continue;
        }

        let text = match decode_xml_strict(&raw) {
            Ok(t) => t,
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("UTF-7") || msg.contains("UTF-32") {
                    push_finding(
                        &mut findings,
                        OoxmlFindingCode::XmlSecurityRisk,
                        Some(path.clone()),
                        msg,
                    );
                } else if is_declared_xml {
                    push_finding(
                        &mut findings,
                        OoxmlFindingCode::MalformedXmlPart,
                        Some(path.clone()),
                        msg,
                    );
                }
                continue;
            }
        };

        let lexical_risks = scan_xml_lexical_risks(&text);
        if !lexical_risks.is_empty() {
            for risk in lexical_risks {
                push_finding(
                    &mut findings,
                    OoxmlFindingCode::XmlSecurityRisk,
                    Some(path.clone()),
                    risk.detail,
                );
            }
            continue;
        }

        let doc = match parse_roxml_bounded_with_depth(
            &text,
            options.limits.max_xml_nodes,
            options.limits.max_xml_depth,
        ) {
            Ok(d) => d,
            Err(OoxmlError::SizeLimit(msg)) => {
                push_finding(
                    &mut findings,
                    OoxmlFindingCode::SizeLimitExceeded,
                    Some(path.clone()),
                    msg,
                );
                continue;
            }
            Err(err) => {
                if is_declared_xml {
                    push_finding(
                        &mut findings,
                        OoxmlFindingCode::MalformedXmlPart,
                        Some(path.clone()),
                        err.to_string(),
                    );
                }
                continue;
            }
        };

        audit_xml_dom_security(&doc, &path, &mut findings);

        if is_rels_part {
            audit_rels_doc(&doc, &path, &mut findings);
        } else {
            audit_office_xml_doc(&doc, &path, &lower, &mut findings);
        }
    }

    if let Some(ref filename) = options.filename {
        let has_macros_now = findings
            .iter()
            .any(|f| f.code == OoxmlFindingCode::VbaMacroPresent);
        check_filename_extension(filename, kind, has_macros_now, &mut findings);
    }

    finalize_report(bytes.len(), input_sha256, Some(kind), false, findings)
}

fn audit_xml_dom_security(
    doc: &roxmltree::Document<'_>,
    path: &str,
    findings: &mut Vec<OoxmlFinding>,
) {
    for node in doc.descendants().filter(|n| n.is_element()) {
        let ns = node.tag_name().namespace();
        let local = node.tag_name().name();

        // XInclude elements in 2001 or legacy 2003 namespaces (any prefix or default namespace).
        if matches!(ns, Some(XINCLUDE_NS | XINCLUDE_2003_NS))
            && matches!(local, "include" | "fallback")
        {
            let href = node.attribute("href").unwrap_or("");
            push_finding(
                findings,
                OoxmlFindingCode::XmlSecurityRisk,
                Some(path.to_owned()),
                format!("XInclude element <{local}> detected in OOXML XML part (href='{href}')"),
            );
        }

        for attr in node.attributes() {
            let attr_ns = attr.namespace();
            let attr_name = attr.name();
            let attr_val = attr.value();

            if attr_ns == Some(XML_NS)
                && attr_name == "base"
                && is_external_or_traversal_uri(attr_val)
            {
                push_finding(
                    findings,
                    OoxmlFindingCode::XmlSecurityRisk,
                    Some(path.to_owned()),
                    format!(
                        "external or traversal xml:base='{}' detected in OOXML XML part",
                        truncate_preview(attr_val, 120)
                    ),
                );
            }

            if (attr_ns == Some(XSI_NS)
                || matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation"))
                && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
            {
                let tokens: Vec<&str> = attr_val.split_whitespace().collect();
                let locations: Vec<&str> = if attr_name == "schemaLocation" {
                    // xsi:schemaLocation is pairs of (namespace_uri location_uri).
                    tokens.iter().skip(1).step_by(2).copied().collect()
                } else {
                    tokens
                };
                for loc in locations {
                    if is_external_or_traversal_uri(loc) {
                        push_finding(
                            findings,
                            OoxmlFindingCode::XmlSecurityRisk,
                            Some(path.to_owned()),
                            format!(
                                "external or traversal {attr_name} URI '{}' detected in OOXML XML part",
                                truncate_preview(loc, 120)
                            ),
                        );
                    }
                }
            }
        }

        if let Some(xlink_href) = node.attribute((XLINK_NS, "href")) {
            let actuate_onload = node
                .attribute((XLINK_NS, "actuate"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("onload"));
            let show_embed = node
                .attribute((XLINK_NS, "show"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("embed"));
            if is_dangerous_xlink_scheme(xlink_href)
                || ((actuate_onload || show_embed) && is_external_or_traversal_uri(xlink_href))
            {
                push_finding(
                    findings,
                    OoxmlFindingCode::XmlSecurityRisk,
                    Some(path.to_owned()),
                    format!(
                        "active or dangerous XLink reference (xlink:href='{}') detected in OOXML XML part",
                        truncate_preview(xlink_href, 120)
                    ),
                );
            }
        }
    }
}

const OOXML_HYPERLINK_REL_2006: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink";
const OOXML_HYPERLINK_REL_STRICT: &str =
    "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink";

fn audit_rels_doc(doc: &roxmltree::Document<'_>, path: &str, findings: &mut Vec<OoxmlFinding>) {
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
    {
        let rel_type = node.attribute("Type").unwrap_or("").trim();
        let target = node.attribute("Target").unwrap_or("").trim();
        let is_external = node
            .attribute("TargetMode")
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("External"));
        let rel_type_low = rel_type.to_ascii_lowercase();

        if rel_type_low.ends_with("/oleobject") || rel_type_low.ends_with("/control") {
            push_finding(
                findings,
                OoxmlFindingCode::EmbeddedOleObject,
                Some(path.to_owned()),
                format!("OLE/ActiveX relationship '{rel_type}' targeting '{target}'"),
            );
        }

        if rel_type_low.ends_with("/vbaproject")
            || rel_type_low.ends_with("/xlmacrosheet")
            || rel_type_low.ends_with("/xlintlmacrosheet")
            || rel_type_low.ends_with("/macrosheet")
        {
            push_finding(
                findings,
                OoxmlFindingCode::VbaMacroPresent,
                Some(path.to_owned()),
                format!("VBA/XLM macro relationship targeting '{target}'"),
            );
        }

        if is_external {
            let is_standard_hyperlink = rel_type.eq_ignore_ascii_case(OOXML_HYPERLINK_REL_2006)
                || rel_type.eq_ignore_ascii_case(OOXML_HYPERLINK_REL_STRICT);
            if is_standard_hyperlink && is_safe_hyperlink_uri(target) {
                push_finding(
                    findings,
                    OoxmlFindingCode::ExternalHyperlink,
                    Some(path.to_owned()),
                    format!("external hyperlink to '{target}'"),
                );
            } else {
                push_finding(
                    findings,
                    OoxmlFindingCode::ExternalActiveRelationship,
                    Some(path.to_owned()),
                    format!(
                        "active or unsafe external relationship (type='{rel_type}', target='{target}')"
                    ),
                );
            }
        } else if is_external_scheme_or_escaping_rel_target(path, target) {
            push_finding(
                findings,
                OoxmlFindingCode::ExternalActiveRelationship,
                Some(path.to_owned()),
                format!(
                    "internal relationship uses external URI scheme or escapes package root (type='{rel_type}', target='{target}')"
                ),
            );
        }
    }
}

fn is_external_scheme_or_escaping_rel_target(rels_path: &str, target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.chars().any(char::is_control) {
        return true;
    }
    let slash_norm = trimmed.replace('\\', "/");
    if slash_norm.starts_with("//") {
        return true;
    }
    if let Some((scheme, _)) = slash_norm.split_once(':')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return true;
    }
    // Verify relative target does not escape package root above source directory.
    let base_dir = rels_path
        .trim_start_matches('/')
        .strip_suffix(".rels")
        .unwrap_or(rels_path);
    let source_dir = if let Some(idx) = base_dir.rfind("/_rels/") {
        &base_dir[..idx]
    } else {
        ""
    };
    let mut depth: usize = if slash_norm.starts_with('/') {
        0
    } else {
        source_dir.split('/').filter(|s| !s.is_empty()).count()
    };
    for seg in slash_norm.trim_start_matches('/').split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    false
}

fn audit_office_xml_doc(
    doc: &roxmltree::Document<'_>,
    path: &str,
    lower_path: &str,
    findings: &mut Vec<OoxmlFinding>,
) {
    let root = doc.root_element();
    let root_name = root.tag_name().name();
    let root_ns = root.tag_name().namespace().unwrap_or("");

    // Excel 4.0 XLM macro sheet root (`<macrosheet>`).
    if root_name == "macrosheet" {
        push_finding(
            findings,
            OoxmlFindingCode::VbaMacroPresent,
            Some(path.to_owned()),
            format!("Excel 4.0 XLM macro sheet (<macrosheet>) detected in '{path}'"),
        );
    }

    // PowerPoint hidden slide detection (`<p:sld show="0">`).
    if ((root_name == "sld" && root_ns.contains("presentationml"))
        || (lower_path.starts_with("ppt/slides/slide") && root_name == "sld"))
        && matches!(root.attribute("show"), Some("0" | "false"))
    {
        push_finding(
            findings,
            OoxmlFindingCode::HiddenSlidePresent,
            Some(path.to_owned()),
            "hidden PowerPoint slide (show=\"0\") detected",
        );
    }

    let is_spreadsheet_sheet = matches!(root_name, "worksheet" | "macrosheet" | "chartsheet")
        || lower_path.starts_with("xl/worksheets/")
        || lower_path.starts_with("xl/macrosheets/");
    let is_workbook = root_name == "workbook" || lower_path == "xl/workbook.xml";

    let mut track_change_count: usize = 0;
    let mut hidden_row_count: usize = 0;
    let mut hidden_col_count: usize = 0;
    let mut dde_reported = false;
    // Stack of accumulated `<w:instrText>` buffers for nested complex Word fields (`<w:fldChar>`).
    let mut active_field_instrs: Vec<String> = Vec::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        let name = node.tag_name().name();
        let ns = node.tag_name().namespace().unwrap_or("");

        // Word tracked changes (detected by WordprocessingML namespace regardless of part path).
        if matches!(name, "ins" | "del" | "moveFrom" | "moveTo") && ns.contains("wordprocessingml")
        {
            track_change_count += 1;
        }

        // Complex Word field boundaries (`<w:fldChar w:fldCharType="begin|separate|end"/>`) so
        // DDE/LINK instructions split across multiple `<w:instrText>` runs are reassembled.
        if !dde_reported && name == "fldChar" {
            let fld_type = node
                .attributes()
                .find(|a| a.name() == "fldCharType")
                .map(|a| a.value());
            match fld_type {
                Some("begin") => {
                    if active_field_instrs.len() < 32 {
                        active_field_instrs.push(String::new());
                    }
                }
                Some("separate" | "end") => {
                    if let Some(buf) = active_field_instrs.pop()
                        && is_dangerous_word_field(&buf)
                    {
                        dde_reported = true;
                        push_finding(
                            findings,
                            OoxmlFindingCode::DdeField,
                            Some(path.to_owned()),
                            format!(
                                "dangerous split Word field instruction detected: '{}'",
                                truncate_preview(buf.trim(), 120)
                            ),
                        );
                    }
                }
                _ => {}
            }
        }

        // Word DDE / LINK / INCLUDETEXT / INCLUDEPICTURE field instructions.
        if !dde_reported && name == "instrText" {
            let instr = collect_node_text(node);
            if let Some(buf) = active_field_instrs.last_mut()
                && buf.len() < 4096
            {
                buf.push_str(&instr);
            }
            if is_dangerous_word_field(&instr) {
                dde_reported = true;
                push_finding(
                    findings,
                    OoxmlFindingCode::DdeField,
                    Some(path.to_owned()),
                    format!(
                        "dangerous Word field instruction detected: '{}'",
                        truncate_preview(instr.trim(), 120)
                    ),
                );
            }
        }
        if !dde_reported
            && name == "fldSimple"
            && let Some(instr) = node
                .attributes()
                .find(|a| a.name() == "instr")
                .map(|a| a.value())
            && is_dangerous_word_field(instr)
        {
            dde_reported = true;
            push_finding(
                findings,
                OoxmlFindingCode::DdeField,
                Some(path.to_owned()),
                format!(
                    "dangerous Word fldSimple instruction detected: '{}'",
                    truncate_preview(instr.trim(), 120)
                ),
            );
        }

        // Excel hidden sheets in workbook parts (by root element or path).
        if is_workbook
            && name == "sheet"
            && let Some(state) = node.attribute("state")
            && matches!(state, "hidden" | "veryHidden")
        {
            let sheet_name = node.attribute("name").unwrap_or("(unnamed)");
            push_finding(
                findings,
                OoxmlFindingCode::HiddenSheetPresent,
                Some(path.to_owned()),
                format!("Excel worksheet '{sheet_name}' has state=\"{state}\""),
            );
        }

        // Excel external DDE link elements.
        if !dde_reported && name == "ddeLink" {
            dde_reported = true;
            push_finding(
                findings,
                OoxmlFindingCode::DdeField,
                Some(path.to_owned()),
                "Excel external DDE link (<ddeLink>) detected",
            );
        }

        // Excel worksheet/macrosheet hidden rows/columns and dangerous DDE/network/XLM formulas.
        if is_spreadsheet_sheet {
            if name == "row" && matches!(node.attribute("hidden"), Some("1" | "true")) {
                hidden_row_count += 1;
            }
            if name == "col" && matches!(node.attribute("hidden"), Some("1" | "true")) {
                hidden_col_count += 1;
            }
            if !dde_reported && name == "f" {
                let formula = collect_node_text(node);
                if is_dangerous_excel_formula(&formula) {
                    dde_reported = true;
                    push_finding(
                        findings,
                        OoxmlFindingCode::DdeField,
                        Some(path.to_owned()),
                        format!(
                            "dangerous Excel DDE/external formula detected: '{}'",
                            truncate_preview(formula.trim(), 120)
                        ),
                    );
                }
            }
        }
    }

    if !dde_reported {
        for buf in active_field_instrs {
            if is_dangerous_word_field(&buf) {
                push_finding(
                    findings,
                    OoxmlFindingCode::DdeField,
                    Some(path.to_owned()),
                    format!(
                        "dangerous unclosed Word field instruction detected: '{}'",
                        truncate_preview(buf.trim(), 120)
                    ),
                );
                break;
            }
        }
    }

    if track_change_count > 0 {
        push_finding(
            findings,
            OoxmlFindingCode::TrackChangesPresent,
            Some(path.to_owned()),
            format!(
                "Word tracked changes detected ({track_change_count} revision elements; review disclosure notice)"
            ),
        );
    }
    if hidden_row_count > 0 || hidden_col_count > 0 {
        push_finding(
            findings,
            OoxmlFindingCode::HiddenRowsOrColumns,
            Some(path.to_owned()),
            format!(
                "Excel worksheet contains hidden layout ({hidden_row_count} hidden rows, {hidden_col_count} hidden column ranges)"
            ),
        );
    }
}

fn is_comments_part(lower_path: &str) -> bool {
    lower_path.ends_with(".xml")
        && (lower_path == "word/comments.xml"
            || lower_path.starts_with("word/comments")
            || lower_path.starts_with("xl/comments")
            || lower_path.starts_with("ppt/comments/"))
}

fn is_safe_hyperlink_uri(target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.chars().any(char::is_control) {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    low.starts_with("https://") || low.starts_with("http://") || low.starts_with("mailto:")
}

fn is_dangerous_word_field(instr: &str) -> bool {
    let first_token = instr
        .trim_start()
        .split(|c: char| c.is_ascii_whitespace() || c == '\\' || c == '"')
        .find(|s| !s.is_empty())
        .unwrap_or("");
    matches!(
        first_token.to_ascii_uppercase().as_str(),
        "DDE" | "DDEAUTO" | "LINK" | "INCLUDETEXT" | "INCLUDEPICTURE" | "IMPORT"
    )
}

fn is_dangerous_excel_formula(formula: &str) -> bool {
    let compact: String = formula
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase();
    let stripped = compact.trim_start_matches(['=', '+', '-', '@', '\'', '"']);
    if stripped.contains("webservice(")
        || stripped.contains("filterxml(")
        || stripped.contains("rtd(")
        || stripped.contains("hyperlink(")
        || stripped.contains("register.id(")
        || stripped.contains("call(")
        || stripped.starts_with("dde(")
        || stripped.contains("=dde(")
    {
        return true;
    }
    // External DDE server invocation: `cmd|'...'`, `'cmd'|'...'`, `msexcel|...`, `excel|...`, etc.
    if let Some((server, _)) = stripped.split_once('|') {
        let server_clean = server.trim_matches(['\'', '"', '=', '+', '-', '@']);
        if matches!(
            server_clean,
            "cmd"
                | "powershell"
                | "mshta"
                | "rundll32"
                | "regsvr32"
                | "msexcel"
                | "excel"
                | "wscript"
                | "cscript"
        ) || server_clean.ends_with(".exe")
        {
            return true;
        }
    }
    false
}

fn check_filename_extension(
    filename: &str,
    kind: OoxmlKind,
    has_macros: bool,
    findings: &mut Vec<OoxmlFinding>,
) {
    let ext = filename
        .rsplit('.')
        .next()
        .filter(|e| *e != filename && !e.contains('/') && !e.contains('\\'))
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext.is_empty() {
        return;
    }

    let expected_kind = match ext.as_str() {
        "docx" | "docm" | "dotx" | "dotm" => Some(OoxmlKind::Docx),
        "xlsx" | "xlsm" | "xltx" | "xltm" => Some(OoxmlKind::Xlsx),
        "pptx" | "pptm" | "potx" | "potm" | "ppsx" | "ppsm" => Some(OoxmlKind::Pptx),
        _ => None,
    };

    if let Some(exp) = expected_kind
        && kind != OoxmlKind::UnknownOpc
        && exp != kind
    {
        push_finding(
            findings,
            OoxmlFindingCode::ExtensionMismatch,
            Some(filename.to_owned()),
            format!(
                "filename extension '.{ext}' does not match detected package type '{}'",
                kind.as_str()
            ),
        );
    }

    let claims_macro_free = matches!(
        ext.as_str(),
        "docx" | "dotx" | "xlsx" | "xltx" | "pptx" | "potx" | "ppsx"
    );
    if claims_macro_free && has_macros {
        push_finding(
            findings,
            OoxmlFindingCode::ExtensionMismatch,
            Some(filename.to_owned()),
            format!("macro-free extension '.{ext}' conceals VBA macro content"),
        );
    }
}

fn push_part_error(findings: &mut Vec<OoxmlFinding>, part: &str, err: OoxmlError) {
    let code = match err {
        OoxmlError::SizeLimit(_) => OoxmlFindingCode::SizeLimitExceeded,
        OoxmlError::EncryptedPackage(_) => OoxmlFindingCode::EncryptedOoxml,
        OoxmlError::XmlParse(_) => OoxmlFindingCode::MalformedXmlPart,
        _ => OoxmlFindingCode::ZipSecurityRisk,
    };
    push_finding(findings, code, Some(part.to_owned()), err.to_string());
}

fn push_finding(
    findings: &mut Vec<OoxmlFinding>,
    code: OoxmlFindingCode,
    location: Option<String>,
    message: impl Into<String>,
) {
    findings.push(OoxmlFinding {
        code,
        severity: code.severity(),
        location,
        message: message.into(),
    });
}

fn finalize_report(
    input_bytes: usize,
    input_sha256: String,
    kind: Option<OoxmlKind>,
    is_encrypted: bool,
    findings: Vec<OoxmlFinding>,
) -> OoxmlAuditReport {
    let safe = !is_encrypted
        && !findings
            .iter()
            .any(|f| matches!(f.severity, OoxmlSeverity::Critical | OoxmlSeverity::High));
    let has_macros = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::VbaMacroPresent);
    let has_external_active_refs = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::ExternalActiveRelationship);
    let has_dde = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::DdeField);
    let has_ole_or_activex = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::EmbeddedOleObject);
    let has_track_changes = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::TrackChangesPresent);
    let has_comments = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::CommentsPresent);
    let has_hidden_content = findings.iter().any(|f| {
        matches!(
            f.code,
            OoxmlFindingCode::HiddenSheetPresent
                | OoxmlFindingCode::HiddenRowsOrColumns
                | OoxmlFindingCode::HiddenSlidePresent
        )
    });
    let has_legacy_metafiles = findings
        .iter()
        .any(|f| f.code == OoxmlFindingCode::LegacyMetafilePresent);

    OoxmlAuditReport {
        safe,
        input_bytes,
        input_sha256,
        kind,
        is_encrypted,
        has_macros,
        has_external_active_refs,
        has_dde,
        has_ole_or_activex,
        has_track_changes,
        has_comments,
        has_hidden_content,
        has_legacy_metafiles,
        findings,
    }
}

fn collect_node_text(node: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    for desc in node.descendants() {
        if desc.is_text()
            && let Some(t) = desc.text()
        {
            out.push_str(t);
        }
    }
    out
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}
