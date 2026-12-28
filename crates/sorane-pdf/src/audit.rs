// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static security auditing for untrusted PDF documents.
//!
//! Detects embedded JavaScript (`/JavaScript`, `/JS`), automatic/active actions
//! (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`,
//! `/RichMedia`), dynamic `/XFA` forms, external `/URI` links, embedded file attachments,
//! encryption dictionaries, and suspicious post-signature incremental updates (PDF Shadow Attacks).

use lopdf::{Document, LoadOptions, Object};
use serde::{Deserialize, Serialize};

const MAX_PDF_AUDIT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDF_OBJECTS: usize = 65_536;
const MAX_FINDINGS: usize = 128;

/// Severity rating of a [`PdfSecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfAuditSeverity {
    /// Informational or minor hardening issue.
    Low,
    /// Potential attack surface or bypass risk that should be reviewed.
    Medium,
    /// High-risk construct such as active actions, XFA, or Shadow Attack updates.
    High,
    /// Critical attack vector such as embedded JavaScript or executable attachments.
    Critical,
}

/// Machine-readable category of a PDF security audit finding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfFindingCode {
    /// Input exceeded configured byte size budget.
    InputSizeLimitExceeded,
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

impl PdfFindingCode {
    /// Default severity associated with this finding code.
    pub const fn severity(self) -> PdfAuditSeverity {
        match self {
            Self::PdfJavaScript => PdfAuditSeverity::Critical,
            Self::InputSizeLimitExceeded
            | Self::PdfActiveAction
            | Self::PdfXfaForm
            | Self::PdfShadowUpdateRisk
            | Self::MalformedPdf => PdfAuditSeverity::High,
            Self::PdfExternalUri | Self::PdfEmbeddedFile | Self::PdfEncrypted => {
                PdfAuditSeverity::Medium
            }
        }
    }
}

/// One finding emitted by [`audit_pdf_security`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfSecurityFinding {
    /// Machine-readable finding code.
    pub code: PdfFindingCode,
    /// Severity level for this finding instance.
    pub severity: PdfAuditSeverity,
    /// Human-readable description.
    pub message: String,
    /// Optional PDF object or byte offset location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional short snippet (for example, URI or embedded filename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// Resource limits controlling [`audit_pdf_security_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfAuditOptions {
    /// Maximum input PDF size accepted in bytes.
    pub max_bytes: usize,
}

impl Default for PdfAuditOptions {
    fn default() -> Self {
        Self {
            max_bytes: MAX_PDF_AUDIT_BYTES,
        }
    }
}

/// Source kind of an extracted embedded XML payload discovered during PDF auditing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfXmlPayloadKind {
    /// Dynamic `/XFA` form XML stream.
    Xfa,
    /// Embedded `.xml` file attachment (`/EF`).
    EmbeddedFile,
}

/// Decompressed XML payload extracted from `/XFA` or an embedded `.xml` file so downstream
/// XML security auditors can inspect it without coupling `sorane-pdf` to an XML parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfXmlPayload {
    /// Whether the payload originated from `/XFA` or an embedded file attachment.
    pub kind: PdfXmlPayloadKind,
    /// Display label prefix for downstream finding locations (e.g. `"pdf:/XFA"` or `"embedded:invoice.xml"`).
    pub location_prefix: String,
    /// Raw decompressed XML bytes.
    pub bytes: Vec<u8>,
}

/// Structured result of [`audit_pdf_security`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfSecurityAuditReport {
    /// `true` when parsing succeeded and no `High`/`Critical` PDF findings were emitted.
    pub safe: bool,
    /// `true` when strict structural parsing or size limits blocked inspection.
    pub blocked_by_strict_parser: bool,
    /// Total input size in bytes.
    pub input_bytes: usize,
    /// PDF security findings.
    pub findings: Vec<PdfSecurityFinding>,
    /// Extracted `/XFA` and embedded `.xml` payloads available for downstream XML security auditing.
    #[serde(skip)]
    pub xml_payloads: Vec<PdfXmlPayload>,
}

/// Return `true` when raw bytes start with a PDF header (`%PDF-` within the first 1024 bytes,
/// before any XML `<` tag).
pub fn is_pdf_bytes(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(1024)];
    for i in 0..window.len() {
        if window[i] == b'<' {
            return false;
        }
        if window[i..].starts_with(b"%PDF-") {
            return true;
        }
    }
    false
}

/// Statically audit raw PDF bytes for active content, JavaScript, XFA, external actions,
/// embedded files, encryption, and post-signature Shadow Attack updates.
pub fn audit_pdf_security(bytes: &[u8]) -> PdfSecurityAuditReport {
    audit_pdf_security_with_options(bytes, &PdfAuditOptions::default())
}

/// Statically audit raw PDF bytes with explicit resource limits.
pub fn audit_pdf_security_with_options(
    bytes: &[u8],
    options: &PdfAuditOptions,
) -> PdfSecurityAuditReport {
    let max_bytes = options.max_bytes.max(MAX_PDF_AUDIT_BYTES);
    let mut findings: Vec<PdfSecurityFinding> = Vec::new();
    let mut xml_payloads: Vec<PdfXmlPayload> = Vec::new();
    let push_finding = |findings: &mut Vec<PdfSecurityFinding>, finding: PdfSecurityFinding| {
        if findings.len() < MAX_FINDINGS {
            findings.push(finding);
        }
    };

    if bytes.len() > max_bytes {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::InputSizeLimitExceeded,
                severity: PdfFindingCode::InputSizeLimitExceeded.severity(),
                message: format!(
                    "PDF size ({} bytes) exceeds audit limit ({max_bytes} bytes).",
                    bytes.len()
                ),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings, xml_payloads);
    }

    if !is_pdf_bytes(bytes) {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::MalformedPdf,
                severity: PdfFindingCode::MalformedPdf.severity(),
                message: "Input does not carry a valid %PDF- header.".into(),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings, xml_payloads);
    }

    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                max_decompressed_size: Some(MAX_PDF_STREAM_BYTES),
                ..LoadOptions::default()
            },
        )
    };
    let doc = match load(true).or_else(|_| load(false)) {
        Ok(d) => d,
        Err(err) => {
            push_finding(
                &mut findings,
                PdfSecurityFinding {
                    code: PdfFindingCode::MalformedPdf,
                    severity: PdfFindingCode::MalformedPdf.severity(),
                    message: format!("PDF structure failed to parse: {err}"),
                    location: None,
                    snippet: None,
                },
            );
            return finalize_report(bytes.len(), true, findings, xml_payloads);
        }
    };

    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::PdfEncrypted,
                severity: PdfFindingCode::PdfEncrypted.severity(),
                message: "PDF contains an /Encrypt dictionary.".into(),
                location: Some("trailer:/Encrypt".into()),
                snippet: None,
            },
        );
    }

    let mut js_hits = 0usize;
    let mut uri_hits = 0usize;
    let mut xfa_checked = false;
    let mut sig_byte_range_ends: Vec<usize> = Vec::new();
    let mut nested_dicts: Vec<&lopdf::Dictionary> = Vec::new();

    for (&obj_id, obj) in doc.objects.iter().take(MAX_PDF_OBJECTS) {
        let loc = format!("obj {} {} R", obj_id.0, obj_id.1);
        nested_dicts.clear();
        collect_nested_dicts(obj, 0, &mut nested_dicts);
        for &dict in &nested_dicts {
            // Track ByteRange ends for Shadow Attack check
            if let Ok(br) = dict
                .get_deref(b"ByteRange", &doc)
                .and_then(Object::as_array)
                && br.len() == 4
                && let (Ok(off2), Ok(len2)) = (br[2].as_i64(), br[3].as_i64())
                && off2 >= 0
                && len2 > 0
                && let Some(end) = (off2 as usize).checked_add(len2 as usize)
                && end < bytes.len()
            {
                sig_byte_range_ends.push(end);
            }

            // JavaScript / JS actions
            if dict.has(b"JavaScript")
                || dict.has(b"JS")
                || dict
                    .get(b"S")
                    .and_then(Object::as_name)
                    .is_ok_and(|n| n == b"JavaScript")
            {
                js_hits += 1;
                if js_hits <= 8 {
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfJavaScript,
                            severity: PdfAuditSeverity::Critical,
                            message: "Embedded PDF JavaScript (/JavaScript or /JS) detected."
                                .into(),
                            location: Some(loc.clone()),
                            snippet: None,
                        },
                    );
                }
            }

            // Active / automatic actions
            for &(key, label) in &[
                (b"OpenAction".as_slice(), "/OpenAction"),
                (b"AA".as_slice(), "/AA (Additional Actions)"),
                (b"RichMedia".as_slice(), "/RichMedia"),
                (b"Launch".as_slice(), "/Launch"),
                (b"SubmitForm".as_slice(), "/SubmitForm"),
                (b"ImportData".as_slice(), "/ImportData"),
            ] {
                if dict.has(key) {
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfActiveAction,
                            severity: PdfAuditSeverity::High,
                            message: format!("Active PDF trigger/action {label} detected."),
                            location: Some(format!("{loc}:{label}")),
                            snippet: None,
                        },
                    );
                }
            }
            if let Ok(action_type) = dict.get(b"S").and_then(Object::as_name)
                && matches!(
                    action_type,
                    b"Launch" | b"SubmitForm" | b"ImportData" | b"GoToR" | b"GoToE" | b"Rendition"
                )
            {
                let name = String::from_utf8_lossy(action_type);
                push_finding(
                    &mut findings,
                    PdfSecurityFinding {
                        code: PdfFindingCode::PdfActiveAction,
                        severity: PdfAuditSeverity::High,
                        message: format!("Active PDF action subtype /{name} detected."),
                        location: Some(format!("{loc}:/{name}")),
                        snippet: None,
                    },
                );
            }

            // External /URI links
            if let Ok(uri_obj) = dict.get(b"URI")
                && let Ok(uri_bytes) = uri_obj.as_str()
            {
                let uri = String::from_utf8_lossy(uri_bytes);
                let lower = uri.trim().to_ascii_lowercase();
                if lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("file:")
                    || lower.starts_with("javascript:")
                    || lower.starts_with("\\\\")
                {
                    uri_hits += 1;
                    if uri_hits <= 8 {
                        let sev = if lower.starts_with("javascript:") || lower.starts_with("file:")
                        {
                            PdfAuditSeverity::Critical
                        } else {
                            PdfAuditSeverity::Medium
                        };
                        push_finding(
                            &mut findings,
                            PdfSecurityFinding {
                                code: PdfFindingCode::PdfExternalUri,
                                severity: sev,
                                message: "External /URI action detected in PDF.".into(),
                                location: Some(loc.clone()),
                                snippet: Some(uri.chars().take(120).collect()),
                            },
                        );
                    }
                }
            }

            // XFA dynamic XML forms
            if dict.has(b"XFA") && !xfa_checked {
                xfa_checked = true;
                push_finding(
                    &mut findings,
                    PdfSecurityFinding {
                        code: PdfFindingCode::PdfXfaForm,
                        severity: PdfAuditSeverity::High,
                        message:
                            "Dynamic PDF /XFA form stream detected (expanded XML attack surface)."
                                .into(),
                        location: Some(format!("{loc}:/XFA")),
                        snippet: None,
                    },
                );
                if let Ok(xfa_obj) = dict.get_deref(b"XFA", &doc) {
                    collect_xfa_payloads(&doc, xfa_obj, &mut xml_payloads);
                }
            }

            // Embedded files (/EF or /Filespec)
            if dict.has(b"EF")
                && let Ok(name_obj) = dict.get(b"UF").or_else(|_| dict.get(b"F"))
            {
                let fname = lopdf::decode_text_string(name_obj).unwrap_or_else(|_| {
                    String::from_utf8_lossy(name_obj.as_str().unwrap_or_default()).into_owned()
                });
                let lower = fname.to_ascii_lowercase();
                let dangerous_ext = [
                    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".mjs", ".hta", ".scr",
                    ".sh", ".jar", ".msi", ".com", ".pif",
                ]
                .iter()
                .any(|ext| lower.ends_with(ext));
                let sev = if dangerous_ext {
                    PdfAuditSeverity::Critical
                } else if lower.ends_with(".xml") {
                    PdfAuditSeverity::Low
                } else {
                    PdfAuditSeverity::Medium
                };
                push_finding(
                    &mut findings,
                    PdfSecurityFinding {
                        code: PdfFindingCode::PdfEmbeddedFile,
                        severity: sev,
                        message: if dangerous_ext {
                            format!(
                                "Dangerous executable/script embedded file '{fname}' detected in PDF."
                            )
                        } else {
                            format!("Embedded file '{fname}' detected in PDF.")
                        },
                        location: Some(format!("{loc}:/EF")),
                        snippet: Some(fname.chars().take(120).collect()),
                    },
                );
                if lower.ends_with(".xml")
                    && xml_payloads.len() < 32
                    && let Ok(ef_dict) = dict.get_deref(b"EF", &doc).and_then(Object::as_dict)
                    && let Ok(stream) = ef_dict
                        .get_deref(b"UF", &doc)
                        .or_else(|_| ef_dict.get_deref(b"F", &doc))
                        .and_then(Object::as_stream)
                    && let Ok(xml_bytes) =
                        stream.decompressed_content_with_limit(MAX_PDF_STREAM_BYTES)
                {
                    xml_payloads.push(PdfXmlPayload {
                        kind: PdfXmlPayloadKind::EmbeddedFile,
                        location_prefix: format!("embedded:{fname}"),
                        bytes: xml_bytes,
                    });
                }
            }
        }
    }

    // Shadow Attack check: inspect any incremental bytes appended after a signature ByteRange.
    for sig_end in sig_byte_range_ends {
        if classify_post_signature_bytes(&bytes[sig_end..]) == PostUpdateKind::ContentModified {
            push_finding(
                &mut findings,
                PdfSecurityFinding {
                    code: PdfFindingCode::PdfShadowUpdateRisk,
                    severity: PdfAuditSeverity::High,
                    message: format!(
                        "Incremental PDF update appended after signed byte offset {sig_end} modifies document content or actions (potential PDF Shadow Attack)."
                    ),
                    location: Some(format!("offset:{sig_end}..{}", bytes.len())),
                    snippet: None,
                },
            );
            break;
        }
    }

    finalize_report(bytes.len(), false, findings, xml_payloads)
}

/// Classification of raw incremental PDF bytes appended after a signature's ByteRange end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostUpdateKind {
    /// Only whitespace or zero padding follows the signature.
    Empty,
    /// Trailing bytes appear to contain only LTV/DSS, DocTimeStamp, or signature structures.
    LtvOnly,
    /// Trailing bytes touch page content, geometry, resources, actions, or other non-LTV objects.
    ContentModified,
}

/// Classify raw PDF incremental update bytes appended after a signature's ByteRange end.
///
/// Safe PAdES-LT / PAdES-LTA updates only add `/DSS`, `/VRI`, `/Certs`, `/CRLs`, `/OCSPs`,
/// `/DocTimeStamp`, `/Sig` fields, and cross-reference/trailer structures. Updates touching
/// `/Page`, `/Pages`, `/Contents`, `/Resources`, `/XObject`, `/Font`, `/JavaScript`,
/// `/OpenAction`, `/AA`, `/Launch`, or `/Annots` (non-signature) are flagged as content-modifying.
pub fn classify_post_signature_bytes(tail: &[u8]) -> PostUpdateKind {
    if tail
        .iter()
        .all(|b| matches!(b, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' '))
    {
        return PostUpdateKind::Empty;
    }
    let text = String::from_utf8_lossy(tail);
    let active_tokens = [
        "/JavaScript",
        "/JS",
        "/OpenAction",
        "/AA",
        "/Launch",
        "/URI",
        "/XFA",
        "/RichMedia",
        "/SubmitForm",
    ];
    if active_tokens.iter().any(|tok| text.contains(tok)) {
        return PostUpdateKind::ContentModified;
    }

    let ltv_tokens = [
        "/DSS",
        "/VRI",
        "/Certs",
        "/CRLs",
        "/OCSPs",
        "/DocTimeStamp",
        "/ETSI.RFC3161",
        "/ETSI.CAdES.detached",
        "/adbe.pkcs7.detached",
    ];
    let has_ltv = ltv_tokens.iter().any(|tok| text.contains(tok));
    let has_new_stream =
        text.contains("stream\n") || text.contains("stream\r\n") || text.contains("stream\r");

    if has_ltv && !has_new_stream {
        return PostUpdateKind::LtvOnly;
    }

    let content_tokens = [
        "/Kids",
        "/MediaBox",
        "/CropBox",
        "/Resources",
        "/XObject",
        "/Font",
    ];
    if content_tokens.iter().any(|tok| text.contains(tok))
        || contains_pdf_type_name(&text, "Pages")
        || contains_pdf_type_name(&text, "Page")
        || contains_non_hex_contents_entry(&text)
    {
        return PostUpdateKind::ContentModified;
    }

    if has_ltv || text.contains("/ByteRange") || text.contains("/Sig") || text.contains("startxref")
    {
        PostUpdateKind::LtvOnly
    } else {
        PostUpdateKind::ContentModified
    }
}

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn contains_pdf_type_name(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"/Type";
    let target = name.as_bytes();
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut cursor = pos + rel + needle.len();
        pos = cursor;
        if let Some(&b) = bytes.get(cursor)
            && !is_pdf_whitespace(b)
            && !is_pdf_delimiter(b)
        {
            continue;
        }
        while let Some(&b) = bytes.get(cursor)
            && is_pdf_whitespace(b)
        {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'/') {
            continue;
        }
        cursor += 1;
        if bytes.get(cursor..cursor + target.len()) != Some(target) {
            continue;
        }
        let after = cursor + target.len();
        if bytes
            .get(after)
            .is_none_or(|&b| is_pdf_whitespace(b) || is_pdf_delimiter(b))
        {
            return true;
        }
    }
    false
}

fn contains_non_hex_contents_entry(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"/Contents";
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut cursor = pos + rel + needle.len();
        pos = cursor;
        if let Some(&b) = bytes.get(cursor)
            && !is_pdf_whitespace(b)
            && !is_pdf_delimiter(b)
        {
            continue;
        }
        while let Some(&b) = bytes.get(cursor)
            && is_pdf_whitespace(b)
        {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'<') {
            return true;
        }
    }
    false
}

fn collect_xfa_payloads(doc: &Document, obj: &Object, out: &mut Vec<PdfXmlPayload>) {
    let mut streams = Vec::new();
    match obj {
        Object::Stream(s) => streams.push(s),
        Object::Array(arr) => {
            for item in arr {
                let resolved = match item {
                    Object::Reference(id) => doc.get_object(*id).ok(),
                    other => Some(other),
                };
                if let Some(Object::Stream(s)) = resolved {
                    streams.push(s);
                }
            }
        }
        _ => {}
    }
    for s in streams.into_iter().take(16) {
        if out.len() >= 32 {
            break;
        }
        if let Ok(raw) = s.decompressed_content_with_limit(2 * 1024 * 1024) {
            out.push(PdfXmlPayload {
                kind: PdfXmlPayloadKind::Xfa,
                location_prefix: "pdf:/XFA".into(),
                bytes: raw,
            });
        }
    }
}

fn collect_nested_dicts<'a>(obj: &'a Object, depth: usize, out: &mut Vec<&'a lopdf::Dictionary>) {
    if depth > 16 || out.len() >= 256 {
        return;
    }
    match obj {
        Object::Dictionary(d) => {
            out.push(d);
            for (_, val) in d.iter() {
                collect_nested_dicts(val, depth + 1, out);
            }
        }
        Object::Stream(s) => {
            out.push(&s.dict);
            for (_, val) in s.dict.iter() {
                collect_nested_dicts(val, depth + 1, out);
            }
        }
        Object::Array(arr) => {
            for item in arr.iter().take(256) {
                collect_nested_dicts(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn finalize_report(
    input_bytes: usize,
    blocked_by_strict_parser: bool,
    findings: Vec<PdfSecurityFinding>,
    xml_payloads: Vec<PdfXmlPayload>,
) -> PdfSecurityAuditReport {
    let safe = !blocked_by_strict_parser
        && !findings.iter().any(|f| {
            matches!(
                f.severity,
                PdfAuditSeverity::Critical | PdfAuditSeverity::High
            )
        });
    PdfSecurityAuditReport {
        safe,
        blocked_by_strict_parser,
        input_bytes,
        findings,
        xml_payloads,
    }
}
