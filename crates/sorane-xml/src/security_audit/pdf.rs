// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static security auditing for untrusted PDF documents.
//!
//! Detects embedded JavaScript (`/JavaScript`, `/JS`), automatic/active actions
//! (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`,
//! `/RichMedia`), dynamic `/XFA` forms, external `/URI` links, embedded file attachments,
//! encryption dictionaries, and suspicious post-signature incremental updates (PDF Shadow Attacks).

use lopdf::{Document, LoadOptions, Object};

use super::{
    SecurityFinding, SecurityFindingCode, SecuritySeverity, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, audit_xml_security_with_options,
};

const MAX_PDF_AUDIT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDF_OBJECTS: usize = 65_536;
const MAX_FINDINGS: usize = 128;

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
pub fn audit_pdf_security(bytes: &[u8]) -> XmlSecurityAuditReport {
    audit_pdf_security_with_options(bytes, &XmlSecurityAuditOptions::default())
}

/// Statically audit raw PDF bytes with explicit resource limits.
pub fn audit_pdf_security_with_options(
    bytes: &[u8],
    options: &XmlSecurityAuditOptions,
) -> XmlSecurityAuditReport {
    let max_bytes = options.max_bytes.max(MAX_PDF_AUDIT_BYTES);
    let mut findings: Vec<SecurityFinding> = Vec::new();
    let push_finding = |findings: &mut Vec<SecurityFinding>, finding: SecurityFinding| {
        if findings.len() < MAX_FINDINGS {
            findings.push(finding);
        }
    };

    if bytes.len() > max_bytes {
        push_finding(
            &mut findings,
            SecurityFinding {
                code: SecurityFindingCode::InputSizeLimitExceeded,
                severity: SecurityFindingCode::InputSizeLimitExceeded.severity(),
                message: format!(
                    "PDF size ({} bytes) exceeds audit limit ({max_bytes} bytes).",
                    bytes.len()
                ),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings);
    }

    if !is_pdf_bytes(bytes) {
        push_finding(
            &mut findings,
            SecurityFinding {
                code: SecurityFindingCode::MalformedPdf,
                severity: SecurityFindingCode::MalformedPdf.severity(),
                message: "Input does not carry a valid %PDF- header.".into(),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings);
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
                SecurityFinding {
                    code: SecurityFindingCode::MalformedPdf,
                    severity: SecurityFindingCode::MalformedPdf.severity(),
                    message: format!("PDF structure failed to parse: {err}"),
                    location: None,
                    snippet: None,
                },
            );
            return finalize_report(bytes.len(), true, findings);
        }
    };

    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        push_finding(
            &mut findings,
            SecurityFinding {
                code: SecurityFindingCode::PdfEncrypted,
                severity: SecurityFindingCode::PdfEncrypted.severity(),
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
                        SecurityFinding {
                            code: SecurityFindingCode::PdfJavaScript,
                            severity: SecuritySeverity::Critical,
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
                        SecurityFinding {
                            code: SecurityFindingCode::PdfActiveAction,
                            severity: SecuritySeverity::High,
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
                    SecurityFinding {
                        code: SecurityFindingCode::PdfActiveAction,
                        severity: SecuritySeverity::High,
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
                            SecuritySeverity::Critical
                        } else {
                            SecuritySeverity::Medium
                        };
                        push_finding(
                            &mut findings,
                            SecurityFinding {
                                code: SecurityFindingCode::PdfExternalUri,
                                severity: sev,
                                message: "External /URI action detected in PDF.".into(),
                                location: Some(loc.clone()),
                                snippet: Some(uri.chars().take(120).collect()),
                            },
                        );
                    }
                }
            }

            // XFA dynamic XML forms (and recursive XML audit of XFA payload)
            if dict.has(b"XFA") && !xfa_checked {
                xfa_checked = true;
                push_finding(
                    &mut findings,
                    SecurityFinding {
                        code: SecurityFindingCode::PdfXfaForm,
                        severity: SecuritySeverity::High,
                        message:
                            "Dynamic PDF /XFA form stream detected (expanded XML attack surface)."
                                .into(),
                        location: Some(format!("{loc}:/XFA")),
                        snippet: None,
                    },
                );
                if let Ok(xfa_obj) = dict.get_deref(b"XFA", &doc) {
                    audit_xfa_object(&doc, xfa_obj, options, &mut findings);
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
                    SecuritySeverity::Critical
                } else if lower.ends_with(".xml") {
                    SecuritySeverity::Low
                } else {
                    SecuritySeverity::Medium
                };
                push_finding(
                    &mut findings,
                    SecurityFinding {
                        code: SecurityFindingCode::PdfEmbeddedFile,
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
                // If embedded file is XML, recursively audit it for XXE/XSLT/etc.
                if lower.ends_with(".xml")
                    && let Ok(ef_dict) = dict.get_deref(b"EF", &doc).and_then(Object::as_dict)
                    && let Ok(stream) = ef_dict
                        .get_deref(b"UF", &doc)
                        .or_else(|_| ef_dict.get_deref(b"F", &doc))
                        .and_then(Object::as_stream)
                    && let Ok(xml_bytes) =
                        stream.decompressed_content_with_limit(MAX_PDF_STREAM_BYTES)
                {
                    let xml_report = audit_xml_security_with_options(&xml_bytes, options);
                    for mut f in xml_report.findings {
                        f.location = Some(match f.location {
                            Some(sub) => format!("embedded:{fname} ({sub})"),
                            None => format!("embedded:{fname}"),
                        });
                        push_finding(&mut findings, f);
                    }
                }
            }
        }
    }

    // Shadow Attack check: inspect any incremental bytes appended after a signature ByteRange.
    for sig_end in sig_byte_range_ends {
        if classify_post_signature_bytes(&bytes[sig_end..]) == PostUpdateKind::ContentModified {
            push_finding(
                &mut findings,
                SecurityFinding {
                    code: SecurityFindingCode::PdfShadowUpdateRisk,
                    severity: SecuritySeverity::High,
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

    finalize_report(bytes.len(), false, findings)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostUpdateKind {
    Empty,
    LtvOnly,
    ContentModified,
}

/// Classify raw PDF incremental update bytes appended after a signature's ByteRange end.
///
/// Safe PAdES-LT / PAdES-LTA updates only add `/DSS`, `/VRI`, `/Certs`, `/CRLs`, `/OCSPs`,
/// `/DocTimeStamp`, `/Sig` fields, and cross-reference/trailer structures. Updates touching
/// `/Page`, `/Pages`, `/Contents`, `/Resources`, `/XObject`, `/Font`, `/JavaScript`,
/// `/OpenAction`, `/AA`, `/Launch`, or `/Annots` (non-signature) are flagged as content-modifying.
pub(crate) fn classify_post_signature_bytes(tail: &[u8]) -> PostUpdateKind {
    if tail
        .iter()
        .all(|b| matches!(b, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' '))
    {
        return PostUpdateKind::Empty;
    }
    let text = String::from_utf8_lossy(tail);
    // Active / scriptable actions appended after a signature are always high-risk.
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

    // Legitimate PAdES-LTA / DocTimeStamp updates (e.g. Adobe Acrobat / SECOM e-Timing on Kanpo)
    // re-emit /Catalog, /Page (adding the invisible DocTimeStamp /Annot widget while keeping the
    // existing /Contents reference), /AcroForm, /Info, and /DocTimeStamp (/Contents <hex DER>)
    // without introducing any new page content stream.
    if has_ltv && !has_new_stream {
        return PostUpdateKind::LtvOnly;
    }

    // If an LTV update does contain streams (e.g. /XRef stream or /DSS cert/CRL/OCSP streams),
    // flag if page geometry, page tree nodes, or page content streams are also rewritten.
    // Note that a legitimate PAdES-LT `/DSS` update re-emits `/Catalog` (which carries a mandatory
    // `/Pages N 0 R` reference), and a PAdES-LTA update may also include a `/DocTimeStamp`
    // dictionary with `/Contents <hex>`. Distinguish those from `/Type /Pages`, `/Type /Page`,
    // and page `/Contents` indirect-reference/array entries.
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

/// Returns true when `text` contains a PDF `/Type /<name>` entry (with or without whitespace
/// between `/Type` and `/<name>`), ensuring exact name boundary matching so `/Type /Pages`
/// does not falsely match `/Type /Page` and `/Catalog`'s `/Pages 3 0 R` is not treated as a
/// `/Type /Pages` object definition.
fn contains_pdf_type_name(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"/Type";
    let target = name.as_bytes();
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut cursor = pos + rel + needle.len();
        pos = cursor;
        // `/Type` itself must end at whitespace or a delimiter (not e.g. `/Type1`).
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

/// Returns true when `text` contains a `/Contents` dictionary entry whose value is not a hex
/// string `<...>` (used by `/Sig` and `/DocTimeStamp` dictionaries), e.g. a page `/Contents 4 0 R`
/// reference or `/Contents [...]` array.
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

fn audit_xfa_object(
    doc: &Document,
    obj: &Object,
    options: &XmlSecurityAuditOptions,
    findings: &mut Vec<SecurityFinding>,
) {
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
        if let Ok(raw) = s.decompressed_content_with_limit(2 * 1024 * 1024) {
            let xml_report = audit_xml_security_with_options(&raw, options);
            for mut f in xml_report.findings {
                f.location = Some(match f.location {
                    Some(sub) => format!("pdf:/XFA ({sub})"),
                    None => "pdf:/XFA".into(),
                });
                if findings.len() < MAX_FINDINGS {
                    findings.push(f);
                }
            }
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
    findings: Vec<SecurityFinding>,
) -> XmlSecurityAuditReport {
    let safe = !blocked_by_strict_parser
        && !findings.iter().any(|f| {
            matches!(
                f.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        });
    XmlSecurityAuditReport {
        safe,
        blocked_by_strict_parser,
        input_bytes,
        detected_encoding: Some("PDF".into()),
        findings,
    }
}
