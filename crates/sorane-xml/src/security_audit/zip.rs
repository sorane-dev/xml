// SPDX-License-Identifier: MIT OR Apache-2.0

//! ZIP archive security auditing (Zip Slip, decompression bombs, and nested XML entry checks).

use super::{
    SecurityFinding, SecurityFindingCode, SecuritySeverity, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, audit_xml_security_with_options, finding,
};
use crate::error::GovXmlError;

/// Audit a ZIP package (e.g., e-Gov archive, OOXML `.docx`/`.xlsx`, ODF, nested ZIP)
/// for Zip-Slip, ZIP bombs, and XXE/XSLT/XSW issues inside contained XML-like entries.
pub fn audit_zip_security(bytes: &[u8]) -> XmlSecurityAuditReport {
    audit_zip_security_with_options(bytes, &XmlSecurityAuditOptions::default())
}

/// Audit a ZIP package using caller-supplied [`XmlSecurityAuditOptions`].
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

    let expanded = match archive.expand_nested_zips_all(1) {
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

    for dup_path in expanded.duplicate_paths {
        all_safe = false;
        blocked_by_strict_parser = true;
        findings.push(finding(
            SecurityFindingCode::ZipEntryUnsafePath,
            format!("duplicate ZIP entry path '{dup_path}' detected (entry shadowing risk)"),
            Some(dup_path),
            None,
        ));
    }

    for (path, entry_bytes) in &expanded.entries {
        #[cfg(feature = "pdf")]
        if should_audit_pdf_zip_entry(path, entry_bytes) {
            let sub = super::audit_pdf_security_with_options(entry_bytes, options);
            blocked_by_strict_parser |= sub.blocked_by_strict_parser;
            all_safe &= sub.safe;
            for mut f in sub.findings {
                f.location = Some(match f.location {
                    Some(loc) => format!("{path}: {loc}"),
                    None => path.clone(),
                });
                findings.push(f);
            }
            continue;
        }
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
                || lower.contains("symlink")
                || lower.contains("drive-prefixed")
                || lower.contains("duplicate")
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

#[cfg(feature = "pdf")]
fn should_audit_pdf_zip_entry(path: &str, bytes: &[u8]) -> bool {
    path.to_ascii_lowercase().ends_with(".pdf") || bytes.starts_with(b"%PDF-")
}

fn should_audit_zip_entry(path: &str, bytes: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    const XML_EXTS: &[&str] = &[
        ".xml", ".xsl", ".xslt", ".svg", ".xhtml", ".rels", ".xtx", ".gml", ".kml", ".gpx",
        ".xbrl", ".xsd",
    ];
    XML_EXTS.iter().any(|ext| lower.ends_with(ext))
        || crate::xml_util::looks_like_xml(bytes)
        || crate::xml_util::has_utf7_prefix(bytes)
        || crate::xml_util::is_utf32_bom(bytes)
}
