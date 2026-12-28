// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin v1.x compatibility adapter delegating static PDF security auditing to [`sorane_pdf::audit`]
//! and applying `sorane-xml`'s XML security auditor to extracted `/XFA` and embedded `.xml` payloads.

pub use sorane_pdf::is_pdf_bytes;

use super::{
    SecurityFinding, SecurityFindingCode, SecuritySeverity, XmlSecurityAuditOptions,
    XmlSecurityAuditReport, audit_xml_security_with_options,
};

const MAX_FINDINGS: usize = 128;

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
    let mut pdf_opts = sorane_pdf::PdfAuditOptions::default();
    pdf_opts.max_bytes = options.max_bytes.max(pdf_opts.max_bytes);
    let pdf_report = sorane_pdf::audit_pdf_security_with_options(bytes, &pdf_opts);
    convert_pdf_audit_report(&pdf_report, Some(options))
}

pub(crate) fn convert_pdf_audit_report(
    pdf_report: &sorane_pdf::PdfSecurityAuditReport,
    xml_options: Option<&XmlSecurityAuditOptions>,
) -> XmlSecurityAuditReport {
    let mut findings: Vec<SecurityFinding> = pdf_report
        .findings
        .iter()
        .map(|f| SecurityFinding {
            code: map_finding_code(f.code),
            severity: map_severity(f.severity),
            message: f.message.clone(),
            location: f.location.clone(),
            snippet: f.snippet.clone(),
        })
        .collect();

    if let Some(opts) = xml_options {
        for payload in &pdf_report.xml_payloads {
            let xml_report = audit_xml_security_with_options(&payload.bytes, opts);
            for mut f in xml_report.findings {
                f.location = Some(match f.location {
                    Some(sub) => format!("{} ({sub})", payload.location_prefix),
                    None => payload.location_prefix.clone(),
                });
                if findings.len() < MAX_FINDINGS {
                    findings.push(f);
                }
            }
        }
    }

    let safe = !pdf_report.blocked_by_strict_parser
        && !findings.iter().any(|f| {
            matches!(
                f.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        });
    XmlSecurityAuditReport {
        safe,
        blocked_by_strict_parser: pdf_report.blocked_by_strict_parser,
        input_bytes: pdf_report.input_bytes,
        detected_encoding: Some("PDF".into()),
        findings,
    }
}

fn map_severity(sev: sorane_pdf::PdfAuditSeverity) -> SecuritySeverity {
    match sev {
        sorane_pdf::PdfAuditSeverity::Low => SecuritySeverity::Low,
        sorane_pdf::PdfAuditSeverity::Medium => SecuritySeverity::Medium,
        sorane_pdf::PdfAuditSeverity::High => SecuritySeverity::High,
        sorane_pdf::PdfAuditSeverity::Critical => SecuritySeverity::Critical,
    }
}

fn map_finding_code(code: sorane_pdf::PdfFindingCode) -> SecurityFindingCode {
    match code {
        sorane_pdf::PdfFindingCode::InputSizeLimitExceeded => {
            SecurityFindingCode::InputSizeLimitExceeded
        }
        sorane_pdf::PdfFindingCode::PdfJavaScript => SecurityFindingCode::PdfJavaScript,
        sorane_pdf::PdfFindingCode::PdfActiveAction => SecurityFindingCode::PdfActiveAction,
        sorane_pdf::PdfFindingCode::PdfXfaForm => SecurityFindingCode::PdfXfaForm,
        sorane_pdf::PdfFindingCode::PdfExternalUri => SecurityFindingCode::PdfExternalUri,
        sorane_pdf::PdfFindingCode::PdfEmbeddedFile => SecurityFindingCode::PdfEmbeddedFile,
        sorane_pdf::PdfFindingCode::PdfEncrypted => SecurityFindingCode::PdfEncrypted,
        sorane_pdf::PdfFindingCode::PdfShadowUpdateRisk => SecurityFindingCode::PdfShadowUpdateRisk,
        sorane_pdf::PdfFindingCode::MalformedPdf => SecurityFindingCode::MalformedPdf,
        _ => SecurityFindingCode::MalformedPdf,
    }
}
