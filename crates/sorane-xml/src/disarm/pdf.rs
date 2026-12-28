// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin v1.x compatibility adapter delegating PDF Content Disarm & Reconstruction (CDR)
//! to [`sorane_pdf::disarm`].

use super::{DisarmAction, DisarmActionKind, DisarmOptions, DisarmProfile, DisarmReport};
use crate::{
    error::GovXmlError,
    security_audit::{audit_pdf_security, pdf::convert_pdf_audit_report},
};

/// Output of [`disarm_pdf`] containing sanitized PDF bytes and the cryptographic CDR manifest.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedPdf {
    /// Reconstructed, disarmed PDF bytes.
    pub bytes: Vec<u8>,
    /// Cryptographic CDR manifest summarizing before/after digests and all stripped items.
    pub report: DisarmReport,
}

/// Disarm active content in a PDF document according to `options` and rebuild clean PDF bytes.
pub fn disarm_pdf(bytes: &[u8], options: &DisarmOptions) -> Result<DisarmedPdf, GovXmlError> {
    let pdf_opts = if options.profile == DisarmProfile::Strict {
        sorane_pdf::PdfDisarmOptions::strict()
    } else {
        sorane_pdf::PdfDisarmOptions::standard()
    };
    let disarmed = sorane_pdf::disarm_pdf(bytes, &pdf_opts)?;
    let input_audit = audit_pdf_security(bytes);
    let output_audit = convert_pdf_audit_report(&disarmed.report.output_audit, None);
    let actions = disarmed
        .report
        .actions
        .into_iter()
        .map(|a| DisarmAction {
            kind: match a.kind {
                sorane_pdf::PdfDisarmActionKind::Stripped => DisarmActionKind::Stripped,
                sorane_pdf::PdfDisarmActionKind::Normalized => DisarmActionKind::Normalized,
                _ => DisarmActionKind::Stripped,
            },
            rule_id: a.rule_id,
            location: a.location,
            detail: a.detail,
        })
        .collect();

    let report = DisarmReport {
        profile: options.profile,
        engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        input_bytes: disarmed.report.input_bytes,
        output_bytes: disarmed.report.output_bytes,
        input_sha256: disarmed.report.input_sha256,
        output_sha256: disarmed.report.output_sha256,
        input_audit,
        output_safe: output_audit.safe,
        signature_present: disarmed.report.signature_present,
        signature_invalidated: disarmed.report.signature_invalidated,
        actions,
        stripped_count: disarmed.report.stripped_count,
        rewritten_count: disarmed.report.rewritten_count,
        blocked_entries: Vec::new(),
    };

    Ok(DisarmedPdf {
        bytes: disarmed.bytes,
        report,
    })
}
