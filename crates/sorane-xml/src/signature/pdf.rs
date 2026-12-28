// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin v1.x compatibility adapter delegating PAdES signature verification to [`sorane_pdf::pades`].

pub use sorane_pdf::pades::{
    MAX_PDF_SIGNATURE_INPUT_BYTES, PdfCoverage, PdfLtvInfo, PdfRevisionPostUpdate,
    PdfSignatureVerification,
};

use super::SignatureValidation;
use crate::GovXmlError;

/// Check signatures reachable through AcroForm fields, page widget annotations,
/// and catalog `/Perms`, using original PDF bytes.
pub fn verify_pdf_signatures(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
) -> Result<Vec<PdfSignatureVerification>, GovXmlError> {
    Ok(sorane_pdf::verify_pdf_signatures(bytes, policy)?)
}
