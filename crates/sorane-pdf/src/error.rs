// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error types returned by `sorane-pdf`.

use std::{error::Error, fmt};

use sorane_trust::TrustError;

/// Errors produced during PDF parsing, inspection, rendering, CDR disarming, or PAdES verification.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfError {
    /// Input or expanded PDF stream exceeded a configured safety limit.
    SizeLimit(String),
    /// PDF structure was invalid, malformed, or the requested page/object did not exist.
    InvalidPdf(String),
    /// A requested PDF feature or operation (such as encrypted PDF CDR) is not supported.
    Unsupported(String),
    /// Certificate or trust validation failed.
    Trust(String),
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeLimit(msg) => write!(f, "size limit exceeded: {msg}"),
            Self::InvalidPdf(msg) => write!(f, "invalid PDF: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported PDF operation: {msg}"),
            Self::Trust(msg) => write!(f, "trust validation error: {msg}"),
        }
    }
}

impl Error for PdfError {}

impl From<TrustError> for PdfError {
    fn from(err: TrustError) -> Self {
        match err {
            TrustError::SizeLimit(msg) => Self::SizeLimit(msg),
            TrustError::CertificateValidation(msg) => Self::Trust(msg),
            TrustError::Unsupported(msg) => Self::Unsupported(msg),
            other => Self::Trust(other.to_string()),
        }
    }
}
