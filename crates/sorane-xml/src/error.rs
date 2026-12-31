// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error types returned by `sorane-xml`.

use std::{error::Error, fmt};

/// Errors produced during XML decoding, archive extraction, schema inspection, or XSLT rendering.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovXmlError {
    /// Input or expanded payload exceeded a configured safety limit.
    SizeLimit(String),
    /// Text decoding failed or encountered an unsupported encoding.
    Encoding(String),
    /// XML parsing failed or rejected a disallowed construct (such as internal DTD entities).
    XmlParse(String),
    /// ZIP archive parsing, path validation, or decompression failed.
    Zip(String),
    /// XSLT compilation, XPath evaluation, or transformation failed.
    Xslt(String),
    /// A custom XML view definition was invalid or did not match the document.
    InvalidDefinition(String),
    /// A requested feature or format operation is not supported.
    Unsupported(String),
    /// Invalid inputs or policy settings for certificate validation.
    CertificateValidation(String),
}

impl fmt::Display for GovXmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeLimit(msg) => write!(f, "size limit exceeded: {msg}"),
            Self::Encoding(msg) => write!(f, "encoding error: {msg}"),
            Self::XmlParse(msg) => write!(f, "XML parse error: {msg}"),
            Self::Zip(msg) => write!(f, "ZIP error: {msg}"),
            Self::Xslt(msg) => write!(f, "XSLT error: {msg}"),
            Self::InvalidDefinition(msg) => write!(f, "invalid XML view definition: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Self::CertificateValidation(msg) => {
                write!(f, "certificate validation input error: {msg}")
            }
        }
    }
}

impl Error for GovXmlError {}

impl From<sorane_trust::TrustError> for GovXmlError {
    fn from(err: sorane_trust::TrustError) -> Self {
        match err {
            sorane_trust::TrustError::SizeLimit(msg) => Self::SizeLimit(msg),
            sorane_trust::TrustError::CertificateValidation(msg) => {
                Self::CertificateValidation(msg)
            }
            sorane_trust::TrustError::Unsupported(msg) => Self::Unsupported(msg),
            other => Self::CertificateValidation(other.to_string()),
        }
    }
}

#[cfg(feature = "pdf")]
impl From<sorane_pdf::PdfError> for GovXmlError {
    fn from(err: sorane_pdf::PdfError) -> Self {
        match err {
            sorane_pdf::PdfError::SizeLimit(msg) => Self::SizeLimit(msg),
            sorane_pdf::PdfError::InvalidPdf(msg) => Self::InvalidDefinition(msg),
            sorane_pdf::PdfError::Unsupported(msg) => Self::Unsupported(msg),
            sorane_pdf::PdfError::Trust(msg) => Self::CertificateValidation(msg),
            other => Self::InvalidDefinition(other.to_string()),
        }
    }
}

#[cfg(feature = "ooxml")]
impl From<sorane_ooxml::OoxmlError> for GovXmlError {
    fn from(err: sorane_ooxml::OoxmlError) -> Self {
        match err {
            sorane_ooxml::OoxmlError::SizeLimit(msg) => Self::SizeLimit(msg),
            sorane_ooxml::OoxmlError::Zip(msg) => Self::Zip(msg),
            sorane_ooxml::OoxmlError::XmlParse(msg) => Self::XmlParse(msg),
            sorane_ooxml::OoxmlError::EncryptedPackage(msg)
            | sorane_ooxml::OoxmlError::Unsupported(msg) => Self::Unsupported(msg),
            sorane_ooxml::OoxmlError::InvalidPackage(msg) => Self::InvalidDefinition(msg),
            other => Self::InvalidDefinition(other.to_string()),
        }
    }
}
