// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error types returned by `sorane-trust`.

use std::{error::Error, fmt};

/// Errors produced during trust configuration, LTV bundle decoding, or certificate validation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// Input or decoded evidence payload exceeded a configured safety limit.
    SizeLimit(String),
    /// Invalid inputs, encodings, or policy settings for certificate or LTV validation.
    CertificateValidation(String),
    /// A requested cryptographic or trust operation is not supported.
    Unsupported(String),
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeLimit(msg) => write!(f, "size limit exceeded: {msg}"),
            Self::CertificateValidation(msg) => {
                write!(f, "certificate validation input error: {msg}")
            }
            Self::Unsupported(msg) => write!(f, "unsupported trust operation: {msg}"),
        }
    }
}

impl Error for TrustError {}
