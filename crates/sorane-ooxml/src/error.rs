// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error types returned by `sorane-ooxml`.

use std::{error::Error, fmt};

/// Errors produced while opening, auditing, or inspecting an OOXML (OPC) package.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OoxmlError {
    /// Input is not a valid OPC / OOXML archive or is missing required package metadata.
    InvalidPackage(String),
    /// Input is a password-protected / encrypted OOXML CFB container (`EncryptedPackage`).
    EncryptedPackage(String),
    /// Input or an expanded part exceeded configured safety limits.
    SizeLimit(String),
    /// ZIP archive structure, path validation, CRC32 check, or decompression failed.
    Zip(String),
    /// XML parsing failed or encountered disallowed constructs (such as DTD/ENTITY).
    XmlParse(String),
    /// A requested operation or compression method is not supported.
    Unsupported(String),
}

impl fmt::Display for OoxmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackage(msg) => write!(f, "invalid OOXML package: {msg}"),
            Self::EncryptedPackage(msg) => write!(f, "encrypted OOXML package: {msg}"),
            Self::SizeLimit(msg) => write!(f, "size limit exceeded: {msg}"),
            Self::Zip(msg) => write!(f, "OPC ZIP error: {msg}"),
            Self::XmlParse(msg) => write!(f, "OOXML XML parse error: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported OOXML feature: {msg}"),
        }
    }
}

impl Error for OoxmlError {}
