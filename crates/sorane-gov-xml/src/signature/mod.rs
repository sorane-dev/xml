// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signature verification results shared by format-specific verification code.

use serde::{Deserialize, Serialize};

pub mod pki;
pub mod xml;

/// Result of one check against the supplied document bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum SignatureCheck {
    /// The calculated and declared values match.
    Match,
    /// The calculated and declared values differ.
    Mismatch,
    /// The declared method or input shape is outside the supported profile.
    Unsupported(String),
    /// The check could not run because necessary inputs were missing or malformed.
    Unavailable(String),
}

/// Trust assessment of the signer, distinct from signature and content integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerTrust {
    /// Certificate chain, validity period, and revocation were not evaluated.
    NotEvaluated,
    /// A path to a supplied trust anchor and any requested revocation checks succeeded.
    PathValidated,
    /// A path was rejected or authenticated evidence indicates revocation.
    Rejected,
    /// A path or requested revocation checks could not be completed.
    Indeterminate,
}
