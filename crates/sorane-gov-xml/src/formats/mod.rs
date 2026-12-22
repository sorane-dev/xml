// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema detection and structured inspection for Japanese official XML formats.

pub mod cals;
pub mod deduction_cert;
pub mod edinet_xbrl;
pub mod egov;
pub mod egov_law;
pub mod etax;
pub mod fhir;
pub mod generic;
pub mod iso20022;
pub mod jma;
pub mod jp_pint;
pub mod jpo;
pub mod moj_map;
pub mod moj_touki;
pub mod myna;
pub mod xml_view;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument},
};

/// Detect the official document kind from raw XML or ZIP bytes without full parsing.
pub fn detect_kind(bytes: &[u8]) -> Option<DocKind> {
    crate::registry::FormatRegistry::default_builtin().detect_kind(bytes)
}

/// Inspect raw XML or ZIP bytes and produce a unified [`GovDocument`].
pub fn inspect(bytes: &[u8]) -> Result<GovDocument, GovXmlError> {
    crate::registry::FormatRegistry::default_builtin().inspect(bytes)
}
