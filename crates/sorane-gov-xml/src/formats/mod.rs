// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema detection and structured inspection for Japanese official XML formats.

pub mod boring_xml;
pub mod cals;
pub mod deduction_cert;
pub mod edinet_xbrl;
pub mod egov;
pub mod egov_law;
pub mod enterprise_xml;
pub mod etax;
pub mod fhir;
pub mod generic;
pub(crate) mod geo_svg;
pub mod gsi_dem;
pub mod gsi_gml;
pub mod iso20022;
pub mod jma;
pub mod jp_pint;
pub mod jpo;
pub mod kml_gpx;
pub mod landxml;
pub mod moj_map;
pub mod moj_touki;
pub mod myna;
pub mod plateau_citygml;
pub mod pmda_packins;
pub mod publishing_xml;
pub mod security_xml;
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

/// Combined XML parse limits and optional cryptographic signature verification settings.
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// Bounded XML parsing limits and DOCTYPE policy.
    pub parse: crate::xml_util::XmlParseOptions,
    /// Optional cryptographic signature and certificate-path verification settings.
    #[cfg(feature = "signature-verification")]
    pub verify: Option<crate::signature::VerifyOptions>,
}

impl InspectOptions {
    /// Create [`InspectOptions`] from explicit [`crate::xml_util::XmlParseOptions`].
    pub fn with_parse(parse: crate::xml_util::XmlParseOptions) -> Self {
        Self {
            parse,
            #[cfg(feature = "signature-verification")]
            verify: None,
        }
    }

    /// Enable cryptographic signature verification during inspection.
    #[cfg(feature = "signature-verification")]
    pub fn with_verify(mut self, verify: crate::signature::VerifyOptions) -> Self {
        self.verify = Some(verify);
        self
    }
}

/// Inspect raw XML or ZIP bytes using explicit [`crate::xml_util::XmlParseOptions`].
pub fn inspect_with_options(
    bytes: &[u8],
    options: crate::xml_util::XmlParseOptions,
) -> Result<GovDocument, GovXmlError> {
    crate::registry::FormatRegistry::default_builtin().inspect_with_options(bytes, options)
}

/// Inspect raw XML or ZIP bytes with explicit parse limits and optional signature verification.
pub fn inspect_with_inspect_options(
    bytes: &[u8],
    options: &InspectOptions,
) -> Result<GovDocument, GovXmlError> {
    crate::registry::FormatRegistry::default_builtin().inspect_with_inspect_options(bytes, options)
}
