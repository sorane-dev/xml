// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema detection and structured inspection for Japanese official XML formats.

pub mod akoma_ntoso;
#[cfg(feature = "jp-gov")]
pub mod boring_xml;
#[cfg(feature = "jp-gov")]
pub mod building_confirmation;
#[cfg(feature = "jp-gov")]
pub mod cals;
pub mod cdisc_define;
pub mod critical_infra;
#[cfg(feature = "jp-gov")]
pub mod deduction_cert;
pub mod digital_archive;
pub mod edinet_xbrl;
pub mod education_xml;
#[cfg(feature = "jp-gov")]
pub mod eegs;
pub mod egov;
#[cfg(feature = "jp-gov")]
pub mod egov_law;
pub mod enterprise_xml;
pub mod estat_sdmx;
#[cfg(feature = "jp-gov")]
pub mod etax;
pub mod etsi_trust;
pub mod eu_eforms;
pub mod fhir;
pub mod generic;
pub mod geo_metadata_ogc;
pub(crate) mod geo_svg;
pub mod gleif_lei;
#[cfg(feature = "jp-gov")]
pub mod gsi_dem;
#[cfg(feature = "jp-gov")]
pub mod gsi_gml;
pub mod ihe_xds;
pub mod iso20022;
#[cfg(feature = "jp-gov")]
pub mod jma;
pub mod jp_archive_diet;
#[cfg(feature = "jp-gov")]
pub mod jp_env_monitoring;
pub mod jp_infra_aviation;
pub mod jp_pint;
#[cfg(feature = "jp-gov")]
pub mod jp_procurement;
#[cfg(feature = "jp-gov")]
pub mod jp_research_welfare_election;
pub mod jp_trade_customs;
#[cfg(feature = "jp-gov")]
pub mod jpo;
pub mod kml_gpx;
pub mod landxml;
#[cfg(feature = "jp-gov")]
pub mod mic_radio;
#[cfg(feature = "jp-gov")]
pub mod moj_map;
#[cfg(feature = "jp-gov")]
pub mod moj_touki;
#[cfg(feature = "jp-gov")]
pub mod myna;
#[cfg(feature = "jp-gov")]
pub mod ndl_dcndl;
#[cfg(feature = "jp-gov")]
pub mod nta_public_api;
#[cfg(feature = "jp-gov")]
pub mod occto;
pub mod oecd_tax;
#[cfg(feature = "jp-gov")]
pub mod plateau;
#[cfg(feature = "jp-gov")]
pub use plateau as plateau_citygml;
#[cfg(feature = "jp-gov")]
pub use plateau::export as plateau_export;
pub mod pmda_ectd;
pub mod pmda_icsr;
#[cfg(feature = "jp-gov")]
pub mod pmda_packins;
#[cfg(feature = "jp-gov")]
pub mod political_funds;
pub mod publishing_xml;
pub mod quake_station;
pub mod security_xml;
#[cfg(feature = "jp-gov")]
pub mod social_insurance;
#[cfg(feature = "jp-gov")]
pub mod st_bridge;
#[cfg(feature = "jp-gov")]
pub mod tax_cert_poa;
pub mod transit_its;
pub mod uncefact_cii;
#[cfg(feature = "jp-gov")]
pub mod vehicle_inspection;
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
#[non_exhaustive]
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
