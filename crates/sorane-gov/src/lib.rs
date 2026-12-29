// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Japanese public-sector
//! electronic filing and statutory API crate:
//!
//! - **e-Gov Electronic Filing (API v2)**: Sans-IO OAuth 2.0 PKCE & filing client (`client`),
//!   procedure catalog (`catalog`), `DataRoot` ZIP packager (`package`), dynamic skeleton XML form
//!   IR (`skeleton_form`, `xsd`), submission preflight (`preflight`), claim mapping (`mapping`),
//!   and domain packages (`cals`, `jpo`, `moj`, `pmda`).
//! - **Enveloped XML-DSig Signing**: Pure-Rust Inclusive C14N + RSA-SHA256 signer (`xmldsig_sign`)
//!   built on `bergshamra-xml` / `bergshamra-c14n`.
//! - **NTA e-Tax (`.xtx`) & eLTAX**: Tax return envelope builders, deduction certificate parsers,
//!   and validation (`etax`).
//! - **e-Gov Law API v2**: Sans-IO historical statute search and XML retrieval (`law`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod cals;
pub mod catalog;
pub mod client;
pub mod error;
pub mod etax;
pub mod http;
pub mod jpo;
pub mod law;
pub mod mapping;
pub mod moj;
pub mod package;
pub mod pmda;
pub mod preflight;
pub mod skeleton_form;
pub(crate) mod xml_util;
pub mod xmldsig_sign;
pub mod xsd;
pub mod zip_writer;

pub use cals::{
    CalsDeliveryPackage, CalsDrawingEntry, CalsPhotoEntry, CalsPreflightReport, CalsProjectMeta,
    CalsReportEntry,
};
pub use catalog::{
    ProcedureProfile, builtin_procedure_profiles, find_procedure_profile,
    find_procedure_profile_by_name_or_root, search_procedure_profiles,
};
pub use client::{
    ApplicationStatus, CorrectionNotice, DeliveryItem, EgovApiConfig, EgovAuthConfig,
    EgovFilingClient, ProcedureSummary, SubmissionReceipt, TokenResponse, build_authorize_url,
    exchange_authorization_code, pkce_s256_challenge, refresh_access_token,
};
pub use error::FilingError;
pub use http::{HttpRequest, HttpResponse, SyncHttpTransport, percent_encode_component};
pub use jpo::{JpoFigure, JpoPatentDraft};
pub use law::{EGOV_API, EgovLaw, SearchEgovLawQuery, egov_revision_url, valid_egov_date};
pub use mapping::{
    ClaimMapping, infer_vc_claim, iso_to_wareki, resolve_claim_value, to_full_width,
};
pub use moj::{MojAttachment, MojPreflightReport, MojRegistrationDraft, MojRegistrationKind};
pub use package::{
    AttachmentEntry, BuiltPackage, FormEntry, MAX_FILENAME_WITH_EXT_BYTES, MAX_SUBDIRECTORIES,
    MAX_ZIP_BYTES, PackageManifest, SignatureMode,
};
pub use pmda::{
    EctdLeaf, EctdModule, EctdPreflightReport, EctdSequencePackage, FdApplicationDraft,
};
pub use preflight::{
    DetectedFormat, FilePreflightResult, IssueSeverity, PdfInspection, PreflightIssue,
    PreflightProfile, inspect_submission_file,
};
pub use skeleton_form::{
    CharWidth, DynamicFormSchema, FieldConstraints, FieldMetadataOverride, FieldOption, FieldType,
    FormField, fill_skeleton_xml,
};
pub use xmldsig_sign::{XmlSigner, sign_enveloped_xml_sha256, sign_xml_sha256_with_target};
pub use xsd::{ValidationIssue, extract_xsd_overrides};
pub use zip_writer::{EntryMeta, ZipWriter};
