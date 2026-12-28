// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, Sans-IO X.509, PKI path validation, CMS SignedData,
//! RFC 3161 timestamp, zero-upload LTV bundle, and Japanese public-document CA trust-anchor
//! foundation shared across `sorane-pdf` and `sorane-xml`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(feature = "verification")]
pub mod certificate;
#[cfg(feature = "verification")]
pub mod cms;
#[cfg(feature = "verification")]
pub mod cms_sign;
pub mod error;
pub mod hash;
pub mod ltv_bundle;
#[cfg(feature = "verification")]
pub mod pki;
#[cfg(feature = "verification")]
pub mod timestamp;
pub mod trust_anchors;
#[cfg(feature = "verification")]
pub mod validation;
pub mod x509;

#[cfg(feature = "verification")]
pub use cms_sign::{
    CmsSignOptions, CmsSigner, DigestAlgorithm, PreparedCmsSignature, SignatureAlgorithm,
    build_timestamp_req_der, prepare_detached_cms, prepare_detached_cms_slices, sign_detached_cms,
    sign_detached_cms_slices,
};
pub use error::TrustError;
pub use hash::{base64_encode, decode_standard_base64, sha256_bytes, sha256_hex};
pub use ltv_bundle::{
    LtvEvidenceBundle, LtvUpgradeRequest, build_ltv_upgrade_request_bytes,
    build_sha256_timestamp_req_der,
};
pub use trust_anchors::{
    PublicTrustAnchor, PublicTrustPreset, all_trust_presets, jp_public_document_anchor_ders,
    jp_public_document_anchors, jp_public_document_intermediate_ders,
    jp_public_document_intermediates, jpki_signing_anchors, moj_commercial_registration_anchors,
};
#[cfg(feature = "verification")]
pub use validation::{SignatureCheck, SignatureValidation, SignerTrust, VerifyOptions};
pub use x509::{MAX_CERT_DER_BYTES, X509CertSummary, parse_x509_base64, parse_x509_der};
