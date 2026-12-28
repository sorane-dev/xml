// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signature verification policy and result types shared across document formats.

use serde::{Deserialize, Serialize};

use crate::{error::TrustError, pki, trust_anchors};

/// Result of one check against the supplied document bytes.
#[non_exhaustive]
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
#[non_exhaustive]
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

impl SignerTrust {
    /// Derive signer trust status from a [`pki::CertificatePathReport`].
    pub fn from_path(report: &pki::CertificatePathReport) -> Self {
        use pki::{CertificatePathStatus, RevocationStatus};
        match (report.status, report.revocation) {
            (CertificatePathStatus::Rejected, _) | (_, RevocationStatus::Revoked) => Self::Rejected,
            _ if report.meets_trust_requirements() => Self::PathValidated,
            _ => Self::Indeterminate,
        }
    }
}

/// Explicit trust configuration shared by document formats.
#[derive(Default, Clone, Copy)]
pub struct SignatureValidation<'a> {
    /// Trust configuration for document signers.
    pub signer: Option<&'a pki::CertificateValidator>,
    /// Separate trust configuration for timestamp authorities.
    pub tsa: Option<&'a pki::TimestampValidator>,
}

/// Options for cryptographic signature and certificate-path verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Evaluation timestamp in UTC Unix seconds (required to build a signer [`pki::CertificateValidator`]).
    pub verification_time_unix_seconds: Option<u64>,
    /// Include the bundled Japanese public-document CA preset (`jp-public-documents`: GPKI / LGPKI).
    pub include_jp_public_preset: bool,
    /// Include the bundled MOJ Commercial Registration CA preset (`jp-moj-crca`).
    pub include_moj_crca_preset: bool,
    /// Include the bundled JPKI My Number Card signing CA preset (`jp-jpki-sign`).
    pub include_jpki_preset: bool,
    /// Additional explicitly trusted CA root certificates (DER bytes).
    pub trust_anchors: Vec<Vec<u8>>,
    /// Additional untrusted intermediate CA certificates (DER bytes).
    pub intermediates: Vec<Vec<u8>>,
    /// Issuer-signed CRLs (DER bytes).
    pub crls: Vec<Vec<u8>>,
    /// OCSP responses (DER bytes).
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Require complete revocation evidence for the validated certificate path.
    pub require_revocation: bool,
    /// Optional separate timestamp authority trust validation configuration.
    pub tsa: Option<pki::CertificateValidationOptions>,
}

impl VerifyOptions {
    /// Verify cryptographic digest and signature integrity only (do not evaluate CA trust paths).
    pub fn integrity_only() -> Self {
        Self::default()
    }

    /// Verify integrity and evaluate certificate paths against the default Japanese public-document CA preset.
    pub fn with_jp_public_presets(verification_time_unix_seconds: u64) -> Self {
        Self {
            verification_time_unix_seconds: Some(verification_time_unix_seconds),
            include_jp_public_preset: true,
            ..Self::default()
        }
    }

    /// Verify integrity and evaluate certificate paths against all bundled Japanese CA presets (GPKI / LGPKI / MOJ CRCA / JPKI).
    pub fn with_all_jp_presets(verification_time_unix_seconds: u64) -> Self {
        Self {
            verification_time_unix_seconds: Some(verification_time_unix_seconds),
            include_jp_public_preset: true,
            include_moj_crca_preset: true,
            include_jpki_preset: true,
            ..Self::default()
        }
    }

    /// Set the certificate-path evaluation timestamp in UTC Unix seconds.
    pub fn with_verification_time(mut self, unix_seconds: u64) -> Self {
        self.verification_time_unix_seconds = Some(unix_seconds);
        self
    }

    /// Toggle the default Japanese public-document CA preset (`jp-public-documents`).
    pub fn with_jp_public_preset(mut self, enabled: bool) -> Self {
        self.include_jp_public_preset = enabled;
        self
    }

    /// Toggle the MOJ Commercial Registration CA preset (`jp-moj-crca`).
    pub fn with_moj_crca_preset(mut self, enabled: bool) -> Self {
        self.include_moj_crca_preset = enabled;
        self
    }

    /// Toggle the JPKI signing CA preset (`jp-jpki-sign`).
    pub fn with_jpki_preset(mut self, enabled: bool) -> Self {
        self.include_jpki_preset = enabled;
        self
    }

    /// Append additional trusted root CA certificates (DER bytes).
    pub fn with_trust_anchors(mut self, anchors: Vec<Vec<u8>>) -> Self {
        self.trust_anchors = anchors;
        self
    }

    /// Append additional untrusted intermediate CA certificates (DER bytes).
    pub fn with_intermediates(mut self, intermediates: Vec<Vec<u8>>) -> Self {
        self.intermediates = intermediates;
        self
    }

    /// Provide issuer-signed CRLs (DER bytes).
    pub fn with_crls(mut self, crls: Vec<Vec<u8>>) -> Self {
        self.crls = crls;
        self
    }

    /// Provide OCSP responses (DER bytes).
    pub fn with_ocsp_responses(mut self, ocsp_responses: Vec<Vec<u8>>) -> Self {
        self.ocsp_responses = ocsp_responses;
        self
    }

    /// Require complete revocation evidence for the validated certificate path.
    pub fn with_require_revocation(mut self, require: bool) -> Self {
        self.require_revocation = require;
        self
    }

    /// Set separate timestamp authority validation options.
    pub fn with_tsa(mut self, tsa: pki::CertificateValidationOptions) -> Self {
        self.tsa = Some(tsa);
        self
    }

    /// Build signer and TSA validators from this configuration.
    pub fn build_validators(
        &self,
    ) -> Result<
        (
            Option<pki::CertificateValidator>,
            Option<pki::TimestampValidator>,
        ),
        TrustError,
    > {
        let mut anchors = Vec::new();
        let mut intermediates = Vec::new();
        if self.include_jp_public_preset {
            anchors.extend(trust_anchors::jp_public_document_anchor_ders());
            intermediates.extend(trust_anchors::jp_public_document_intermediate_ders());
        }
        if self.include_moj_crca_preset {
            anchors.extend(
                trust_anchors::moj_commercial_registration_anchors()
                    .iter()
                    .map(|a| a.der.to_vec()),
            );
        }
        if self.include_jpki_preset {
            anchors.extend(
                trust_anchors::jpki_signing_anchors()
                    .iter()
                    .map(|a| a.der.to_vec()),
            );
        }
        anchors.extend(self.trust_anchors.iter().cloned());
        intermediates.extend(self.intermediates.iter().cloned());

        let has_revocation_config =
            !self.crls.is_empty() || !self.ocsp_responses.is_empty() || self.require_revocation;
        let signer = if !anchors.is_empty()
            && (self.verification_time_unix_seconds.is_some() || has_revocation_config)
        {
            let mut opts = pki::CertificateValidationOptions::new(
                self.verification_time_unix_seconds.unwrap_or(0),
                anchors,
            );
            opts.intermediates = intermediates;
            opts.crls = self.crls.clone();
            opts.ocsp_responses = self.ocsp_responses.clone();
            opts.require_revocation = self.require_revocation;
            Some(pki::CertificateValidator::new(&opts)?)
        } else {
            None
        };

        let tsa = match self.tsa.as_ref() {
            Some(tsa_opts) => Some(pki::TimestampValidator::new(tsa_opts)?),
            None => None,
        };
        Ok((signer, tsa))
    }
}
