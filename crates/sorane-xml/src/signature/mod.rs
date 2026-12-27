// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signature verification results shared by format-specific verification code.

use serde::{Deserialize, Serialize};

pub mod certificate;
mod cms;
#[cfg(feature = "zip")]
pub mod egov;
#[cfg(feature = "pdf-signature-verification")]
pub mod pdf;
pub mod pki;
pub mod timestamp;
pub mod xml;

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

/// Explicit trust configuration shared by document formats.
#[derive(Default, Clone, Copy)]
pub struct SignatureValidation<'a> {
    /// Trust configuration for document signers.
    pub signer: Option<&'a pki::CertificateValidator>,
    /// Separate trust configuration for timestamp authorities.
    pub tsa: Option<&'a pki::TimestampValidator>,
}

impl SignerTrust {
    pub(super) fn from_path(report: &pki::CertificatePathReport) -> Self {
        use pki::{CertificatePathStatus, RevocationStatus};
        match (report.status, report.revocation) {
            (CertificatePathStatus::Rejected, _) | (_, RevocationStatus::Revoked) => Self::Rejected,
            _ if report.meets_trust_requirements() => Self::PathValidated,
            _ => Self::Indeterminate,
        }
    }
}

/// Options for cryptographic signature and certificate-path verification during [`crate::inspect_with_inspect_options`].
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
        crate::GovXmlError,
    > {
        let mut anchors = Vec::new();
        let mut intermediates = Vec::new();
        if self.include_jp_public_preset {
            anchors.extend(crate::trust_anchors::jp_public_document_anchor_ders());
            intermediates.extend(crate::trust_anchors::jp_public_document_intermediate_ders());
        }
        if self.include_moj_crca_preset {
            anchors.extend(
                crate::trust_anchors::moj_commercial_registration_anchors()
                    .iter()
                    .map(|a| a.der.to_vec()),
            );
        }
        if self.include_jpki_preset {
            anchors.extend(
                crate::trust_anchors::jpki_signing_anchors()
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

fn check_status_name(check: &SignatureCheck) -> &'static str {
    match check {
        SignatureCheck::Match => "match",
        SignatureCheck::Mismatch => "mismatch",
        SignatureCheck::Unsupported(_) => "unsupported",
        SignatureCheck::Unavailable(_) => "unavailable",
    }
}

fn check_reason(check: &SignatureCheck) -> Option<String> {
    match check {
        SignatureCheck::Unsupported(r) | SignatureCheck::Unavailable(r) => Some(r.clone()),
        _ => None,
    }
}

fn signer_trust_name(trust: SignerTrust) -> &'static str {
    match trust {
        SignerTrust::NotEvaluated => "not_evaluated",
        SignerTrust::PathValidated => "path_validated",
        SignerTrust::Rejected => "rejected",
        SignerTrust::Indeterminate => "indeterminate",
    }
}

fn path_status_name(status: pki::CertificatePathStatus) -> &'static str {
    match status {
        pki::CertificatePathStatus::Validated => "validated",
        pki::CertificatePathStatus::Rejected => "rejected",
        pki::CertificatePathStatus::Indeterminate => "indeterminate",
    }
}

fn revocation_status_name(status: pki::RevocationStatus) -> &'static str {
    match status {
        pki::RevocationStatus::NotChecked => "not_checked",
        pki::RevocationStatus::Good => "good",
        pki::RevocationStatus::Revoked => "revoked",
        pki::RevocationStatus::Unknown => "unknown",
    }
}

fn match_preset_for_chain(
    chain: &[pki::CertificatePathEntry],
) -> Option<(&'static str, &'static str)> {
    let anchor = chain.last()?;
    for preset in crate::trust_anchors::all_trust_presets() {
        if preset
            .anchors
            .iter()
            .any(|a| a.sha256.eq_ignore_ascii_case(&anchor.sha256))
        {
            return Some((preset.id, preset.label));
        }
    }
    None
}

fn verification_to_summary(
    v: &xml::XmlSignatureVerification,
) -> crate::ir::SignatureVerificationSummary {
    let (
        matched_preset_id,
        matched_preset_label,
        path_status,
        revocation_status,
        chain,
        path_reason,
    ) = if let Some(ref path) = v.certificate_path {
        let preset = match_preset_for_chain(&path.chain);
        (
            preset.map(|(id, _)| id.to_owned()),
            preset.map(|(_, label)| label.to_owned()),
            Some(path_status_name(path.status).to_owned()),
            Some(revocation_status_name(path.revocation).to_owned()),
            path.chain.iter().map(|c| c.subject.clone()).collect(),
            path.reason.clone(),
        )
    } else {
        (None, None, None, None, Vec::new(), None)
    };
    let reason = check_reason(&v.signature_value).or(path_reason);
    crate::ir::SignatureVerificationSummary {
        integrity_matches: v.integrity_matches(),
        signature_value_status: check_status_name(&v.signature_value).to_owned(),
        signer_trust: signer_trust_name(v.signer_trust).to_owned(),
        matched_preset_id,
        matched_preset_label,
        path_status,
        revocation_status,
        certificate_chain: chain,
        reason,
    }
}

fn merge_verifications_into_doc(
    doc: &mut crate::ir::GovDocument,
    verified: &[xml::XmlSignatureVerification],
) {
    let mut used = vec![false; doc.signatures.len()];
    for (idx, v) in verified.iter().enumerate() {
        let target =
            v.id.as_deref()
                .and_then(|id| {
                    doc.signatures
                        .iter()
                        .enumerate()
                        .position(|(i, s)| !used[i] && s.id.as_deref() == Some(id))
                })
                .or_else(|| (idx < doc.signatures.len() && !used[idx]).then_some(idx));
        let summary = verification_to_summary(v);
        if let Some(pos) = target {
            used[pos] = true;
            doc.signatures[pos].verified = summary.integrity_matches;
            doc.signatures[pos].verification = Some(summary);
        } else {
            doc.signatures.push(crate::ir::SignatureSummary {
                id: v.id.clone(),
                c14n_method: None,
                signature_method: None,
                references: Vec::new(),
                x509_subject_name: None,
                has_x509_certificate: !v.embedded_certificates.is_empty(),
                x509_cert: None,
                has_xades: v.xades_signer_certificate.is_some() || !v.timestamps.is_empty(),
                xades_signing_time: None,
                xades_has_signing_certificate: v.xades_signer_certificate.is_some(),
                xades_has_timestamp: !v.timestamps.is_empty(),
                verified: summary.integrity_matches,
                verification: Some(summary),
            });
            used.push(true);
        }
    }
}

pub(crate) fn apply_xml_verifications(
    doc: &mut crate::ir::GovDocument,
    bytes: &[u8],
    opts: &VerifyOptions,
) -> Result<(), crate::GovXmlError> {
    if bytes.len() > xml::MAX_XML_SIGNATURE_INPUT_BYTES {
        doc.diagnostics.push(format!(
            "署名検証を省略しました（XMLサイズが検証上限 {} バイトを超過）",
            xml::MAX_XML_SIGNATURE_INPUT_BYTES
        ));
        return Ok(());
    }
    let (signer, tsa) = opts.build_validators()?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let verified = xml::verify_xml_signatures_with_policy(bytes, policy)?;
    merge_verifications_into_doc(doc, &verified);
    Ok(())
}

#[cfg(feature = "zip")]
pub(crate) fn apply_zip_verifications(
    doc: &mut crate::ir::GovDocument,
    bytes: &[u8],
    opts: &VerifyOptions,
) -> Result<(), crate::GovXmlError> {
    let (signer, tsa) = opts.build_validators()?;
    let policy = SignatureValidation {
        signer: signer.as_ref(),
        tsa: tsa.as_ref(),
    };
    let zip_report = egov::verify_egov_zip_with_policy(bytes, policy)?;
    let flattened: Vec<xml::XmlSignatureVerification> = zip_report
        .sources
        .iter()
        .flat_map(|s| s.signatures.iter().cloned())
        .collect();
    merge_verifications_into_doc(doc, &flattened);
    if !zip_report.sources.is_empty() {
        doc.metadata.push(crate::ir::KeyValue {
            label: "署名検証（一致対象ファイル）".into(),
            value: format!("{} 件", zip_report.covered_entries.len()),
        });
        doc.diagnostics.push(format!(
            "ZIP署名検証: 一致 {} 件 / 未照合 {} 件",
            zip_report.covered_entries.len(),
            zip_report.uncovered_entries.len()
        ));
    }
    Ok(())
}
