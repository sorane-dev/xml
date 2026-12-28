// SPDX-License-Identifier: MIT OR Apache-2.0

//! Display attributes of certificates carried by a signature.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage,
        SubjectKeyIdentifier,
    },
};

use crate::x509::{X509CertSummary, parse_x509_der};

/// Certificate attributes for inspection, independent of certificate path validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedCertificate {
    /// SHA-256 of the original DER certificate.
    pub sha256: String,
    /// The certificate's key matched the signature value or CMS signer.
    pub matching_key: bool,
    /// Display labels and distinguished names extracted from the certificate.
    pub identity: X509CertSummary,
    /// Public key algorithm object identifier.
    pub public_key_algorithm: String,
    /// CA state from Basic Constraints, if present.
    pub ca: Option<bool>,
    /// Whether the subject and issuer names are equal.
    pub self_issued: bool,
    /// Declared Key Usage bits, if the extension is present.
    pub key_usage: Option<Vec<String>>,
    /// Declared Extended Key Usage object identifiers.
    pub extended_key_usage: Vec<String>,
    /// Declared certificate policy object identifiers.
    pub policies: Vec<String>,
    /// Subject Key Identifier, if present.
    pub subject_key_identifier: Option<String>,
    /// Authority Key Identifier's key identifier, if present.
    pub authority_key_identifier: Option<String>,
}

impl EmbeddedCertificate {
    /// Extract display attributes from a raw DER-encoded X.509 certificate.
    pub fn from_der(der: &[u8], matching_key: bool) -> Option<Self> {
        let cert = Certificate::from_der(der).ok()?;
        let tbs = cert.tbs_certificate();
        Some(Self {
            sha256: hex::encode(Sha256::digest(der)),
            matching_key,
            identity: parse_x509_der(der)?,
            public_key_algorithm: tbs.subject_public_key_info().algorithm.oid.to_string(),
            ca: tbs
                .get_extension::<BasicConstraints>()
                .ok()
                .flatten()
                .map(|(_, value)| value.ca),
            self_issued: tbs.subject() == tbs.issuer(),
            key_usage: tbs
                .get_extension::<KeyUsage>()
                .ok()
                .flatten()
                .map(|(_, value)| {
                    [
                        (value.digital_signature(), "digitalSignature"),
                        (value.non_repudiation(), "contentCommitment"),
                        (value.key_encipherment(), "keyEncipherment"),
                        (value.data_encipherment(), "dataEncipherment"),
                        (value.key_agreement(), "keyAgreement"),
                        (value.key_cert_sign(), "keyCertSign"),
                        (value.crl_sign(), "cRLSign"),
                        (value.encipher_only(), "encipherOnly"),
                        (value.decipher_only(), "decipherOnly"),
                    ]
                    .into_iter()
                    .filter(|(enabled, _)| *enabled)
                    .map(|(_, name)| name.to_owned())
                    .collect()
                }),
            extended_key_usage: tbs
                .get_extension::<ExtendedKeyUsage>()
                .ok()
                .flatten()
                .map(|(_, value)| value.0.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            policies: tbs
                .get_extension::<CertificatePolicies>()
                .ok()
                .flatten()
                .map(|(_, value)| {
                    value
                        .0
                        .iter()
                        .map(|policy| policy.policy_identifier.to_string())
                        .collect()
                })
                .unwrap_or_default(),
            subject_key_identifier: tbs
                .get_extension::<SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .map(|(_, value)| hex::encode(value.0.as_bytes())),
            authority_key_identifier: tbs
                .get_extension::<AuthorityKeyIdentifier>()
                .ok()
                .flatten()
                .and_then(|(_, value)| value.key_identifier.map(|id| hex::encode(id.as_bytes()))),
        })
    }

    /// Collect [`EmbeddedCertificate`] display records for signer-matching and auxiliary certificates.
    pub fn for_signers(matching: &[Vec<u8>], other: &[Vec<u8>]) -> Vec<Self> {
        matching
            .iter()
            .filter_map(|der| Self::from_der(der, true))
            .chain(other.iter().filter_map(|der| Self::from_der(der, false)))
            .collect()
    }
}
