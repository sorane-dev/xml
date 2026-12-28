// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO CMS `SignedData` builder (RFC 5652, RFC 5035 ESS `signing-certificate-v2`,
//! RFC 6211 `CMSAlgorithmProtection`, and RFC 3161 `signatureTimeStampToken` embedding).
//!
//! Designed for both synchronous signers ([`CmsSigner`]) and two-phase asynchronous/remote
//! signers (Cloud KMS, PKCS#11/HSM, WebCrypto) via [`PreparedCmsSignature`].

use der::{Encode, asn1::ObjectIdentifier};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use x509_cert::{Certificate, der::Decode};

use crate::error::TrustError;

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const OID_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
const OID_SIGNATURE_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.14";
const OID_ALGORITHM_PROTECTION: &str = "1.2.840.113549.1.9.52";

/// Hash algorithms supported for CMS signing and RFC 3161 `TimeStampReq` generation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// SHA-256 (`2.16.840.1.101.3.4.2.1`).
    Sha256,
    /// SHA-384 (`2.16.840.1.101.3.4.2.2`).
    Sha384,
    /// SHA-512 (`2.16.840.1.101.3.4.2.3`).
    Sha512,
    /// SHA3-256 (`2.16.840.1.101.3.4.2.8`).
    Sha3_256,
    /// SHA3-384 (`2.16.840.1.101.3.4.2.9`).
    Sha3_384,
    /// SHA3-512 (`2.16.840.1.101.3.4.2.10`).
    Sha3_512,
}

impl DigestAlgorithm {
    /// Dotted ASN.1 OID string for this digest algorithm.
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
            Self::Sha3_256 => "2.16.840.1.101.3.4.2.8",
            Self::Sha3_384 => "2.16.840.1.101.3.4.2.9",
            Self::Sha3_512 => "2.16.840.1.101.3.4.2.10",
        }
    }

    /// Compute the raw digest bytes over one or more input slices.
    pub fn digest_slices(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hasher = D::new();
            for p in parts {
                hasher.update(p);
            }
            hasher.finalize().to_vec()
        }
        match self {
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha384 => run::<Sha384>(parts),
            Self::Sha512 => run::<Sha512>(parts),
            Self::Sha3_256 => run::<Sha3_256>(parts),
            Self::Sha3_384 => run::<Sha3_384>(parts),
            Self::Sha3_512 => run::<Sha3_512>(parts),
        }
    }

    /// Compute the raw digest bytes over a single slice.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.digest_slices(&[data])
    }

    fn algorithm_identifier_der(self) -> Result<Vec<u8>, TrustError> {
        // SHA-2 uses NULL parameters by wide CMS convention; SHA-3 omits parameters per RFC 8702.
        let include_null = matches!(self, Self::Sha256 | Self::Sha384 | Self::Sha512);
        der_algorithm_identifier(self.oid_str(), include_null)
    }
}

/// CMS `signatureAlgorithm` identifiers supported for detached CMS generation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`1.2.840.113549.1.1.11`, NULL parameters).
    RsaPkcs1v15Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 (`1.2.840.113549.1.1.12`, NULL parameters).
    RsaPkcs1v15Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512 (`1.2.840.113549.1.1.13`, NULL parameters).
    RsaPkcs1v15Sha512,
    /// ECDSA with SHA-256 (`1.2.840.10045.4.3.2`, absent parameters).
    EcdsaSha256,
    /// ECDSA with SHA-384 (`1.2.840.10045.4.3.3`, absent parameters).
    EcdsaSha384,
    /// ECDSA with SHA-512 (`1.2.840.10045.4.3.4`, absent parameters).
    EcdsaSha512,
    /// ML-DSA-44 (`2.16.840.1.101.3.4.3.17`, absent parameters).
    MlDsa44,
    /// ML-DSA-65 (`2.16.840.1.101.3.4.3.18`, absent parameters).
    MlDsa65,
    /// ML-DSA-87 (`2.16.840.1.101.3.4.3.19`, absent parameters).
    MlDsa87,
    /// Custom signature algorithm OID (for example, SLH-DSA or future IETF/NIST OIDs).
    Custom {
        /// Dotted ASN.1 OID string.
        oid: String,
        /// Whether to encode an explicit ASN.1 `NULL` parameters field.
        include_null_params: bool,
    },
}

impl SignatureAlgorithm {
    fn algorithm_identifier_der(&self) -> Result<Vec<u8>, TrustError> {
        match self {
            Self::RsaPkcs1v15Sha256 => der_algorithm_identifier("1.2.840.113549.1.1.11", true),
            Self::RsaPkcs1v15Sha384 => der_algorithm_identifier("1.2.840.113549.1.1.12", true),
            Self::RsaPkcs1v15Sha512 => der_algorithm_identifier("1.2.840.113549.1.1.13", true),
            Self::EcdsaSha256 => der_algorithm_identifier("1.2.840.10045.4.3.2", false),
            Self::EcdsaSha384 => der_algorithm_identifier("1.2.840.10045.4.3.3", false),
            Self::EcdsaSha512 => der_algorithm_identifier("1.2.840.10045.4.3.4", false),
            Self::MlDsa44 => der_algorithm_identifier("2.16.840.1.101.3.4.3.17", false),
            Self::MlDsa65 => der_algorithm_identifier("2.16.840.1.101.3.4.3.18", false),
            Self::MlDsa87 => der_algorithm_identifier("2.16.840.1.101.3.4.3.19", false),
            Self::Custom {
                oid,
                include_null_params,
            } => der_algorithm_identifier(oid, *include_null_params),
        }
    }
}

/// Synchronous Sans-IO signer interface for detached CMS / PAdES signing.
///
/// Implement this trait to integrate local keys, PKCS#11 / HSM devices, or test keys.
/// For asynchronous remote signers (Cloud KMS, WebCrypto), use [`prepare_detached_cms`]
/// and [`PreparedCmsSignature::finalize`].
pub trait CmsSigner {
    /// Signer leaf X.509 certificate in DER encoding.
    fn certificate_der(&self) -> &[u8];

    /// Optional intermediate CA certificates (DER) to embed alongside the leaf certificate.
    fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &[]
    }

    /// Digest algorithm used for content hashing and ESS `signing-certificate-v2`.
    fn digest_algorithm(&self) -> DigestAlgorithm;

    /// Signature algorithm corresponding to the signing key.
    fn signature_algorithm(&self) -> SignatureAlgorithm;

    /// Sign the canonical DER-encoded `SET OF Attribute` (`SignedAttributes`) bytes.
    fn sign_signed_attrs(&self, signed_attrs_der: &[u8]) -> Result<Vec<u8>, TrustError>;
}

/// Options controlling detached CMS `SignedData` construction.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsSignOptions {
    /// Digest algorithm for content hashing, ESS `signing-certificate-v2`, and `SignedAttributes`.
    pub digest_algorithm: DigestAlgorithm,
    /// CMS `signatureAlgorithm` identifier.
    pub signature_algorithm: SignatureAlgorithm,
    /// Optional claimed signing time as UTC Unix seconds (`id-signingTime`).
    ///
    /// Note: ETSI EN 319 142-1 (PAdES-B-B) recommends omitting `signing-time` in favor of
    /// PDF `/M` and RFC 3161 timestamps, so this defaults to `None`.
    pub signing_time_unix_seconds: Option<u64>,
    /// Include RFC 6211 `CMSAlgorithmProtection` signed attribute (default: `true`).
    pub include_algorithm_protection: bool,
    /// Include optional `IssuerSerial` inside ESS `ESSCertIDv2` (default: `true`).
    pub include_ess_issuer_serial: bool,
}

impl CmsSignOptions {
    /// Create standard PAdES-compatible options with the given digest and signature algorithms.
    pub fn new(digest_algorithm: DigestAlgorithm, signature_algorithm: SignatureAlgorithm) -> Self {
        Self {
            digest_algorithm,
            signature_algorithm,
            signing_time_unix_seconds: None,
            include_algorithm_protection: true,
            include_ess_issuer_serial: true,
        }
    }
}

/// Prepared detached CMS state ready to be signed externally (KMS / HSM / WebCrypto)
/// and assembled into a DER-encoded CMS `ContentInfo` (`SignedData`).
#[derive(Debug, Clone)]
pub struct PreparedCmsSignature {
    signed_attrs_set_der: Vec<u8>,
    digest_alg_der: Vec<u8>,
    sig_alg_der: Vec<u8>,
    signer_sid_der: Vec<u8>,
    certificates_der: Vec<Vec<u8>>,
}

impl PreparedCmsSignature {
    /// Canonical DER-encoded `SET OF Attribute` bytes that the signing key must sign.
    pub fn signed_attrs_der(&self) -> &[u8] {
        &self.signed_attrs_set_der
    }

    /// Assemble the final DER-encoded CMS `ContentInfo` (`SignedData`) from raw `signature_bytes`
    /// and an optional DER RFC 3161 `TimeStampToken` (`id-aa-signatureTimeStampToken`).
    pub fn finalize(
        self,
        signature_bytes: &[u8],
        signature_timestamp_token_der: Option<&[u8]>,
    ) -> Result<Vec<u8>, TrustError> {
        if signature_bytes.is_empty() {
            return Err(TrustError::CertificateValidation(
                "CMS signature value must not be empty".into(),
            ));
        }
        let mut signed_attrs_implicit = self.signed_attrs_set_der;
        if signed_attrs_implicit.first() != Some(&0x31) {
            return Err(TrustError::CertificateValidation(
                "internal error: signedAttrs must start with SET tag 0x31".into(),
            ));
        }
        signed_attrs_implicit[0] = 0xA0; // [0] IMPLICIT SignedAttributes

        let mut signer_info_fields = vec![
            der_int_u8(1),
            self.signer_sid_der,
            self.digest_alg_der.clone(),
            signed_attrs_implicit,
            self.sig_alg_der,
            der_octet(signature_bytes),
        ];

        if let Some(ts_token) = signature_timestamp_token_der {
            if ts_token.is_empty() {
                return Err(TrustError::CertificateValidation(
                    "timestamp token DER must not be empty".into(),
                ));
            }
            let ts_attr = der_seq(&[
                der_oid(OID_SIGNATURE_TIMESTAMP)?,
                der_set(&[ts_token.to_vec()]),
            ]);
            let mut unsigned_attrs = der_set(&[ts_attr]);
            unsigned_attrs[0] = 0xA1; // [1] IMPLICIT UnsignedAttributes
            signer_info_fields.push(unsigned_attrs);
        }

        let signer_info = der_seq(&signer_info_fields);
        let encap_content_info = der_seq(&[der_oid(OID_DATA)?]);

        let mut certs_body = Vec::new();
        for cert in &self.certificates_der {
            certs_body.extend_from_slice(cert);
        }
        let certs_implicit = der_tlv(0xA0, &certs_body);

        let signed_data = der_seq(&[
            der_int_u8(1),
            der_set(&[self.digest_alg_der]),
            encap_content_info,
            certs_implicit,
            der_set(&[signer_info]),
        ]);
        Ok(der_seq(&[
            der_oid(OID_SIGNED_DATA)?,
            der_tlv(0xA0, &signed_data),
        ]))
    }
}

/// Prepare a detached CMS `SignedData` over one or more content byte slices (for example,
/// PDF ByteRange slices `[slice1, slice2]`) without invoking the signing key yet.
pub fn prepare_detached_cms_slices(
    content_slices: &[&[u8]],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &CmsSignOptions,
) -> Result<PreparedCmsSignature, TrustError> {
    let cert = Certificate::from_der(signer_cert_der).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid signer X.509 DER certificate: {err}"))
    })?;
    let tbs = cert.tbs_certificate();
    let issuer_der = tbs.issuer().to_der().map_err(|err| {
        TrustError::CertificateValidation(format!("failed to encode certificate issuer: {err}"))
    })?;
    let serial_der = tbs.serial_number().to_der().map_err(|err| {
        TrustError::CertificateValidation(format!("failed to encode certificate serial: {err}"))
    })?;
    let signer_sid_der = der_seq(&[issuer_der.clone(), serial_der.clone()]);

    let digest_alg_der = options.digest_algorithm.algorithm_identifier_der()?;
    let sig_alg_der = options.signature_algorithm.algorithm_identifier_der()?;

    let content_digest = options.digest_algorithm.digest_slices(content_slices);
    let cert_hash = options.digest_algorithm.digest(signer_cert_der);

    // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier OPTIONAL, certHash Hash, issuerSerial IssuerSerial OPTIONAL }
    let mut ess_cert_fields = Vec::with_capacity(3);
    if options.digest_algorithm != DigestAlgorithm::Sha256 {
        ess_cert_fields.push(digest_alg_der.clone());
    }
    ess_cert_fields.push(der_octet(&cert_hash));
    if options.include_ess_issuer_serial {
        // GeneralName::DirectoryName is [4] EXPLICIT Name
        let general_names = der_seq(&[der_tlv(0xA4, &issuer_der)]);
        let issuer_serial = der_seq(&[general_names, serial_der]);
        ess_cert_fields.push(issuer_serial);
    }
    let ess_cert_v2 = der_seq(&ess_cert_fields);
    let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_v2])]);

    let mut attrs = vec![
        der_seq(&[der_oid(OID_CONTENT_TYPE)?, der_set(&[der_oid(OID_DATA)?])]),
        der_seq(&[
            der_oid(OID_MESSAGE_DIGEST)?,
            der_set(&[der_octet(&content_digest)]),
        ]),
        der_seq(&[der_oid(OID_SIGNING_CERT_V2)?, der_set(&[signing_cert_v2])]),
    ];

    if options.include_algorithm_protection {
        let mut sig_alg_implicit = sig_alg_der.clone();
        if sig_alg_implicit.first() != Some(&0x30) {
            return Err(TrustError::CertificateValidation(
                "invalid signature algorithm identifier encoding".into(),
            ));
        }
        sig_alg_implicit[0] = 0xA1; // [1] IMPLICIT signatureAlgorithm
        let alg_protection = der_seq(&[digest_alg_der.clone(), sig_alg_implicit]);
        attrs.push(der_seq(&[
            der_oid(OID_ALGORITHM_PROTECTION)?,
            der_set(&[alg_protection]),
        ]));
    }

    if let Some(unix_secs) = options.signing_time_unix_seconds {
        let time_der = der_cms_time(unix_secs)?;
        attrs.push(der_seq(&[der_oid(OID_SIGNING_TIME)?, der_set(&[time_der])]));
    }

    let signed_attrs_set_der = der_set(&attrs);

    let mut certificates_der = Vec::with_capacity(1 + chain_certs_der.len());
    certificates_der.push(signer_cert_der.to_vec());
    for extra in chain_certs_der {
        if extra.as_slice() != signer_cert_der {
            Certificate::from_der(extra).map_err(|err| {
                TrustError::CertificateValidation(format!(
                    "invalid chain X.509 DER certificate: {err}"
                ))
            })?;
            certificates_der.push(extra.clone());
        }
    }

    Ok(PreparedCmsSignature {
        signed_attrs_set_der,
        digest_alg_der,
        sig_alg_der,
        signer_sid_der,
        certificates_der,
    })
}

/// Prepare a detached CMS `SignedData` over a contiguous byte slice.
pub fn prepare_detached_cms(
    content: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &CmsSignOptions,
) -> Result<PreparedCmsSignature, TrustError> {
    prepare_detached_cms_slices(&[content], signer_cert_der, chain_certs_der, options)
}

/// Sign one or more detached content slices synchronously using a [`CmsSigner`], returning a
/// DER-encoded CMS `ContentInfo` (`SignedData`).
pub fn sign_detached_cms_slices(
    content_slices: &[&[u8]],
    signer: &dyn CmsSigner,
    options: &CmsSignOptions,
    signature_timestamp_token_der: Option<&[u8]>,
) -> Result<Vec<u8>, TrustError> {
    let prepared = prepare_detached_cms_slices(
        content_slices,
        signer.certificate_der(),
        signer.certificate_chain_der(),
        options,
    )?;
    let sig_bytes = signer.sign_signed_attrs(prepared.signed_attrs_der())?;
    prepared.finalize(&sig_bytes, signature_timestamp_token_der)
}

/// Sign a contiguous detached content slice synchronously using a [`CmsSigner`].
pub fn sign_detached_cms(
    content: &[u8],
    signer: &dyn CmsSigner,
    options: &CmsSignOptions,
    signature_timestamp_token_der: Option<&[u8]>,
) -> Result<Vec<u8>, TrustError> {
    sign_detached_cms_slices(&[content], signer, options, signature_timestamp_token_der)
}

/// Build a DER-encoded RFC 3161 `TimeStampReq` (`version = 1`, `certReq = TRUE`) for `data`
/// using any supported [`DigestAlgorithm`].
pub fn build_timestamp_req_der(
    digest_alg: DigestAlgorithm,
    data: &[u8],
) -> Result<Vec<u8>, TrustError> {
    let alg_der = digest_alg.algorithm_identifier_der()?;
    let hash = digest_alg.digest(data);
    let message_imprint = der_seq(&[alg_der, der_octet(&hash)]);
    Ok(der_seq(&[
        der_int_u8(1),
        message_imprint,
        der_tlv(0x01, &[0xFF]), // certReq = TRUE
    ]))
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let total: usize = sorted.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in sorted {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(dotted: &str) -> Result<Vec<u8>, TrustError> {
    let oid = ObjectIdentifier::new(dotted).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid ASN.1 OID '{dotted}': {err}"))
    })?;
    oid.to_der().map_err(|err| {
        TrustError::CertificateValidation(format!("failed to encode OID '{dotted}': {err}"))
    })
}

fn der_algorithm_identifier(oid: &str, include_null: bool) -> Result<Vec<u8>, TrustError> {
    let oid_der = der_oid(oid)?;
    if include_null {
        Ok(der_seq(&[oid_der, vec![0x05, 0x00]]))
    } else {
        Ok(der_seq(&[oid_der]))
    }
}

fn der_int_u8(val: u8) -> Vec<u8> {
    if val >= 0x80 {
        der_tlv(0x02, &[0x00, val])
    } else {
        der_tlv(0x02, &[val])
    }
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_cms_time(unix_secs: u64) -> Result<Vec<u8>, TrustError> {
    // Civil date conversion (Howard Hinnant's algorithm) for UTC timestamps.
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let text = format!("{yy:02}{m:02}{d:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, text.as_bytes())) // UTCTime
    } else if (0..=9999).contains(&year) {
        let text = format!("{year:04}{m:02}{d:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, text.as_bytes())) // GeneralizedTime
    } else {
        Err(TrustError::CertificateValidation(
            "signing_time_unix_seconds is out of ASN.1 range".into(),
        ))
    }
}
