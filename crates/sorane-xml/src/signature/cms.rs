// SPDX-License-Identifier: MIT OR Apache-2.0

//! CMS signed attributes and certificate selection shared by RFC 3161 and PDF.

use certval::{PkiEnvironment, util::verify_signature_message_rust_crypto};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::{
    Certificate,
    attr::Attributes,
    der::{
        Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
        asn1::{BitString, ObjectIdentifier, OctetString},
    },
    ext::pkix::{SubjectKeyIdentifier, name::GeneralName},
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
};

use super::{
    SignatureCheck,
    pki::{MAX_CERTIFICATE_BYTES, MAX_TRUST_INPUTS_PER_TYPE},
};

pub(super) const MAX_CMS_BYTES: usize = 1024 * 1024;
const SIGNED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.2");
const CONTENT_TYPE: ObjectIdentifier = oid("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = oid("1.2.840.113549.1.9.4");
const ALGORITHM_PROTECTION: ObjectIdentifier = oid("1.2.840.113549.1.9.52");
const SIGNING_CERTIFICATE: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.12");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.47");
const SHA256: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.3");
const RSA: ObjectIdentifier = oid("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = oid("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = oid("1.2.840.113549.1.1.13");
const ECDSA_SHA256: ObjectIdentifier = oid("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = oid("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = oid("1.2.840.10045.4.3.4");

pub(super) const fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

pub(super) fn decode_signed_data(bytes: &[u8], padded: bool) -> Result<SignedData, SignatureCheck> {
    if bytes.len() > MAX_CMS_BYTES {
        return Err(unsupported("CMS input exceeds the size limit"));
    }
    let mut reader = SliceReader::new(bytes).map_err(|_| malformed())?;
    let info = ContentInfo::decode(&mut reader).map_err(|_| malformed())?;
    let padding = reader
        .read_slice(reader.remaining_len())
        .map_err(|_| malformed())?;
    if (!padded && !padding.is_empty()) || padding.iter().any(|&byte| byte != 0) {
        return Err(malformed());
    }
    if info.content_type != SIGNED_DATA {
        return Err(unsupported("expected CMS SignedData"));
    }
    let data: SignedData = info.content.decode_as().map_err(|_| malformed())?;
    if data.to_der().map_err(|_| malformed())? != info.content.to_der().map_err(|_| malformed())? {
        return Err(malformed());
    }
    if data
        .certificates
        .as_ref()
        .is_some_and(|certs| certs.0.len() > MAX_TRUST_INPUTS_PER_TYPE)
    {
        return Err(unsupported("too many embedded CMS certificates"));
    }
    Ok(data)
}

#[derive(Sequence)]
struct AlgorithmProtection {
    digest_algorithm: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT")]
    signature_algorithm: AlgorithmIdentifierOwned,
}

pub(super) struct VerifiedSigner<'a> {
    pub cert: &'a Certificate,
    pub certificate: Vec<u8>,
    pub intermediates: Vec<Vec<u8>>,
    pub has_certificate_binding: bool,
}

pub(super) fn verify_signer<'a>(
    data: &'a SignedData,
    signer: &SignerInfo,
    content: &[&[u8]],
) -> Result<VerifiedSigner<'a>, SignatureCheck> {
    let version = match signer.sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => CmsVersion::V1,
        SignerIdentifier::SubjectKeyIdentifier(_) => CmsVersion::V3,
    };
    if signer.version != version
        || !null_or_absent(&signer.digest_alg)
        || !data
            .digest_algorithms
            .iter()
            .any(|alg| alg.oid == signer.digest_alg.oid && null_or_absent(alg))
        || signer
            .unsigned_attrs
            .as_ref()
            .is_some_and(|attrs| attrs.iter().any(|attr| attr.oid == ALGORITHM_PROTECTION))
    {
        return Err(malformed());
    }
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| unsupported("CMS without signed attributes"))?;
    let content_type: ObjectIdentifier = attribute(attrs, CONTENT_TYPE)?
        .ok_or_else(malformed)?
        .decode_as()
        .map_err(|_| malformed())?;
    let claimed: OctetString = attribute(attrs, MESSAGE_DIGEST)?
        .ok_or_else(malformed)?
        .decode_as()
        .map_err(|_| malformed())?;
    if content_type != data.encap_content_info.econtent_type {
        return Err(malformed());
    }
    if let Some(value) = attribute(attrs, ALGORITHM_PROTECTION)? {
        let protection: AlgorithmProtection = value.decode_as().map_err(|_| malformed())?;
        if protection.digest_algorithm.oid != signer.digest_alg.oid
            || !null_or_absent(&protection.digest_algorithm)
            || protection.signature_algorithm != signer.signature_algorithm
        {
            return Err(malformed());
        }
    }
    if claimed.as_bytes() != digest(signer.digest_alg.oid, content)? {
        return Err(SignatureCheck::Mismatch);
    }

    let mut candidates = data
        .certificates
        .iter()
        .flat_map(|certs| certs.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert),
            _ => None,
        });
    let mut cert = None;
    let mut intermediates = Vec::new();
    for candidate in &mut candidates {
        let tbs = candidate.tbs_certificate();
        let matches = match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(id) => {
                tbs.issuer() == &id.issuer && tbs.serial_number() == &id.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(id) => tbs
                .get_extension::<SubjectKeyIdentifier>()
                .is_ok_and(|item| item.is_some_and(|(_, ski)| &ski == id)),
        };
        if matches {
            if cert.replace(candidate).is_some() {
                return Err(unavailable("ambiguous CMS signing certificate"));
            }
        } else {
            intermediates.push(certificate_der(candidate)?);
        }
    }
    let cert = cert.ok_or_else(|| unavailable("CMS signing certificate is missing"))?;
    let certificate = certificate_der(cert)?;
    verify_signature(signer, cert, &attrs.to_der().map_err(|_| malformed())?)?;
    let has_certificate_binding = certificate_binding(attrs, cert, &certificate)?;

    Ok(VerifiedSigner {
        cert,
        certificate,
        intermediates,
        has_certificate_binding,
    })
}

pub(super) fn attribute(
    attrs: &Attributes,
    oid: ObjectIdentifier,
) -> Result<Option<&Any>, SignatureCheck> {
    let mut matches = attrs.iter().filter(|attribute| attribute.oid == oid);
    match matches.next() {
        None => Ok(None),
        Some(attr) if matches.next().is_none() && attr.values.len() == 1 => Ok(attr.values.get(0)),
        Some(_) => Err(malformed()),
    }
}

fn certificate_der(cert: &Certificate) -> Result<Vec<u8>, SignatureCheck> {
    let bytes = cert.to_der().map_err(|_| malformed())?;
    if bytes.len() > MAX_CERTIFICATE_BYTES {
        return Err(unsupported("CMS certificate exceeds the size limit"));
    }
    Ok(bytes)
}

#[cfg(feature = "experimental-pqc")]
fn pqc_cms_min_sha2_bits(oid: ObjectIdentifier) -> Option<u16> {
    match oid.to_string().as_str() {
        // FIPS 204 / RFC 9882: ML-DSA
        "2.16.840.1.101.3.4.3.17" => Some(256), // ML-DSA-44
        "2.16.840.1.101.3.4.3.18" => Some(384), // ML-DSA-65
        "2.16.840.1.101.3.4.3.19" => Some(512), // ML-DSA-87
        // FIPS 205 / RFC 9814: SLH-DSA
        "2.16.840.1.101.3.4.3.20"
        | "2.16.840.1.101.3.4.3.21"
        | "2.16.840.1.101.3.4.3.26"
        | "2.16.840.1.101.3.4.3.27" => Some(256), // 128s/128f
        "2.16.840.1.101.3.4.3.22"
        | "2.16.840.1.101.3.4.3.23"
        | "2.16.840.1.101.3.4.3.28"
        | "2.16.840.1.101.3.4.3.29" => Some(384), // 192s/192f
        "2.16.840.1.101.3.4.3.24"
        | "2.16.840.1.101.3.4.3.25"
        | "2.16.840.1.101.3.4.3.30"
        | "2.16.840.1.101.3.4.3.31" => Some(512), // 256s/256f
        // RFC 10073: Composite ML-DSA
        "1.3.6.1.5.5.7.6.37" | "1.3.6.1.5.5.7.6.38" | "1.3.6.1.5.5.7.6.39"
        | "1.3.6.1.5.5.7.6.40" => Some(256), // MLDSA44-*
        "1.3.6.1.5.5.7.6.41" | "1.3.6.1.5.5.7.6.42" | "1.3.6.1.5.5.7.6.43"
        | "1.3.6.1.5.5.7.6.44" | "1.3.6.1.5.5.7.6.45" | "1.3.6.1.5.5.7.6.46"
        | "1.3.6.1.5.5.7.6.47" | "1.3.6.1.5.5.7.6.48" => Some(384), // MLDSA65-*
        "1.3.6.1.5.5.7.6.49" | "1.3.6.1.5.5.7.6.50" | "1.3.6.1.5.5.7.6.51"
        | "1.3.6.1.5.5.7.6.52" | "1.3.6.1.5.5.7.6.53" | "1.3.6.1.5.5.7.6.54" => Some(512), // MLDSA87-*
        _ => None,
    }
}

fn verify_signature(
    signer: &SignerInfo,
    cert: &Certificate,
    attrs: &[u8],
) -> Result<(), SignatureCheck> {
    let digest = signer.digest_alg.oid;
    let signature = &signer.signature_algorithm;

    #[cfg(feature = "experimental-pqc")]
    if let Some(min_bits) = pqc_cms_min_sha2_bits(signature.oid) {
        if signature.parameters.is_some() {
            return Err(malformed());
        }
        let digest_bits = match digest {
            SHA256 => 256,
            SHA384 => 384,
            SHA512 => 512,
            _ => return Err(unsupported("CMS digest algorithm")),
        };
        if digest_bits < min_bits {
            return Err(unsupported(
                "CMS digest algorithm is weaker than required for the PQC signature algorithm",
            ));
        }
        let spki = cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid != signature.oid || spki.algorithm.parameters.is_some() {
            return Err(unsupported("CMS PQC signing public key mismatch"));
        }
        let sig_bits =
            BitString::from_bytes(signer.signature.as_bytes()).map_err(|_| malformed())?;
        let mut env = PkiEnvironment::new();
        env.populate_5280_pki_environment();
        return env
            .verify_signature_message(&env, attrs, &sig_bits, signature, spki)
            .map_err(|err| match err {
                certval::Error::Unrecognized => unsupported("CMS PQC signing public key"),
                _ => SignatureCheck::Mismatch,
            });
    }

    let expected = match digest {
        SHA256 => (RSA_SHA256, ECDSA_SHA256),
        SHA384 => (RSA_SHA384, ECDSA_SHA384),
        SHA512 => (RSA_SHA512, ECDSA_SHA512),
        _ => return Err(unsupported("CMS digest algorithm")),
    };
    let mut algorithm = signature.clone();
    if signature.oid == RSA || signature.oid == expected.0 {
        if !null_or_absent(signature) {
            return Err(malformed());
        }
        algorithm.oid = expected.0;
    } else if signature.oid != expected.1 || signature.parameters.is_some() {
        return Err(unsupported("CMS signature algorithm or parameters"));
    }
    let signature = BitString::from_bytes(signer.signature.as_bytes()).map_err(|_| malformed())?;
    verify_signature_message_rust_crypto(
        &PkiEnvironment::new(),
        attrs,
        &signature,
        &algorithm,
        cert.tbs_certificate().subject_public_key_info(),
    )
    .map_err(|err| match err {
        certval::Error::Unrecognized => unsupported("CMS signing public key"),
        _ => SignatureCheck::Mismatch,
    })
}

#[derive(Sequence)]
struct IssuerSerial {
    issuer: Vec<GeneralName>,
    serial: SerialNumber,
}

#[derive(Sequence)]
struct EssCertIdV2 {
    algorithm: Option<AlgorithmIdentifierOwned>,
    hash: OctetString,
    issuer: Option<IssuerSerial>,
}

#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    policies: Option<Vec<Any>>,
}

fn certificate_binding(
    attrs: &Attributes,
    cert: &Certificate,
    der: &[u8],
) -> Result<bool, SignatureCheck> {
    if attribute(attrs, SIGNING_CERTIFICATE)?.is_some() {
        return Err(unsupported("legacy CMS signing certificate binding"));
    }
    let Some(value) = attribute(attrs, SIGNING_CERTIFICATE_V2)? else {
        return Ok(false);
    };
    let binding: SigningCertificateV2 = value.decode_as().map_err(|_| malformed())?;
    let id = binding.certs.first().ok_or_else(malformed)?;
    let algorithm = match &id.algorithm {
        Some(algorithm) if null_or_absent(algorithm) => algorithm.oid,
        Some(_) => return Err(malformed()),
        None => SHA256,
    };
    let tbs = cert.tbs_certificate();
    if id.hash.as_bytes() != digest(algorithm, &[der])?
        || id.issuer.as_ref().is_some_and(|issuer| {
            &issuer.serial != tbs.serial_number()
                || !issuer.issuer.iter().any(
                    |name| matches!(name, GeneralName::DirectoryName(name) if name == tbs.issuer()),
                )
        })
    {
        return Err(SignatureCheck::Mismatch);
    }
    Ok(true)
}

pub(super) fn null_or_absent(algorithm: &AlgorithmIdentifierOwned) -> bool {
    algorithm
        .parameters
        .as_ref()
        .is_none_or(|value| value.tag() == Tag::Null && value.value().is_empty())
}

pub(super) fn digest(oid: ObjectIdentifier, parts: &[&[u8]]) -> Result<Vec<u8>, SignatureCheck> {
    fn hash<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut digest = D::new();
        for bytes in parts {
            digest.update(bytes);
        }
        digest.finalize().to_vec()
    }
    match oid {
        SHA256 => Ok(hash::<Sha256>(parts)),
        SHA384 => Ok(hash::<Sha384>(parts)),
        SHA512 => Ok(hash::<Sha512>(parts)),
        _ => Err(unsupported("expected a SHA-2 digest")),
    }
}

pub(super) fn malformed() -> SignatureCheck {
    unavailable("malformed CMS SignedData")
}

pub(super) fn unsupported(reason: &str) -> SignatureCheck {
    SignatureCheck::Unsupported(reason.into())
}

pub(super) fn unavailable(reason: &str) -> SignatureCheck {
    SignatureCheck::Unavailable(reason.into())
}
