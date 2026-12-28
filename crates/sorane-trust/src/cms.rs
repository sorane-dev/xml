// SPDX-License-Identifier: MIT OR Apache-2.0

//! CMS signed attributes and certificate selection shared by RFC 3161 and PDF.

use std::ops::Deref;

use certval::{PkiEnvironment, util::verify_signature_message_rust_crypto};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{
    Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
    digest::{ExtendableOutput, Update},
};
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

use crate::{
    pki::{MAX_CERTIFICATE_BYTES, MAX_TRUST_INPUTS_PER_TYPE},
    validation::SignatureCheck,
};

/// Maximum CMS `SignedData` input size accepted.
pub const MAX_CMS_BYTES: usize = 1024 * 1024;
const MAX_ASN1_DEPTH: usize = 32;
const MAX_ASN1_NODES: usize = 16_384;
const SIGNED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.2");
const CONTENT_TYPE: ObjectIdentifier = oid("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = oid("1.2.840.113549.1.9.4");
const ALGORITHM_PROTECTION: ObjectIdentifier = oid("1.2.840.113549.1.9.52");
const SIGNING_CERTIFICATE: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.12");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.47");
const SHA256: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.3");
const SHA3_256: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.8");
const SHA3_384: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.9");
const SHA3_512: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.10");
const SHAKE128: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.11");
const SHAKE256: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.12");
const RSA: ObjectIdentifier = oid("1.2.840.113549.1.1.1");
const RSASSA_PSS: ObjectIdentifier = oid("1.2.840.113549.1.1.10");
const RSA_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = oid("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = oid("1.2.840.113549.1.1.13");
const EC_PUBLIC_KEY: ObjectIdentifier = oid("1.2.840.10045.2.1");
const ECDSA_SHA256: ObjectIdentifier = oid("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = oid("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = oid("1.2.840.10045.4.3.4");

/// Construct a compile-time `ObjectIdentifier` from a dotted string.
pub const fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

/// Decoded CMS `SignedData` plus any preserved raw `signedAttrs` encodings (with the
/// outer `[0]` IMPLICIT tag replaced by `SET OF` `0x31`) needed when the signer signed
/// non-canonically ordered attributes.
pub struct DecodedSignedData {
    /// Decoded CMS `SignedData` structure.
    pub data: SignedData,
    raw_signed_attrs: Vec<Vec<u8>>,
}

impl Deref for DecodedSignedData {
    type Target = SignedData;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

/// Decode a DER or BER-encoded CMS `ContentInfo` containing `SignedData`.
pub fn decode_signed_data(bytes: &[u8], padded: bool) -> Result<DecodedSignedData, SignatureCheck> {
    if bytes.len() > MAX_CMS_BYTES {
        return Err(unsupported("CMS input exceeds the size limit"));
    }

    // Fast path: strict DER ContentInfo.
    if let Some((info, used)) = try_decode_strict_content_info(bytes) {
        let padding = &bytes[used..];
        if (!padded && !padding.is_empty()) || padding.iter().any(|&byte| byte != 0) {
            return Err(malformed());
        }
        if info.content_type != SIGNED_DATA {
            return Err(unsupported("expected CMS SignedData"));
        }
        if let Ok(data) = info.content.decode_as::<SignedData>() {
            check_cert_count(&data)?;
            let raw_signed_attrs = extract_raw_signed_attrs(&bytes[..used]);
            return Ok(DecodedSignedData {
                data,
                raw_signed_attrs,
            });
        }
    }

    // Fallback path: bounded BER-to-DER normalization (converts indefinite-length
    // encodings and constructed OCTET STRINGs to definite-length DER while keeping
    // primitive/certificate payloads intact).
    let (der_bytes, consumed) = normalize_ber_content_info(bytes)?;
    let padding = &bytes[consumed..];
    if (!padded && !padding.is_empty()) || padding.iter().any(|&byte| byte != 0) {
        return Err(malformed());
    }
    let mut reader = SliceReader::new(&der_bytes).map_err(|_| malformed())?;
    let info = ContentInfo::decode(&mut reader).map_err(|_| malformed())?;
    if !reader.is_finished() {
        return Err(malformed());
    }
    if info.content_type != SIGNED_DATA {
        return Err(unsupported("expected CMS SignedData"));
    }
    let data: SignedData = info.content.decode_as().map_err(|_| malformed())?;
    check_cert_count(&data)?;
    let raw_signed_attrs = extract_raw_signed_attrs(&der_bytes);
    Ok(DecodedSignedData {
        data,
        raw_signed_attrs,
    })
}

fn try_decode_strict_content_info(bytes: &[u8]) -> Option<(ContentInfo, usize)> {
    let mut reader = SliceReader::new(bytes).ok()?;
    let info = ContentInfo::decode(&mut reader).ok()?;
    let used = bytes
        .len()
        .checked_sub(reader.remaining_len().try_into().ok()?)?;
    Some((info, used))
}

fn check_cert_count(data: &SignedData) -> Result<(), SignatureCheck> {
    if data
        .certificates
        .as_ref()
        .is_some_and(|certs| certs.0.len() > MAX_TRUST_INPUTS_PER_TYPE)
    {
        return Err(unsupported("too many embedded CMS certificates"));
    }
    Ok(())
}

struct BerBudget {
    nodes: usize,
}

impl BerBudget {
    fn step(&mut self) -> Result<(), SignatureCheck> {
        self.nodes += 1;
        if self.nodes > MAX_ASN1_NODES {
            return Err(unsupported("CMS ASN.1 structure exceeds node limit"));
        }
        Ok(())
    }
}

fn parse_ber_tag(input: &[u8]) -> Result<(&[u8], bool, usize), SignatureCheck> {
    let &first = input.first().ok_or_else(malformed)?;
    let constructed = (first & 0x20) != 0;
    if (first & 0x1f) != 0x1f {
        return Ok((&input[..1], constructed, 1));
    }
    let mut idx = 1usize;
    while idx < input.len() && idx < 5 {
        let byte = input[idx];
        idx += 1;
        if (byte & 0x80) == 0 {
            return Ok((&input[..idx], constructed, idx));
        }
    }
    Err(malformed())
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xff_ffff {
        out.push(0x83);
        let bytes = (len as u32).to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn encode_der_tlv(tag: &[u8], body: &[u8]) -> Result<Vec<u8>, SignatureCheck> {
    if tag.len().saturating_add(5).saturating_add(body.len()) > MAX_CMS_BYTES {
        return Err(unsupported("CMS input exceeds the size limit"));
    }
    let mut out = Vec::with_capacity(tag.len() + 5 + body.len());
    out.extend_from_slice(tag);
    encode_der_length(body.len(), &mut out);
    out.extend_from_slice(body);
    Ok(out)
}

fn normalize_ber_content_info(input: &[u8]) -> Result<(Vec<u8>, usize), SignatureCheck> {
    let mut budget = BerBudget { nodes: 0 };
    normalize_ber_tlv(input, 0, &mut budget)
}

fn normalize_ber_tlv(
    input: &[u8],
    depth: usize,
    budget: &mut BerBudget,
) -> Result<(Vec<u8>, usize), SignatureCheck> {
    if depth > MAX_ASN1_DEPTH {
        return Err(unsupported("CMS ASN.1 nesting exceeds depth limit"));
    }
    budget.step()?;
    let (tag, constructed, tag_len) = parse_ber_tag(input)?;
    let rest = &input[tag_len..];
    let &len_byte = rest.first().ok_or_else(malformed)?;

    if len_byte == 0x80 {
        // Indefinite length is only valid for constructed encodings.
        if !constructed {
            return Err(malformed());
        }
        let mut pos = tag_len + 1;
        let mut body = Vec::new();
        loop {
            if pos + 2 > input.len() {
                return Err(malformed());
            }
            if input[pos] == 0x00 && input[pos + 1] == 0x00 {
                pos += 2;
                break;
            }
            let (child, child_consumed) = normalize_ber_tlv(&input[pos..], depth + 1, budget)?;
            if body.len().saturating_add(child.len()) > MAX_CMS_BYTES {
                return Err(unsupported("CMS input exceeds the size limit"));
            }
            if tag == [0x24] {
                append_octet_string_payload(&child, &mut body)?;
            } else {
                body.extend_from_slice(&child);
            }
            pos += child_consumed;
        }
        let out_tag = if tag == [0x24] { &[0x04u8][..] } else { tag };
        return Ok((encode_der_tlv(out_tag, &body)?, pos));
    }

    let (body_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, tag_len + 1)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < 1 + count {
            return Err(malformed());
        }
        let mut val = 0usize;
        for &b in &rest[1..1 + count] {
            val = (val << 8) | (b as usize);
        }
        (val, tag_len + 1 + count)
    };

    let end = header_len.checked_add(body_len).ok_or_else(malformed)?;
    if end > input.len() {
        return Err(malformed());
    }
    let content = &input[header_len..end];

    if !constructed {
        // Keep primitive payloads verbatim (only ensure minimal DER length encoding).
        let is_minimal = is_minimal_der_length(len_byte, body_len);
        if is_minimal {
            return Ok((input[..end].to_vec(), end));
        }
        return Ok((encode_der_tlv(tag, content)?, end));
    }

    let mut pos = 0usize;
    let mut body = Vec::with_capacity(content.len());
    while pos < content.len() {
        let (child, child_consumed) = normalize_ber_tlv(&content[pos..], depth + 1, budget)?;
        if body.len().saturating_add(child.len()) > MAX_CMS_BYTES {
            return Err(unsupported("CMS input exceeds the size limit"));
        }
        if tag == [0x24] {
            append_octet_string_payload(&child, &mut body)?;
        } else {
            body.extend_from_slice(&child);
        }
        pos += child_consumed;
    }
    let out_tag = if tag == [0x24] { &[0x04u8][..] } else { tag };
    Ok((encode_der_tlv(out_tag, &body)?, end))
}

fn is_minimal_der_length(len_byte: u8, body_len: usize) -> bool {
    if body_len < 0x80 {
        len_byte == body_len as u8
    } else if body_len <= 0xff {
        len_byte == 0x81
    } else if body_len <= 0xffff {
        len_byte == 0x82
    } else if body_len <= 0xff_ffff {
        len_byte == 0x83
    } else {
        len_byte == 0x84
    }
}

fn append_octet_string_payload(tlv: &[u8], out: &mut Vec<u8>) -> Result<(), SignatureCheck> {
    let (tag, body, consumed) = split_der_tlv(tlv).ok_or_else(malformed)?;
    if tag != [0x04] || consumed != tlv.len() {
        return Err(malformed());
    }
    if out.len().saturating_add(body.len()) > MAX_CMS_BYTES {
        return Err(unsupported("CMS input exceeds the size limit"));
    }
    out.extend_from_slice(body);
    Ok(())
}

fn split_der_tlv(input: &[u8]) -> Option<(&[u8], &[u8], usize)> {
    let (tag, _, tag_len) = parse_ber_tag(input).ok()?;
    let rest = &input[tag_len..];
    let &len_byte = rest.first()?;
    let (body_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, tag_len + 1)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < 1 + count {
            return None;
        }
        let mut val = 0usize;
        for &b in &rest[1..1 + count] {
            val = (val << 8) | (b as usize);
        }
        (val, tag_len + 1 + count)
    };
    let end = header_len.checked_add(body_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], end))
}

fn iter_der_children(mut body: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut children = Vec::new();
    while !body.is_empty() {
        let (tag, child_body, consumed) = split_der_tlv(body)?;
        children.push((tag, child_body));
        body = &body[consumed..];
    }
    Some(children)
}

/// Extract each `SignerInfo`'s original `signedAttrs` bytes with the `[0]` IMPLICIT tag
/// replaced by `SET OF` (`0x31`), preserving original attribute order for fallback verification.
fn extract_raw_signed_attrs(der_content_info: &[u8]) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    let Some((ci_tag, ci_body, _)) = split_der_tlv(der_content_info) else {
        return result;
    };
    if ci_tag != [0x30] {
        return result;
    }
    let Some(ci_children) = iter_der_children(ci_body) else {
        return result;
    };
    let Some((_, explicit_content)) = ci_children.get(1).filter(|(tag, _)| *tag == [0xa0]) else {
        return result;
    };
    let Some((sd_tag, sd_body, _)) = split_der_tlv(explicit_content) else {
        return result;
    };
    if sd_tag != [0x30] {
        return result;
    }
    let Some(sd_children) = iter_der_children(sd_body) else {
        return result;
    };
    let Some((_, signer_infos_body)) = sd_children.last().filter(|(tag, _)| *tag == [0x31]) else {
        return result;
    };
    let Some(signer_infos) = iter_der_children(signer_infos_body) else {
        return result;
    };
    for (si_tag, si_body) in signer_infos {
        if si_tag != [0x30] {
            continue;
        }
        let Some(si_fields) = iter_der_children(si_body) else {
            continue;
        };
        if let Some((_, attrs_body)) = si_fields.get(3).filter(|(tag, _)| *tag == [0xa0])
            && let Ok(encoded) = encode_der_tlv(&[0x31], attrs_body)
        {
            result.push(encoded);
        }
    }
    result
}

#[derive(Sequence)]
struct AlgorithmProtection {
    digest_algorithm: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT")]
    signature_algorithm: AlgorithmIdentifierOwned,
}

/// Cryptographically verified CMS signer certificate and extracted chain intermediates.
pub struct VerifiedSigner<'a> {
    /// Parsed signer X.509 certificate.
    pub cert: &'a Certificate,
    /// Raw DER bytes of the signer certificate.
    pub certificate: Vec<u8>,
    /// Raw DER bytes of any auxiliary embedded certificates.
    pub intermediates: Vec<Vec<u8>>,
    /// Whether an ESS `signing-certificate` / `signing-certificate-v2` binding was present.
    pub has_certificate_binding: bool,
}

/// Verify a CMS `SignerInfo` against the supplied content slices.
pub fn verify_signer<'a>(
    decoded: &'a DecodedSignedData,
    signer: &SignerInfo,
    content: &[&[u8]],
) -> Result<VerifiedSigner<'a>, SignatureCheck> {
    let data = &decoded.data;
    let valid_version = match signer.sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => {
            matches!(signer.version, CmsVersion::V1 | CmsVersion::V3)
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => signer.version == CmsVersion::V3,
    };
    if !valid_version
        || !valid_digest_params(&signer.digest_alg)
        || !data
            .digest_algorithms
            .iter()
            .any(|alg| alg.oid == signer.digest_alg.oid && valid_digest_params(alg))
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
            || !valid_digest_params(&protection.digest_algorithm)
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
    let der_attrs = attrs.to_der().map_err(|_| malformed())?;
    match verify_signature(signer, cert, &der_attrs) {
        Ok(()) => {}
        Err(SignatureCheck::Mismatch) => {
            let mut matched_raw = false;
            for raw in &decoded.raw_signed_attrs {
                if raw != &der_attrs && verify_signature(signer, cert, raw).is_ok() {
                    matched_raw = true;
                    break;
                }
            }
            if !matched_raw {
                return Err(SignatureCheck::Mismatch);
            }
        }
        Err(other) => return Err(other),
    }
    let has_certificate_binding = certificate_binding(attrs, cert, &certificate)?;

    Ok(VerifiedSigner {
        cert,
        certificate,
        intermediates,
        has_certificate_binding,
    })
}

/// Return the single attribute value matching `oid`, or `Err(malformed)` if duplicated.
pub fn attribute(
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

/// Return all attribute values matching `oid` across the given attribute set.
pub fn attribute_values(attrs: &Attributes, oid: ObjectIdentifier) -> Vec<&Any> {
    attrs
        .iter()
        .filter(|attribute| attribute.oid == oid)
        .flat_map(|attribute| attribute.values.iter())
        .collect()
}

fn certificate_der(cert: &Certificate) -> Result<Vec<u8>, SignatureCheck> {
    let bytes = cert.to_der().map_err(|_| malformed())?;
    if bytes.len() > MAX_CERTIFICATE_BYTES {
        return Err(unsupported("CMS certificate exceeds the size limit"));
    }
    Ok(bytes)
}

#[cfg(feature = "experimental-pqc")]
fn pqc_cms_min_digest_bits(oid: ObjectIdentifier) -> Option<u16> {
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
        // RFC 10073 / RFC 10082: Composite ML-DSA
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
    if let Some(min_bits) = pqc_cms_min_digest_bits(signature.oid) {
        if signature.parameters.is_some() {
            return Err(malformed());
        }
        let digest_bits = match digest {
            SHA256 | SHA3_256 | SHAKE128 => 256,
            SHA384 | SHA3_384 => 384,
            SHA512 | SHA3_512 | SHAKE256 => 512,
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
    if signature.oid == RSASSA_PSS {
        if signature.parameters.is_none() {
            return Err(malformed());
        }
    } else if signature.oid == RSA || signature.oid == expected.0 {
        if !null_or_absent(signature) {
            return Err(malformed());
        }
        algorithm.oid = expected.0;
    } else if signature.oid == EC_PUBLIC_KEY || signature.oid == expected.1 {
        if !null_or_absent(signature) {
            return Err(malformed());
        }
        algorithm.oid = expected.1;
        algorithm.parameters = None;
    } else {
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
    if let Some(value) = attribute(attrs, SIGNING_CERTIFICATE_V2)? {
        let binding: SigningCertificateV2 = value.decode_as().map_err(|_| malformed())?;
        let id = binding.certs.first().ok_or_else(malformed)?;
        let algorithm = match &id.algorithm {
            Some(algorithm) if valid_digest_params(algorithm) => algorithm.oid,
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
        return Ok(true);
    }
    // Legacy SHA-1 signingCertificate (v1) alone does not establish a strong digest
    // certificate binding, so return false rather than rejecting valid adbe.pkcs7.detached
    // signatures that carry it for backward compatibility.
    let _ = attribute(attrs, SIGNING_CERTIFICATE)?;
    Ok(false)
}

/// Validate algorithm parameters for supported digest algorithms.
pub fn valid_digest_params(algorithm: &AlgorithmIdentifierOwned) -> bool {
    if matches!(algorithm.oid, SHAKE128 | SHAKE256) {
        // RFC 8702 Section 2: parameters MUST be absent for id-shake128 / id-shake256.
        algorithm.parameters.is_none()
    } else {
        null_or_absent(algorithm)
    }
}

/// Return `true` when `algorithm.parameters` is absent or ASN.1 `NULL`.
pub fn null_or_absent(algorithm: &AlgorithmIdentifierOwned) -> bool {
    algorithm
        .parameters
        .as_ref()
        .is_none_or(|value| value.tag() == Tag::Null && value.value().is_empty())
}

/// Hash one or more byte slices using the SHA-2, SHA-3, or SHAKE algorithm identified by `oid`.
pub fn digest(oid: ObjectIdentifier, parts: &[&[u8]]) -> Result<Vec<u8>, SignatureCheck> {
    fn hash<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut digest = D::new();
        for bytes in parts {
            digest.update(bytes);
        }
        digest.finalize().to_vec()
    }
    fn xof<X: Default + Update + ExtendableOutput>(parts: &[&[u8]], len: usize) -> Vec<u8> {
        let mut hasher = X::default();
        for bytes in parts {
            hasher.update(bytes);
        }
        let mut out = vec![0u8; len];
        hasher.finalize_xof_into(&mut out);
        out
    }
    match oid {
        SHA256 => Ok(hash::<Sha256>(parts)),
        SHA384 => Ok(hash::<Sha384>(parts)),
        SHA512 => Ok(hash::<Sha512>(parts)),
        SHA3_256 => Ok(hash::<Sha3_256>(parts)),
        SHA3_384 => Ok(hash::<Sha3_384>(parts)),
        SHA3_512 => Ok(hash::<Sha3_512>(parts)),
        // RFC 8702 / RFC 9814 / RFC 9882 fixed output lengths for CMS/PKIX XOF digests.
        SHAKE128 => Ok(xof::<Shake128>(parts, 32)),
        SHAKE256 => Ok(xof::<Shake256>(parts, 64)),
        _ => Err(unsupported("expected a SHA-2, SHA-3, or SHAKE digest")),
    }
}

/// Return an unavailable check result for malformed CMS `SignedData`.
pub fn malformed() -> SignatureCheck {
    unavailable("malformed CMS SignedData")
}

/// Return an unsupported check result with `reason`.
pub fn unsupported(reason: &str) -> SignatureCheck {
    SignatureCheck::Unsupported(reason.into())
}

/// Return an unavailable check result with `reason`.
pub fn unavailable(reason: &str) -> SignatureCheck {
    SignatureCheck::Unavailable(reason.into())
}
