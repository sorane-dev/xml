// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-upload Long-Term Validation (LTV) evidence bundle & hash-only TSA upgrade request helpers.
//!
//! Enables clients to gather RFC 3161 timestamps and revocation evidence (CRLs / OCSP / AIA
//! intermediates) from same-origin portal proxies by transmitting only cryptographic SHA-256
//! digests—never document contents—and assembling a verifiable, self-contained LTV evidence bundle.

use serde::{Deserialize, Serialize};

use crate::{
    disarm::sha256_hex,
    error::GovXmlError,
    xml_util::{PreparedXml, XmlParseOptions},
};

/// Minimal hash-only payload sent by a client to a same-origin TSA / revocation proxy.
/// Contains zero document plaintext or PII.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtvUpgradeRequest {
    /// Lowercase hex SHA-256 of the original signed document bytes.
    pub document_sha256: String,
    /// Lowercase hex SHA-256 hashes of embedded `<X509Certificate>` DER blobs (when XML).
    pub certificate_sha256s: Vec<String>,
    /// Lowercase hex SHA-256 hashes of `<SignatureValue>` text content (when XML).
    pub signature_value_sha256s: Vec<String>,
    /// Minimal RFC 3161 SHA-256 `TimeStampReq` DER (Base64) over `document_sha256`.
    pub document_tsq_der_base64: String,
}

/// Self-contained LTV evidence bundle binding offline validation artifacts to a document SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtvEvidenceBundle {
    /// Bundle format schema version (`1`).
    pub version: u32,
    /// Lowercase hex SHA-256 of the bound original document bytes.
    pub document_sha256: String,
    /// UTC Unix timestamp when this evidence bundle was assembled.
    pub assembled_at_unix: u64,
    /// Optional TSA responder identifier used to obtain `tsa_responses_base64`.
    pub tsa_id: Option<String>,
    /// Base64-encoded RFC 3161 `TimeStampResp` DER blobs.
    pub tsa_responses_base64: Vec<String>,
    /// Base64-encoded X.509 CRL DER blobs.
    pub crls_base64: Vec<String>,
    /// Base64-encoded RFC 6960 OCSP response DER blobs.
    pub ocsp_responses_base64: Vec<String>,
    /// Base64-encoded X.509 intermediate CA DER blobs (AIA).
    pub intermediates_base64: Vec<String>,
}

const MAX_LTV_BUNDLE_JSON_BYTES: usize = 32 * 1024 * 1024;
const MAX_LTV_BUNDLE_ITEMS_PER_TYPE: usize = 32;
const MAX_LTV_BUNDLE_BYTES_PER_TYPE: usize = 16 * 1024 * 1024;

impl LtvEvidenceBundle {
    /// Parse and validate an [`LtvEvidenceBundle`] from raw JSON bytes (`version == 1`).
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, GovXmlError> {
        if bytes.len() > MAX_LTV_BUNDLE_JSON_BYTES {
            return Err(GovXmlError::SizeLimit(format!(
                "LTV evidence bundle JSON exceeds {MAX_LTV_BUNDLE_JSON_BYTES} bytes"
            )));
        }
        let bundle: Self = serde_json::from_slice(bytes).map_err(|err| {
            GovXmlError::CertificateValidation(format!("invalid LTV evidence bundle JSON: {err}"))
        })?;
        if bundle.version != 1 {
            return Err(GovXmlError::CertificateValidation(format!(
                "unsupported LTV evidence bundle version: {}",
                bundle.version
            )));
        }
        if bundle.document_sha256.len() != 64
            || !bundle
                .document_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(GovXmlError::CertificateValidation(
                "LTV evidence bundle document_sha256 must be a 64-character hex SHA-256 digest"
                    .to_string(),
            ));
        }
        for (label, len) in [
            ("TSA response", bundle.tsa_responses_base64.len()),
            ("CRL", bundle.crls_base64.len()),
            ("OCSP response", bundle.ocsp_responses_base64.len()),
            (
                "intermediate certificate",
                bundle.intermediates_base64.len(),
            ),
        ] {
            if len > MAX_LTV_BUNDLE_ITEMS_PER_TYPE {
                return Err(GovXmlError::SizeLimit(format!(
                    "LTV bundle contains too many {label} entries ({len} > {MAX_LTV_BUNDLE_ITEMS_PER_TYPE})"
                )));
            }
        }
        Ok(bundle)
    }

    /// Verify that `document_bytes` matches this bundle's cryptographic `document_sha256` binding.
    pub fn verify_document_binding(&self, document_bytes: &[u8]) -> bool {
        self.version == 1
            && self
                .document_sha256
                .eq_ignore_ascii_case(&sha256_hex(document_bytes))
    }

    /// Decode Base64-encoded X.509 CRL DER blobs from this bundle.
    pub fn decoded_crls(&self) -> Result<Vec<Vec<u8>>, GovXmlError> {
        decode_base64_der_list(&self.crls_base64, "CRL")
    }

    /// Decode Base64-encoded RFC 6960 OCSP response DER blobs from this bundle.
    pub fn decoded_ocsp_responses(&self) -> Result<Vec<Vec<u8>>, GovXmlError> {
        decode_base64_der_list(&self.ocsp_responses_base64, "OCSP response")
    }

    /// Decode Base64-encoded X.509 intermediate CA DER blobs from this bundle.
    pub fn decoded_intermediates(&self) -> Result<Vec<Vec<u8>>, GovXmlError> {
        decode_base64_der_list(&self.intermediates_base64, "intermediate certificate")
    }

    /// Decode Base64-encoded RFC 3161 `TimeStampResp` DER blobs from this bundle.
    pub fn decoded_tsa_responses(&self) -> Result<Vec<Vec<u8>>, GovXmlError> {
        decode_base64_der_list(&self.tsa_responses_base64, "TSA response")
    }
}

fn decode_base64_der_list(items: &[String], label: &str) -> Result<Vec<Vec<u8>>, GovXmlError> {
    if items.len() > MAX_LTV_BUNDLE_ITEMS_PER_TYPE {
        return Err(GovXmlError::SizeLimit(format!(
            "LTV bundle contains too many {label} entries ({} > {MAX_LTV_BUNDLE_ITEMS_PER_TYPE})",
            items.len()
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    let mut total_bytes = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let clean: String = item.chars().filter(|c| !c.is_whitespace()).collect();
        if clean.is_empty() {
            return Err(GovXmlError::CertificateValidation(format!(
                "LTV bundle {label} entry #{idx} is empty"
            )));
        }
        let der = decode_standard_base64(&clean).ok_or_else(|| {
            GovXmlError::CertificateValidation(format!(
                "LTV bundle {label} entry #{idx} is not valid Base64"
            ))
        })?;
        total_bytes = total_bytes
            .checked_add(der.len())
            .filter(|&n| n <= MAX_LTV_BUNDLE_BYTES_PER_TYPE)
            .ok_or_else(|| {
                GovXmlError::SizeLimit(format!(
                    "LTV bundle {label} entries exceed {MAX_LTV_BUNDLE_BYTES_PER_TYPE} bytes"
                ))
            })?;
        out.push(der);
    }
    Ok(out)
}

/// Build a minimal DER-encoded RFC 3161 `TimeStampReq` (v1, SHA-256 `2.16.840.1.101.3.4.2.1`,
/// `certReq = TRUE`) for a raw 32-byte SHA-256 digest without external ASN.1 dependencies.
pub fn build_sha256_timestamp_req_der(sha256_digest: &[u8; 32]) -> Vec<u8> {
    // MessageImprint ::= SEQUENCE {
    //   hashAlgorithm AlgorithmIdentifier { OID 2.16.840.1.101.3.4.2.1, NULL },
    //   hashedMessage OCTET STRING (32 bytes)
    // }
    const SHA256_ALG_ID: &[u8] = &[
        0x30, 0x0d, // SEQUENCE (13)
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // OID sha256
        0x05, 0x00, // NULL
    ];
    let mut msg_imprint = Vec::with_capacity(2 + SHA256_ALG_ID.len() + 2 + 32);
    msg_imprint.push(0x30);
    msg_imprint.push((SHA256_ALG_ID.len() + 2 + 32) as u8);
    msg_imprint.extend_from_slice(SHA256_ALG_ID);
    msg_imprint.push(0x04);
    msg_imprint.push(32);
    msg_imprint.extend_from_slice(sha256_digest);

    // TimeStampReq ::= SEQUENCE { version INTEGER(1), messageImprint, certReq BOOLEAN TRUE }
    const VERSION_1: &[u8] = &[0x02, 0x01, 0x01];
    const CERT_REQ_TRUE: &[u8] = &[0x01, 0x01, 0xff];
    let inner_len = VERSION_1.len() + msg_imprint.len() + CERT_REQ_TRUE.len();
    let mut der = Vec::with_capacity(2 + inner_len);
    der.push(0x30);
    der.push(inner_len as u8);
    der.extend_from_slice(VERSION_1);
    der.extend_from_slice(&msg_imprint);
    der.extend_from_slice(CERT_REQ_TRUE);
    der
}

/// Extract a zero-upload [`LtvUpgradeRequest`] from raw XML, ZIP, or PDF bytes.
pub fn build_ltv_upgrade_request(document_bytes: &[u8]) -> Result<LtvUpgradeRequest, GovXmlError> {
    let doc_hash_hex = sha256_hex(document_bytes);
    let mut digest = [0u8; 32];
    for (i, chunk) in doc_hash_hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        let s = std::str::from_utf8(chunk).unwrap_or("00");
        digest[i] = u8::from_str_radix(s, 16).unwrap_or(0);
    }
    let tsq_der = build_sha256_timestamp_req_der(&digest);
    let document_tsq_der_base64 = crate::pipeline::base64_encode(&tsq_der);

    let mut certificate_sha256s = Vec::new();
    let mut signature_value_sha256s = Vec::new();

    if crate::xml_util::looks_like_xml(document_bytes)
        && let Ok(prepared) =
            PreparedXml::from_bytes_with_options(document_bytes, XmlParseOptions::default())
        && let Ok(parsed) = prepared.parse_with_options(document_bytes, XmlParseOptions::default())
    {
        for node in parsed.doc.descendants().filter(|n| n.is_element()) {
            match node.tag_name().name() {
                "X509Certificate" => {
                    if let Some(b64) = node.text() {
                        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                        if !clean.is_empty()
                            && let Some(der) = decode_standard_base64(&clean)
                        {
                            let h = sha256_hex(&der);
                            if !certificate_sha256s.contains(&h) {
                                certificate_sha256s.push(h);
                            }
                        }
                    }
                }
                "SignatureValue" => {
                    if let Some(val) = node.text() {
                        let clean: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                        if !clean.is_empty() {
                            signature_value_sha256s.push(sha256_hex(clean.as_bytes()));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(LtvUpgradeRequest {
        document_sha256: doc_hash_hex,
        certificate_sha256s,
        signature_value_sha256s,
        document_tsq_der_base64,
    })
}

fn decode_standard_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
