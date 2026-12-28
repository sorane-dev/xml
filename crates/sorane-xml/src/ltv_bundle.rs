// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-upload Long-Term Validation (LTV) evidence bundle & hash-only TSA upgrade request helpers.
//!
//! Core bundle types and RFC 3161 `TimeStampReq` builders live in [`sorane_trust::ltv_bundle`].
//! This module re-exports them and augments [`build_ltv_upgrade_request`] with XMLDSig
//! `<X509Certificate>` and `<SignatureValue>` digest extraction.

pub use sorane_trust::ltv_bundle::{
    LtvEvidenceBundle, LtvUpgradeRequest, build_sha256_timestamp_req_der,
};

use sorane_trust::{decode_standard_base64, sha256_hex};

use crate::{
    error::GovXmlError,
    xml_util::{PreparedXml, XmlParseOptions},
};

/// Extract a zero-upload [`LtvUpgradeRequest`] from raw XML, ZIP, or PDF bytes.
pub fn build_ltv_upgrade_request(document_bytes: &[u8]) -> Result<LtvUpgradeRequest, GovXmlError> {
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

    Ok(LtvUpgradeRequest::from_document_bytes(
        document_bytes,
        certificate_sha256s,
        signature_value_sha256s,
    ))
}
