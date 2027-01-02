// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-upload Long-Term Validation (LTV) evidence bundle & hash-only TSA upgrade request helpers.
//!
//! Core bundle types and RFC 3161 `TimeStampReq` builders live in [`sorane_trust::ltv_bundle`].
//! This module re-exports them and augments [`build_ltv_upgrade_request`] with certificate and
//! signature-value digest extraction across standalone XML, ZIP/ASiC packages (XMLDSig/XAdES and
//! detached CAdES `.p7s`), and signed PDFs (PAdES).

pub use sorane_trust::ltv_bundle::{
    LtvEvidenceBundle, LtvUpgradeRequest, build_sha256_timestamp_req_der,
};

use sorane_trust::{decode_standard_base64, sha256_hex};

use crate::{
    error::GovXmlError,
    xml_util::{PreparedXml, XmlParseOptions},
};

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn collect_xml_ltv_hashes(
    xml_bytes: &[u8],
    certificate_sha256s: &mut Vec<String>,
    signature_value_sha256s: &mut Vec<String>,
) {
    if crate::xml_util::looks_like_xml(xml_bytes)
        && let Ok(prepared) =
            PreparedXml::from_bytes_with_options(xml_bytes, XmlParseOptions::default())
        && let Ok(parsed) = prepared.parse_with_options(xml_bytes, XmlParseOptions::default())
    {
        for node in parsed.doc.descendants().filter(|n| n.is_element()) {
            match node.tag_name().name() {
                "X509Certificate" => {
                    if let Some(b64) = node.text() {
                        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                        if !clean.is_empty()
                            && let Some(der) = decode_standard_base64(&clean)
                        {
                            push_unique(certificate_sha256s, sha256_hex(&der));
                        }
                    }
                }
                "SignatureValue" => {
                    if let Some(val) = node.text() {
                        let clean: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                        if !clean.is_empty() {
                            push_unique(signature_value_sha256s, sha256_hex(clean.as_bytes()));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(feature = "signature-verification")]
fn collect_cms_ltv_hashes(
    cms_bytes: &[u8],
    certificate_sha256s: &mut Vec<String>,
    signature_value_sha256s: &mut Vec<String>,
) {
    use der::Encode;

    if let Ok(decoded) = crate::signature::cms::decode_signed_data(cms_bytes, false) {
        if let Some(certs) = &decoded.certificates {
            for choice in certs.0.iter() {
                if let Ok(der) = choice.to_der() {
                    push_unique(certificate_sha256s, sha256_hex(&der));
                }
            }
        }
        for signer in decoded.signer_infos.0.iter() {
            let sig_bytes = signer.signature.as_bytes();
            if !sig_bytes.is_empty() {
                push_unique(signature_value_sha256s, sha256_hex(sig_bytes));
            }
        }
    }
}

/// Extract a zero-upload [`LtvUpgradeRequest`] from raw XML, ZIP/ASiC, or PDF bytes.
pub fn build_ltv_upgrade_request(document_bytes: &[u8]) -> Result<LtvUpgradeRequest, GovXmlError> {
    let mut certificate_sha256s = Vec::new();
    let mut signature_value_sha256s = Vec::new();

    #[cfg(feature = "zip")]
    if crate::zip::is_zip_bytes(document_bytes) {
        if let Ok(archive) = crate::zip::ZipArchive::open(document_bytes) {
            let mut remaining_budget = crate::zip::MAX_TOTAL_BYTES;
            for entry in archive.entries() {
                let lower = entry.name.to_ascii_lowercase();
                if lower.ends_with(".xml") || lower.ends_with(".xtx") {
                    if entry.uncompressed_size <= crate::xml_util::DEFAULT_MAX_XML_BYTES
                        && let Ok(entry_bytes) =
                            archive.read_entry_info_with_budget(entry, &mut remaining_budget)
                    {
                        collect_xml_ltv_hashes(
                            &entry_bytes,
                            &mut certificate_sha256s,
                            &mut signature_value_sha256s,
                        );
                    }
                } else {
                    #[cfg(feature = "signature-verification")]
                    if lower.ends_with(".p7s")
                        && entry.uncompressed_size <= crate::signature::cms::MAX_CMS_BYTES
                        && let Ok(entry_bytes) =
                            archive.read_entry_info_with_budget(entry, &mut remaining_budget)
                    {
                        collect_cms_ltv_hashes(
                            &entry_bytes,
                            &mut certificate_sha256s,
                            &mut signature_value_sha256s,
                        );
                    }
                }
            }
        }
        return Ok(LtvUpgradeRequest::from_document_bytes(
            document_bytes,
            certificate_sha256s,
            signature_value_sha256s,
        ));
    }

    #[cfg(feature = "pdf-signature-verification")]
    if crate::is_pdf_bytes(document_bytes) {
        if let Ok(reports) = crate::signature::pdf::verify_pdf_signatures(
            document_bytes,
            crate::signature::SignatureValidation::default(),
        ) {
            for report in reports {
                if let Some(fp) = report.matching_certificate_sha256 {
                    push_unique(&mut certificate_sha256s, fp);
                }
                for cert in report.embedded_certificates {
                    push_unique(&mut certificate_sha256s, cert.sha256);
                }
            }
        }
        return Ok(LtvUpgradeRequest::from_document_bytes(
            document_bytes,
            certificate_sha256s,
            signature_value_sha256s,
        ));
    }

    collect_xml_ltv_hashes(
        document_bytes,
        &mut certificate_sha256s,
        &mut signature_value_sha256s,
    );

    Ok(LtvUpgradeRequest::from_document_bytes(
        document_bytes,
        certificate_sha256s,
        signature_value_sha256s,
    ))
}
