// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the signer certificate digest in signed XAdES properties.

use super::{
    SignatureCheck, XmlReferenceCheck, XmlReferenceTarget, attr, child_elements, decode_base64,
    required_child, unavailable, unsupported,
};
use crate::signature::{
    cms::MAX_CMS_BYTES,
    pki::{
        MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES, MAX_TOTAL_TRUST_INPUT_BYTES,
        MAX_TRUST_INPUTS_PER_TYPE, TimestampValidator,
    },
    timestamp::{TimestampEvidence, verify_timestamp_token},
};
use crate::xml_util::XMLDSIG_NS;
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{Document, NodeId};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};

const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const XADES_NAMESPACES: &[&str] = &[
    "http://uri.etsi.org/01903/v1.1.1#",
    "http://uri.etsi.org/01903/v1.2.2#",
    "http://uri.etsi.org/01903/v1.3.2#",
    "http://uri.etsi.org/01903/v1.4.1#",
];

/// XAdES long-term validation (LTV) profile and embedded validation material summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XadesLtvInfo {
    /// Detected XAdES profile (`XAdES-B`, `XAdES-T`, `XAdES-C`, `XAdES-XL`, `XAdES-A`).
    pub profile: String,
    /// Number of `<EncapsulatedX509Certificate>` entries found in `<CertificateValues>`.
    pub certificate_values_count: usize,
    /// Number of `<EncapsulatedCRLValue>` entries found in `<RevocationValues>/<CRLValues>`.
    pub crl_values_count: usize,
    /// Number of `<EncapsulatedOCSPValue>` entries found in `<RevocationValues>/<OCSPValues>`.
    pub ocsp_values_count: usize,
    /// Number of `<ArchiveTimeStamp>` elements found (XAdES 1.3.2 or 1.4.1).
    pub archive_timestamps_count: usize,
}

#[derive(Default)]
pub(super) struct EmbeddedLtvEvidence {
    pub(super) certificates: Vec<Vec<u8>>,
    pub(super) crls: Vec<Vec<u8>>,
    pub(super) ocsp_responses: Vec<Vec<u8>>,
}

impl EmbeddedLtvEvidence {
    pub(super) fn is_empty(&self) -> bool {
        self.certificates.is_empty() && self.crls.is_empty() && self.ocsp_responses.is_empty()
    }
}

struct BindingProperty<'a> {
    qualifying: NodeId,
    signed_properties: NodeId,
    namespace: &'a str,
    value: NodeId,
}

fn qualifying_properties<'a>(
    doc: &'a Document<'_>,
    signature: NodeId,
) -> impl Iterator<Item = (NodeId, &'a str)> + 'a {
    doc.child_elements_by_name_ns(signature, XMLDSIG_NS, "Object")
        .into_iter()
        .flat_map(|object| child_elements(doc, object))
        .filter_map(|qualifying| {
            let elem = doc.element(qualifying)?;
            let ns = elem.name.namespace_uri.as_deref()?;
            (XADES_NAMESPACES.contains(&ns) && elem.matches_name_ns(ns, "QualifyingProperties"))
                .then_some((qualifying, ns))
        })
}

pub(super) fn bind_signer<'a>(
    doc: &Document<'_>,
    signature: NodeId,
    references: impl Iterator<Item = (NodeId, &'a XmlReferenceCheck)>,
    matching: &mut Vec<Vec<u8>>,
) -> Option<SignatureCheck> {
    let mut v2_props = Vec::new();
    let mut v1_props = Vec::new();
    for (qualifying, ns) in qualifying_properties(doc, signature) {
        for properties in doc.child_elements_by_name_ns(qualifying, ns, "SignedProperties") {
            for signed_signature in
                doc.child_elements_by_name_ns(properties, ns, "SignedSignatureProperties")
            {
                for node in child_elements(doc, signed_signature) {
                    let Some(elem) = doc.element(node) else {
                        continue;
                    };
                    if elem.matches_name_ns(ns, "SigningCertificateV2") {
                        v2_props.push(BindingProperty {
                            qualifying,
                            signed_properties: properties,
                            namespace: ns,
                            value: node,
                        });
                    } else if elem.matches_name_ns(ns, "SigningCertificate") {
                        v1_props.push(BindingProperty {
                            qualifying,
                            signed_properties: properties,
                            namespace: ns,
                            value: node,
                        });
                    }
                }
            }
        }
    }
    let property = if !v2_props.is_empty() {
        if v2_props.len() > 1 {
            return Some(unavailable(
                "multiple XAdES SigningCertificateV2 properties",
            ));
        }
        v2_props.pop()?
    } else if !v1_props.is_empty() {
        if v1_props.len() > 1 {
            return Some(unavailable("multiple XAdES signing certificate properties"));
        }
        v1_props.pop()?
    } else {
        return None;
    };
    let check = bind_property(doc, signature, property, references, matching);
    Some(check.unwrap_or_else(|check| check))
}

fn bind_property<'a>(
    doc: &Document<'_>,
    signature: NodeId,
    property: BindingProperty<'_>,
    mut references: impl Iterator<Item = (NodeId, &'a XmlReferenceCheck)>,
    matching: &mut Vec<Vec<u8>>,
) -> Result<SignatureCheck, SignatureCheck> {
    let signature_id = attr(doc, signature, "Id");
    let ns = property.namespace;
    let target = attr(doc, property.qualifying, "Target")
        .and_then(|uri| uri.strip_prefix('#'))
        .and_then(|fragment| percent_decode_str(fragment).decode_utf8().ok());
    if signature_id.is_none() || signature_id != target.as_deref() {
        return Err(unavailable(
            "XAdES qualifying properties do not identify this signature",
        ));
    }

    let id = attr(doc, property.signed_properties, "Id")
        .ok_or_else(|| unavailable("XAdES SignedProperties has no Id"))?;
    let covered = references.any(|(node, report)| {
        attr(doc, node, "Type") == Some(SIGNED_PROPERTIES_TYPE)
            && report.digest == SignatureCheck::Match
            && matches!(&report.target, Some(XmlReferenceTarget::Element {
                id: target_id,
                local_name,
                namespace,
            }) if target_id == id && local_name == "SignedProperties" && namespace.as_deref() == Some(ns))
    });
    if !covered {
        return Err(unavailable(
            "XAdES signer certificate is outside verified SignedProperties",
        ));
    }
    let is_v2 = doc
        .element(property.value)
        .is_some_and(|elem| elem.matches_name_ns(ns, "SigningCertificateV2"));

    let cert = doc
        .child_elements_by_name_ns(property.value, ns, "Cert")
        .into_iter()
        .next()
        .ok_or_else(|| unavailable("XAdES SigningCertificate has no certificate reference"))?;
    let digests = doc.child_elements_by_name_ns(cert, ns, "CertDigest");
    let [digest] = digests.as_slice() else {
        return Err(unavailable("expected one XAdES signer certificate digest"));
    };
    let method = required_child(doc, *digest, "DigestMethod")?;
    let value = required_child(doc, *digest, "DigestValue")?;
    if child_elements(doc, method).next().is_some() {
        return Err(unsupported("XAdES certificate digest parameters"));
    }
    let expected = decode_base64(doc, value, 256)?;
    match attr(doc, method, "Algorithm") {
        Some("http://www.w3.org/2001/04/xmlenc#sha256") => {
            select_matching::<Sha256>(matching, &expected)
        }
        Some("http://www.w3.org/2001/04/xmldsig-more#sha384") => {
            select_matching::<Sha384>(matching, &expected)
        }
        Some("http://www.w3.org/2001/04/xmlenc#sha512") => {
            select_matching::<Sha512>(matching, &expected)
        }
        Some("http://www.w3.org/2007/05/xmldsig-more#sha3-256") => {
            select_matching::<Sha3_256>(matching, &expected)
        }
        Some("http://www.w3.org/2007/05/xmldsig-more#sha3-384") => {
            select_matching::<Sha3_384>(matching, &expected)
        }
        Some("http://www.w3.org/2007/05/xmldsig-more#sha3-512") => {
            select_matching::<Sha3_512>(matching, &expected)
        }
        Some(_) if !is_v2 => return Err(unsupported("legacy XAdES SigningCertificate property")),
        Some(uri) => return Err(unsupported(format!("XAdES certificate digest {uri}"))),
        None => return Err(unavailable("missing XAdES certificate digest algorithm")),
    }?;
    Ok(if matching.is_empty() {
        SignatureCheck::Mismatch
    } else {
        SignatureCheck::Match
    })
}

fn select_matching<D: Digest>(
    matching: &mut Vec<Vec<u8>>,
    expected: &[u8],
) -> Result<(), SignatureCheck> {
    if expected.len() != <D as Digest>::output_size() {
        return Err(unavailable(
            "incorrect XAdES signer certificate digest length",
        ));
    }
    matching.retain(|der| D::digest(der).as_slice() == expected);
    Ok(())
}

const MAX_TIMESTAMPS: usize = 8;
const MAX_TIMESTAMP_BASE64_BYTES: usize = 2 * MAX_CMS_BYTES;
const MAX_CANONICAL_SIGNATURE_VALUE_BYTES: usize = 128 * 1024;

pub(super) fn timestamps(
    doc: &Document<'_>,
    signature: NodeId,
    validator: Option<&TimestampValidator>,
) -> Vec<TimestampEvidence> {
    let mut reports = Vec::new();
    for (qualifying, ns) in qualifying_properties(doc, signature) {
        for unsigned in doc.child_elements_by_name_ns(qualifying, ns, "UnsignedProperties") {
            for properties in
                doc.child_elements_by_name_ns(unsigned, ns, "UnsignedSignatureProperties")
            {
                for node in doc.child_elements_by_name_ns(properties, ns, "SignatureTimeStamp") {
                    if reports.len() == MAX_TIMESTAMPS {
                        reports.push(TimestampEvidence::failed(unsupported(
                            "too many XAdES timestamps",
                        )));
                        return reports;
                    }
                    let checked = check_timestamp(doc, signature, qualifying, node, ns, validator);
                    reports.push(checked.unwrap_or_else(TimestampEvidence::failed));
                }
            }
        }
    }
    reports
}

fn check_timestamp(
    doc: &Document<'_>,
    signature: NodeId,
    qualifying: NodeId,
    node: NodeId,
    ns: &str,
    validator: Option<&TimestampValidator>,
) -> Result<TimestampEvidence, SignatureCheck> {
    let target = attr(doc, qualifying, "Target")
        .and_then(|uri| uri.strip_prefix('#'))
        .and_then(|id| percent_decode_str(id).decode_utf8().ok());
    if target.is_none() || target.as_deref() != attr(doc, signature, "Id") {
        return Err(unavailable(
            "XAdES timestamp properties do not identify this signature",
        ));
    }
    let methods = doc.child_elements_by_name_ns(node, XMLDSIG_NS, "CanonicalizationMethod");
    let tokens = doc.child_elements_by_name_ns(node, ns, "EncapsulatedTimeStamp");
    if tokens.len() != 1
        || methods.len() > 1
        || child_elements(doc, node).count() != tokens.len() + methods.len()
    {
        return Err(unsupported(
            "expected one encapsulated XAdES timestamp over SignatureValue",
        ));
    }
    if attr(doc, tokens[0], "Encoding")
        .is_some_and(|encoding| encoding != "http://uri.etsi.org/01903/v1.2.2#DER")
    {
        return Err(unsupported("XAdES timestamp encoding"));
    }
    let token = decode_base64(doc, tokens[0], MAX_TIMESTAMP_BASE64_BYTES)?;
    let (mode, prefixes) = methods.first().map_or_else(
        || Ok((C14nMode::Inclusive, Vec::new())),
        |method| super::canonicalization_parameters(doc, *method),
    )?;
    let value = required_child(doc, signature, "SignatureValue")?;
    let mut sink = SignatureValueSink::default();
    canonicalize_doc_to(
        doc,
        mode,
        Some(&bergshamra_xml::NodeSet::tree_with_comments(value, doc)),
        &prefixes,
        &mut sink,
    )
    .map_err(|_| unavailable("could not canonicalize timestamped SignatureValue"))?;
    if sink.overflow {
        return Err(unavailable(
            "canonical SignatureValue exceeds the size limit",
        ));
    }
    Ok(verify_timestamp_token(&token, &sink.bytes, validator))
}

#[derive(Default)]
struct SignatureValueSink {
    bytes: Vec<u8>,
    overflow: bool,
}

impl C14nSink for SignatureValueSink {
    fn write(&mut self, bytes: &[u8]) {
        if self.bytes.len().saturating_add(bytes.len()) > MAX_CANONICAL_SIGNATURE_VALUE_BYTES {
            self.overflow = true;
        }
        if !self.overflow {
            self.bytes.extend_from_slice(bytes);
        }
    }
}

fn is_xades_element(doc: &Document<'_>, node: NodeId, local_name: &str) -> bool {
    let Some(elem) = doc.element(node) else {
        return false;
    };
    elem.name
        .namespace_uri
        .as_deref()
        .is_some_and(|ns| XADES_NAMESPACES.contains(&ns) && elem.matches_name_ns(ns, local_name))
}

fn collect_certificate_values(
    doc: &Document<'_>,
    container: NodeId,
    evidence: &mut EmbeddedLtvEvidence,
    total_bytes: &mut usize,
    count: &mut usize,
) {
    for node in child_elements(doc, container) {
        if !is_xades_element(doc, node, "EncapsulatedX509Certificate") {
            continue;
        }
        *count += 1;
        if evidence.certificates.len() >= MAX_TRUST_INPUTS_PER_TYPE {
            continue;
        }
        if let Ok(der) = decode_base64(doc, node, MAX_CERTIFICATE_BYTES.saturating_mul(2))
            && der.len() <= MAX_CERTIFICATE_BYTES
            && total_bytes.saturating_add(der.len()) <= MAX_TOTAL_TRUST_INPUT_BYTES
            && !evidence
                .certificates
                .iter()
                .any(|existing| existing == &der)
        {
            *total_bytes = total_bytes.saturating_add(der.len());
            evidence.certificates.push(der);
        }
    }
}

fn collect_revocation_values(
    doc: &Document<'_>,
    container: NodeId,
    evidence: &mut EmbeddedLtvEvidence,
    total_bytes: &mut usize,
    crl_count: &mut usize,
    ocsp_count: &mut usize,
) {
    let max_b64 = MAX_REVOCATION_EVIDENCE_BYTES.saturating_mul(2);
    for section in child_elements(doc, container) {
        if is_xades_element(doc, section, "CRLValues") {
            for item in child_elements(doc, section) {
                if !is_xades_element(doc, item, "EncapsulatedCRLValue") {
                    continue;
                }
                *crl_count += 1;
                if evidence.crls.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    continue;
                }
                if let Ok(der) = decode_base64(doc, item, max_b64)
                    && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
                    && total_bytes.saturating_add(der.len()) <= MAX_TOTAL_TRUST_INPUT_BYTES
                    && !evidence.crls.iter().any(|existing| existing == &der)
                {
                    *total_bytes = total_bytes.saturating_add(der.len());
                    evidence.crls.push(der);
                }
            }
        } else if is_xades_element(doc, section, "OCSPValues") {
            for item in child_elements(doc, section) {
                if !is_xades_element(doc, item, "EncapsulatedOCSPValue") {
                    continue;
                }
                *ocsp_count += 1;
                if evidence.ocsp_responses.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    continue;
                }
                if let Ok(der) = decode_base64(doc, item, max_b64)
                    && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
                    && total_bytes.saturating_add(der.len()) <= MAX_TOTAL_TRUST_INPUT_BYTES
                    && !evidence
                        .ocsp_responses
                        .iter()
                        .any(|existing| existing == &der)
                {
                    *total_bytes = total_bytes.saturating_add(der.len());
                    evidence.ocsp_responses.push(der);
                }
            }
        }
    }
}

pub(super) fn extract_ltv(
    doc: &Document<'_>,
    signature: NodeId,
) -> (Option<XadesLtvInfo>, EmbeddedLtvEvidence) {
    let mut evidence = EmbeddedLtvEvidence::default();
    let mut total_bytes = 0usize;
    let mut has_qualifying = false;
    let mut has_signed_properties = false;
    let mut has_signature_timestamp = false;
    let mut has_complete_refs = false;
    let mut certificate_values_count = 0usize;
    let mut crl_values_count = 0usize;
    let mut ocsp_values_count = 0usize;
    let mut archive_timestamps_count = 0usize;

    let signature_id = attr(doc, signature, "Id");

    for (qualifying, ns) in qualifying_properties(doc, signature) {
        if let Some(target_attr) = attr(doc, qualifying, "Target") {
            let target = target_attr
                .strip_prefix('#')
                .and_then(|fragment| percent_decode_str(fragment).decode_utf8().ok());
            if signature_id.is_some() && target.as_deref() != signature_id {
                continue;
            }
        }
        has_qualifying = true;
        if !doc
            .child_elements_by_name_ns(qualifying, ns, "SignedProperties")
            .is_empty()
        {
            has_signed_properties = true;
        }
        for unsigned in doc.child_elements_by_name_ns(qualifying, ns, "UnsignedProperties") {
            for props in doc.child_elements_by_name_ns(unsigned, ns, "UnsignedSignatureProperties")
            {
                for child in child_elements(doc, props) {
                    if is_xades_element(doc, child, "SignatureTimeStamp") {
                        has_signature_timestamp = true;
                    } else if is_xades_element(doc, child, "CompleteCertificateRefs")
                        || is_xades_element(doc, child, "CompleteCertificateRefsV2")
                        || is_xades_element(doc, child, "CompleteRevocationRefs")
                        || is_xades_element(doc, child, "CompleteRevocationRefsV2")
                    {
                        has_complete_refs = true;
                    } else if is_xades_element(doc, child, "CertificateValues")
                        || is_xades_element(doc, child, "AttrAuthoritiesCertValues")
                    {
                        collect_certificate_values(
                            doc,
                            child,
                            &mut evidence,
                            &mut total_bytes,
                            &mut certificate_values_count,
                        );
                    } else if is_xades_element(doc, child, "RevocationValues")
                        || is_xades_element(doc, child, "AttributeRevocationValues")
                    {
                        collect_revocation_values(
                            doc,
                            child,
                            &mut evidence,
                            &mut total_bytes,
                            &mut crl_values_count,
                            &mut ocsp_values_count,
                        );
                    } else if is_xades_element(doc, child, "TimeStampValidationData") {
                        for nested in child_elements(doc, child) {
                            if is_xades_element(doc, nested, "CertificateValues") {
                                collect_certificate_values(
                                    doc,
                                    nested,
                                    &mut evidence,
                                    &mut total_bytes,
                                    &mut certificate_values_count,
                                );
                            } else if is_xades_element(doc, nested, "RevocationValues") {
                                collect_revocation_values(
                                    doc,
                                    nested,
                                    &mut evidence,
                                    &mut total_bytes,
                                    &mut crl_values_count,
                                    &mut ocsp_values_count,
                                );
                            }
                        }
                    } else if is_xades_element(doc, child, "ArchiveTimeStamp") {
                        archive_timestamps_count += 1;
                    }
                }
            }
        }
    }

    if !has_qualifying {
        return (None, evidence);
    }

    let profile = if archive_timestamps_count > 0 {
        "XAdES-A"
    } else if certificate_values_count > 0 || crl_values_count > 0 || ocsp_values_count > 0 {
        "XAdES-XL"
    } else if has_complete_refs {
        "XAdES-C"
    } else if has_signature_timestamp {
        "XAdES-T"
    } else if has_signed_properties {
        "XAdES-B"
    } else {
        return (None, evidence);
    };

    (
        Some(XadesLtvInfo {
            profile: profile.to_owned(),
            certificate_values_count,
            crl_values_count,
            ocsp_values_count,
            archive_timestamps_count,
        }),
        evidence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};

    fn run_bind(signed_sig_props_xml: &str, cert_der: &[u8]) -> Option<SignatureCheck> {
        let xml = format!(
            r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Id="sig1">
                <ds:SignedInfo>
                    <ds:Reference URI="#props1" Type="http://uri.etsi.org/01903#SignedProperties"/>
                </ds:SignedInfo>
                <ds:Object>
                    <xades:QualifyingProperties Target="#sig1">
                        <xades:SignedProperties Id="props1">
                            <xades:SignedSignatureProperties>{signed_sig_props_xml}</xades:SignedSignatureProperties>
                        </xades:SignedProperties>
                    </xades:QualifyingProperties>
                </ds:Object>
            </ds:Signature>"##
        );
        let doc = bergshamra_xml::uppsala::parse(&xml).unwrap();
        let sig = bergshamra_xml::XmlDocument::find_elements(&doc, XMLDSIG_NS, "Signature")[0];
        let ref_node = doc
            .descendants(sig)
            .into_iter()
            .find(|&id| {
                doc.element(id)
                    .is_some_and(|e| e.matches_name_ns(XMLDSIG_NS, "Reference"))
            })
            .unwrap();
        let ref_check = XmlReferenceCheck {
            uri: Some("#props1".into()),
            target: Some(XmlReferenceTarget::Element {
                id: "props1".into(),
                local_name: "SignedProperties".into(),
                namespace: Some("http://uri.etsi.org/01903/v1.3.2#".into()),
            }),
            excludes_containing_signature: false,
            digest: SignatureCheck::Match,
        };
        let mut matching = vec![cert_der.to_vec()];
        bind_signer(
            &doc,
            sig,
            std::iter::once((ref_node, &ref_check)),
            &mut matching,
        )
    }

    #[test]
    fn xades_v1_signing_certificate_accepts_sha256_and_rejects_sha1() {
        let cert_der = b"synthetic-der-cert-bytes";
        let digest_b64 = STANDARD.encode(Sha256::digest(cert_der));

        let v1_sha256 = format!(
            r##"<xades:SigningCertificate><xades:Cert><xades:CertDigest>
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue>{digest_b64}</ds:DigestValue>
            </xades:CertDigest></xades:Cert></xades:SigningCertificate>"##
        );
        assert_eq!(run_bind(&v1_sha256, cert_der), Some(SignatureCheck::Match));

        let v1_wrong = v1_sha256.replace(&digest_b64, &STANDARD.encode([0u8; 32]));
        assert_eq!(
            run_bind(&v1_wrong, cert_der),
            Some(SignatureCheck::Mismatch)
        );

        let v1_sha1 = r##"<xades:SigningCertificate><xades:Cert><xades:CertDigest>
                <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
                <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
            </xades:CertDigest></xades:Cert></xades:SigningCertificate>"##;
        assert!(matches!(
            run_bind(v1_sha1, cert_der),
            Some(SignatureCheck::Unsupported(_))
        ));
    }

    #[test]
    fn xades_v2_takes_precedence_when_coexisting_with_legacy_v1() {
        let cert_der = b"synthetic-der-cert-bytes-v2";
        let digest_b64 = STANDARD.encode(Sha256::digest(cert_der));

        let both = format!(
            r##"<xades:SigningCertificate><xades:Cert><xades:CertDigest>
                <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
                <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
            </xades:CertDigest></xades:Cert></xades:SigningCertificate>
            <xades:SigningCertificateV2><xades:Cert><xades:CertDigest>
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue>{digest_b64}</ds:DigestValue>
            </xades:CertDigest></xades:Cert></xades:SigningCertificateV2>"##
        );
        assert_eq!(run_bind(&both, cert_der), Some(SignatureCheck::Match));
    }
}
