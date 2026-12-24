// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the signer certificate digest in signed XAdES properties.

use super::{
    SignatureCheck, XmlReferenceCheck, XmlReferenceTarget, attr, child_elements, decode_base64,
    required_child, unavailable, unsupported,
};
use crate::signature::{
    cms::MAX_CMS_BYTES,
    pki::TimestampValidator,
    timestamp::{TimestampEvidence, verify_timestamp_token},
};
use crate::xml_util::XMLDSIG_NS;
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{Document, NodeId};
use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256, Sha384, Sha512};

const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const XADES_NAMESPACES: &[&str] = &[
    "http://uri.etsi.org/01903/v1.1.1#",
    "http://uri.etsi.org/01903/v1.2.2#",
    "http://uri.etsi.org/01903/v1.3.2#",
    "http://uri.etsi.org/01903/v1.4.1#",
];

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
    let mut properties = qualifying_properties(doc, signature)
        .flat_map(|(qualifying, ns)| {
            doc.child_elements_by_name_ns(qualifying, ns, "SignedProperties")
                .into_iter()
                .map(move |properties| (qualifying, properties, ns))
        })
        .flat_map(|(qualifying, properties, ns)| {
            doc.child_elements_by_name_ns(properties, ns, "SignedSignatureProperties")
                .into_iter()
                .flat_map(move |signed_signature| {
                    child_elements(doc, signed_signature).filter_map(move |node| {
                        let elem = doc.element(node)?;
                        (elem.matches_name_ns(ns, "SigningCertificateV2")
                            || elem.matches_name_ns(ns, "SigningCertificate"))
                        .then_some(BindingProperty {
                            qualifying,
                            signed_properties: properties,
                            namespace: ns,
                            value: node,
                        })
                    })
                })
        });
    let property = properties.next()?;
    if properties.next().is_some() {
        return Some(unavailable("multiple XAdES signing certificate properties"));
    }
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
    if !doc
        .element(property.value)
        .is_some_and(|elem| elem.matches_name_ns(ns, "SigningCertificateV2"))
    {
        return Err(unsupported("legacy XAdES SigningCertificate property"));
    }

    let cert = doc
        .child_elements_by_name_ns(property.value, ns, "Cert")
        .into_iter()
        .next()
        .ok_or_else(|| unavailable("XAdES SigningCertificateV2 has no certificate reference"))?;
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
const MAX_CANONICAL_SIGNATURE_VALUE_BYTES: usize = 64 * 1024;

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
