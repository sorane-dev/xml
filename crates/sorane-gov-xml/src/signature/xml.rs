// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline XMLDSig core verification for same-document references.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{
    Document, NodeId, NodeKind, NodeSet, XmlDocument,
    document::{is_ncname, validate_document_qnames},
    uppsala,
};
use percent_encoding::percent_decode_str;
use rsa::{
    PublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::hazmat::PrehashVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{Decode, referenced::OwnedToRef},
};

use super::{
    SignatureCheck, SignerTrust,
    pki::{CertificatePathReport, CertificatePathStatus, CertificateValidator, RevocationStatus},
};
use crate::{
    GovXmlError,
    xml_util::{
        DoctypePolicy, XMLDSIG_NS, XmlParseOptions, decode_signed_xml, parse_xml_with_options,
    },
};

mod xades;

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const EXCLUSIVE_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// Maximum size of the original XML input, before decoding.
pub const MAX_XML_SIGNATURE_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_C14N_BYTES: usize = 16 * 1024 * 1024;
const MAX_SIGNATURES: usize = 16;
const MAX_REFERENCES: usize = 64;
const MAX_CERTIFICATES: usize = 8;
const MAX_CERTIFICATE_TEXT_BYTES: usize = 32 * 1024;
const MAX_XML_DEPTH: usize = 128;

/// The local data selected by a checked XMLDSig reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XmlReferenceTarget {
    /// The document node selected by an empty URI.
    Document,
    /// An element selected by an ID fragment.
    Element {
        /// ID used to resolve the fragment.
        id: String,
        /// Local name of the resolved element.
        local_name: String,
        /// Namespace URI, when present.
        namespace: Option<String>,
    },
}

/// Digest check and coverage information for a direct SignedInfo reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlReferenceCheck {
    /// Literal URI from the reference. An empty URI differs from an absent attribute.
    pub uri: Option<String>,
    /// Data selected by the reference when its transforms and target can be resolved.
    pub target: Option<XmlReferenceTarget>,
    /// Whether the containing signature subtree was removed from the selected data.
    pub excludes_containing_signature: bool,
    /// Result of hashing the transformed data and comparing it with DigestValue.
    pub digest: SignatureCheck,
}

/// XMLDSig checks for one signature, in document order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlSignatureVerification {
    /// Id on the signature element, when present.
    pub id: Option<String>,
    /// Result of checking SignatureValue against the embedded certificate's key.
    pub signature_value: SignatureCheck,
    /// SHA-256 of the embedded certificate that supplied the matching key.
    pub matching_certificate_sha256: Option<String>,
    /// Digest results for direct SignedInfo references.
    pub references: Vec<XmlReferenceCheck>,
    /// Trust assessment of the certificate, independent of the integrity checks.
    pub signer_trust: SignerTrust,
    /// Digest binding of the matching signer certificate in signed XAdES properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xades_signer_certificate: Option<SignatureCheck>,
    /// Path and revocation evidence when a certificate validator was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
}

impl XmlSignatureVerification {
    /// Whether SignatureValue and every direct reference digest matched.
    ///
    /// Consult the reference targets to determine which data were covered.
    pub fn integrity_matches(&self) -> bool {
        self.signature_value == SignatureCheck::Match
            && !self.references.is_empty()
            && self
                .references
                .iter()
                .all(|reference| reference.digest == SignatureCheck::Match)
    }
}

/// Verify standalone XMLDSig signatures using their embedded X.509 public keys.
///
/// Accepts RSA-SHA256 with SHA-256 reference digests, a same-document reference
/// URI, and canonicalization with an optional enveloped-signature transform.
/// Results describe local integrity. PKI trust, XAdES policy, and referenced
/// manifests require additional validation. No external resources are resolved.
pub fn verify_xml_signatures(bytes: &[u8]) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml(bytes, None)
}

/// Verify XML signature integrity and assess the matching document-signing certificate
/// with explicit trust inputs and a caller-supplied evaluation time.
///
/// Certificate path results do not imply that any particular reference or document
/// content matched. XML signing times and XAdES timestamps are not used as a clock.
pub fn verify_xml_signatures_with_trust(
    bytes: &[u8],
    validator: &CertificateValidator,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml(bytes, Some(validator))
}

fn verify_xml(
    bytes: &[u8],
    validator: Option<&CertificateValidator>,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    if bytes.len() > MAX_XML_SIGNATURE_INPUT_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "signature verification accepts at most {MAX_XML_SIGNATURE_INPUT_BYTES} input bytes"
        )));
    }
    let xml = decode_signed_xml(bytes)?;
    let parsed = parse_xml_with_options(
        &xml,
        XmlParseOptions::default()
            .with_max_bytes(MAX_XML_SIGNATURE_INPUT_BYTES)
            .with_doctype_policy(DoctypePolicy::RejectAll),
    )?;
    if parsed
        .descendants()
        .any(|node| node.ancestors().nth(MAX_XML_DEPTH).is_some())
    {
        return Err(GovXmlError::SizeLimit(format!(
            "signature verification accepts XML depth up to {MAX_XML_DEPTH}"
        )));
    }
    drop(parsed);

    let doc = uppsala::parse(&xml).map_err(|error| GovXmlError::XmlParse(error.to_string()))?;
    let signatures = XmlDocument::find_elements(&doc, XMLDSIG_NS, "Signature");
    if signatures.is_empty() {
        return Ok(Vec::new());
    }
    if signatures.len() > MAX_SIGNATURES {
        return Err(GovXmlError::SizeLimit(format!(
            "XML contains more than {MAX_SIGNATURES} signatures"
        )));
    }
    validate_document_qnames(&doc).map_err(|error| GovXmlError::XmlParse(error.to_string()))?;
    let ids = XmlDocument::build_default_id_map(&doc)
        .map_err(|error| GovXmlError::XmlParse(error.to_string()))?;

    let mut count = 0;
    signatures
        .into_iter()
        .map(|signature| verify_signature(&doc, &ids, signature, &mut count, validator))
        .collect()
}

fn verify_signature(
    doc: &Document<'_>,
    ids: &HashMap<String, NodeId>,
    signature: NodeId,
    count: &mut usize,
    validator: Option<&CertificateValidator>,
) -> Result<XmlSignatureVerification, GovXmlError> {
    let mut result = XmlSignatureVerification {
        id: attr(doc, signature, "Id").map(str::to_owned),
        signature_value: unavailable("expected one SignedInfo element"),
        matching_certificate_sha256: None,
        references: Vec::new(),
        signer_trust: SignerTrust::NotEvaluated,
        xades_signer_certificate: None,
        certificate_path: None,
    };
    let Ok(signed_info) = required_child(doc, signature, "SignedInfo") else {
        return Ok(result);
    };
    let children: Vec<_> = child_elements(doc, signed_info).collect();
    let [canonicalization, method, references @ ..] = children.as_slice() else {
        result.signature_value = unavailable("incomplete SignedInfo structure");
        return Ok(result);
    };
    if !is_dsig(doc, *canonicalization, "CanonicalizationMethod")
        || !is_dsig(doc, *method, "SignatureMethod")
        || references.is_empty()
        || !references
            .iter()
            .all(|&node| is_dsig(doc, node, "Reference"))
    {
        result.signature_value = unavailable("invalid SignedInfo structure");
        return Ok(result);
    }
    *count += references.len();
    if *count > MAX_REFERENCES {
        return Err(GovXmlError::SizeLimit(format!(
            "XML contains more than {MAX_REFERENCES} signature references"
        )));
    }
    result.references = references
        .iter()
        .map(|&reference| verify_reference(doc, ids, signature, reference))
        .collect();
    match verify_signature_value(doc, signature, signed_info, *canonicalization, *method) {
        Ok(mut certificates) => {
            result.signature_value = SignatureCheck::Match;
            let key_match = match certificates.matching.as_slice() {
                [der] => Some(hex::encode(Sha256::digest(der))),
                _ => None,
            };
            result.xades_signer_certificate = xades::bind_signer(
                doc,
                signature,
                references.iter().copied().zip(&result.references),
                &mut certificates.matching,
            );
            if let Some(check) = result.xades_signer_certificate.as_ref()
                && *check != SignatureCheck::Match
            {
                result.matching_certificate_sha256 = key_match;
                if let Some(validator) = validator {
                    result.certificate_path = Some(validator.indeterminate(
                        "XAdES signer certificate binding could not be established",
                    ));
                    result.signer_trust = if *check == SignatureCheck::Mismatch {
                        SignerTrust::Rejected
                    } else {
                        SignerTrust::Indeterminate
                    };
                }
                return Ok(result);
            }
            let unique_signer = match certificates.matching.as_slice() {
                [signer] => Some(signer),
                _ => None,
            };
            result.matching_certificate_sha256 =
                unique_signer.map(|der| hex::encode(Sha256::digest(der)));
            if let Some(validator) = validator {
                let report = match unique_signer {
                    Some(der) => validator.validate_signer(der, &certificates.other),
                    None => validator
                        .indeterminate("multiple embedded certificates match the signature key"),
                };
                result.signer_trust = match (report.status, report.revocation) {
                    (CertificatePathStatus::Rejected, _) | (_, RevocationStatus::Revoked) => {
                        SignerTrust::Rejected
                    }
                    _ if report.meets_trust_requirements() => SignerTrust::PathValidated,
                    _ => SignerTrust::Indeterminate,
                };
                result.certificate_path = Some(report);
            }
        }
        Err(check) => result.signature_value = check,
    }
    Ok(result)
}

#[derive(Default)]
struct SignatureCertificates {
    matching: Vec<Vec<u8>>,
    other: Vec<Vec<u8>>,
}

fn verify_signature_value(
    doc: &Document<'_>,
    signature: NodeId,
    signed_info: NodeId,
    canonicalization: NodeId,
    method: NodeId,
) -> Result<SignatureCertificates, SignatureCheck> {
    require_algorithm(doc, method, RSA_SHA256)?;
    let (mode, prefixes) = canonicalization_parameters(doc, canonicalization)?;
    let value = required_child(doc, signature, "SignatureValue")?;
    let bytes = decode_base64(doc, value, 2048)?;
    let signature_value = Signature::try_from(bytes.as_slice())
        .map_err(|_| unavailable("invalid RSA signature value"))?;
    let key_info = required_child(doc, signature, "KeyInfo")?;
    let certificates: Vec<_> = doc
        .child_elements_by_name_ns(key_info, XMLDSIG_NS, "X509Data")
        .into_iter()
        .flat_map(|x509| doc.child_elements_by_name_ns(x509, XMLDSIG_NS, "X509Certificate"))
        .take(MAX_CERTIFICATES + 1)
        .collect();
    if certificates.is_empty() || certificates.len() > MAX_CERTIFICATES {
        return Err(unavailable(
            "expected one to eight embedded X.509 certificates",
        ));
    }

    let digest = canonical_digest(
        doc,
        mode,
        &NodeSet::tree_with_comments(signed_info, doc),
        &prefixes,
    )?;
    let mut checked = false;
    let mut result = SignatureCertificates::default();
    for node in certificates {
        let Ok(der) = decode_base64(doc, node, MAX_CERTIFICATE_TEXT_BYTES) else {
            continue;
        };
        let Ok(cert) = Certificate::from_der(&der) else {
            continue;
        };
        let spki = cert.tbs_certificate().subject_public_key_info();
        let matching = match PublicKey::try_from(spki.owned_to_ref()) {
            Ok(key) => {
                checked = true;
                VerifyingKey::<Sha256>::new(key)
                    .verify_prehash(&digest, &signature_value)
                    .is_ok()
            }
            Err(_) => false,
        };
        let pool = if matching {
            &mut result.matching
        } else {
            &mut result.other
        };
        if !pool.contains(&der) {
            pool.push(der);
        }
    }
    if !result.matching.is_empty() {
        Ok(result)
    } else if checked {
        Err(SignatureCheck::Mismatch)
    } else {
        Err(unavailable("no usable embedded RSA certificate"))
    }
}

fn verify_reference(
    doc: &Document<'_>,
    ids: &HashMap<String, NodeId>,
    signature: NodeId,
    reference: NodeId,
) -> XmlReferenceCheck {
    let uri = attr(doc, reference, "URI");
    let mut result = XmlReferenceCheck {
        uri: uri.map(str::to_owned),
        target: None,
        excludes_containing_signature: false,
        digest: unavailable("reference URI is missing"),
    };
    let Some(uri) = uri else {
        return result;
    };
    match reference_digest(doc, ids, signature, reference, uri, &mut result) {
        Ok(matches) => {
            result.digest = if matches {
                SignatureCheck::Match
            } else {
                SignatureCheck::Mismatch
            };
        }
        Err(check) => result.digest = check,
    }
    result
}

fn reference_digest(
    doc: &Document<'_>,
    ids: &HashMap<String, NodeId>,
    signature: NodeId,
    reference: NodeId,
    uri: &str,
    report: &mut XmlReferenceCheck,
) -> Result<bool, SignatureCheck> {
    let (target, coverage) = if uri.is_empty() {
        (doc.root(), XmlReferenceTarget::Document)
    } else {
        let fragment = uri
            .strip_prefix('#')
            .ok_or_else(|| unsupported("external reference"))?;
        let id = percent_decode_str(fragment)
            .decode_utf8()
            .map_err(|_| unavailable("reference fragment is not valid UTF-8"))?;
        if !is_ncname(&id) {
            return Err(unsupported(
                "reference fragment is outside the supported ID syntax",
            ));
        }
        let target = ids
            .get(id.as_ref())
            .copied()
            .ok_or_else(|| unavailable("reference target is missing"))?;
        let element = doc
            .element(target)
            .ok_or_else(|| unavailable("reference target is not an element"))?;
        if element.matches_name_ns(XMLDSIG_NS, "Manifest") {
            return Err(unsupported("XMLDSig Manifest"));
        }
        (
            target,
            XmlReferenceTarget::Element {
                id: id.into_owned(),
                local_name: element.name.local_name.to_string(),
                namespace: element.name.namespace_uri.as_deref().map(str::to_owned),
            },
        )
    };
    let children: Vec<_> = child_elements(doc, reference).collect();
    let (transforms, digest_method, digest_value) = match children.as_slice() {
        [method, value] => (None, *method, *value),
        [transforms, method, value] if is_dsig(doc, *transforms, "Transforms") => {
            (Some(*transforms), *method, *value)
        }
        _ => return Err(unavailable("invalid Reference structure")),
    };
    if !is_dsig(doc, digest_method, "DigestMethod") || !is_dsig(doc, digest_value, "DigestValue") {
        return Err(unavailable("invalid Reference digest fields"));
    }
    let (enveloped, mode, prefixes) = reference_transforms(doc, transforms)?;
    let mut nodes = NodeSet::tree_without_comments(target, doc);
    if enveloped && nodes.contains_id(signature) {
        if signature == target || doc.document_element() == Some(signature) {
            return Err(unsupported(
                "enveloped transform would remove its entire target",
            ));
        }
        nodes = nodes.subtract(&NodeSet::tree_without_comments(signature, doc));
        report.excludes_containing_signature = true;
    }
    report.target = Some(coverage);

    require_algorithm(doc, digest_method, SHA256)?;
    let expected = decode_base64(doc, digest_value, 128)?;
    if expected.len() != 32 {
        return Err(unavailable("expected a 32-byte SHA-256 digest value"));
    }
    Ok(canonical_digest(doc, mode, &nodes, &prefixes)?.as_slice() == expected)
}

fn reference_transforms(
    doc: &Document<'_>,
    container: Option<NodeId>,
) -> Result<(bool, C14nMode, Vec<String>), SignatureCheck> {
    let Some(container) = container else {
        return Ok((false, C14nMode::Inclusive, Vec::new()));
    };
    let transforms: Vec<_> = child_elements(doc, container).collect();
    if transforms.is_empty() || transforms.len() > 2 {
        return Err(unsupported("expected up to two reference transforms"));
    }
    let mut enveloped = false;
    let mut canonicalization = None;
    for (index, transform) in transforms.into_iter().enumerate() {
        if !is_dsig(doc, transform, "Transform") {
            return Err(unsupported("unexpected reference transform element"));
        }
        if index == 0 && attr(doc, transform, "Algorithm") == Some(ENVELOPED) {
            require_algorithm(doc, transform, ENVELOPED)?;
            enveloped = true;
        } else if canonicalization.is_none() {
            canonicalization = Some(canonicalization_parameters(doc, transform)?);
        } else {
            return Err(unsupported(
                "canonicalization must be the final reference transform",
            ));
        }
    }
    let (mode, prefixes) = canonicalization.unwrap_or((C14nMode::Inclusive, Vec::new()));
    Ok((enveloped, mode, prefixes))
}

fn canonicalization_parameters(
    doc: &Document<'_>,
    method: NodeId,
) -> Result<(C14nMode, Vec<String>), SignatureCheck> {
    let uri = attr(doc, method, "Algorithm")
        .ok_or_else(|| unavailable("missing canonicalization algorithm"))?;
    let mode =
        C14nMode::from_uri(uri).ok_or_else(|| unsupported(format!("canonicalization {uri}")))?;
    let parameters: Vec<_> = child_elements(doc, method).collect();
    match parameters.as_slice() {
        [] => Ok((mode, Vec::new())),
        [parameter]
            if mode.is_exclusive()
                && doc.element(*parameter).is_some_and(|item| {
                    item.matches_name_ns(EXCLUSIVE_NS, "InclusiveNamespaces")
                })
                && child_elements(doc, *parameter).next().is_none() =>
        {
            let prefixes = attr(doc, *parameter, "PrefixList")
                .ok_or_else(|| unavailable("missing InclusiveNamespaces PrefixList"))?;
            Ok((
                mode,
                prefixes
                    .split_ascii_whitespace()
                    .map(str::to_owned)
                    .collect(),
            ))
        }
        _ => Err(unsupported("canonicalization parameters")),
    }
}

fn canonical_digest(
    doc: &Document<'_>,
    mode: C14nMode,
    nodes: &NodeSet,
    prefixes: &[String],
) -> Result<[u8; 32], SignatureCheck> {
    let mut sink = DigestSink::default();
    canonicalize_doc_to(doc, mode, Some(nodes), prefixes, &mut sink)
        .map_err(|error| unavailable(format!("canonicalization failed: {error}")))?;
    if sink.bytes > MAX_C14N_BYTES {
        return Err(unavailable("canonicalized XML exceeds the size limit"));
    }
    Ok(sink.digest.finalize().into())
}

#[derive(Default)]
struct DigestSink {
    digest: Sha256,
    bytes: usize,
}

impl C14nSink for DigestSink {
    fn write(&mut self, bytes: &[u8]) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes <= MAX_C14N_BYTES {
            self.digest.update(bytes);
        }
    }
}

fn child_elements<'a>(doc: &'a Document<'_>, parent: NodeId) -> impl Iterator<Item = NodeId> + 'a {
    doc.children_iter(parent)
        .filter(|&node| doc.element(node).is_some())
}

fn is_dsig(doc: &Document<'_>, node: NodeId, name: &str) -> bool {
    doc.element(node)
        .is_some_and(|item| item.matches_name_ns(XMLDSIG_NS, name))
}

fn required_child(
    doc: &Document<'_>,
    parent: NodeId,
    name: &str,
) -> Result<NodeId, SignatureCheck> {
    match doc
        .child_elements_by_name_ns(parent, XMLDSIG_NS, name)
        .as_slice()
    {
        [child] => Ok(*child),
        _ => Err(unavailable(format!("expected one {name} element"))),
    }
}

fn attr<'a>(doc: &'a Document<'_>, node: NodeId, name: &str) -> Option<&'a str> {
    doc.get_attribute_exact(node, None, name)
}

fn require_algorithm(
    doc: &Document<'_>,
    node: NodeId,
    expected: &str,
) -> Result<(), SignatureCheck> {
    match attr(doc, node, "Algorithm") {
        Some(uri) if uri == expected && child_elements(doc, node).next().is_none() => Ok(()),
        Some(uri) => Err(unsupported(format!("algorithm or parameters for {uri}"))),
        None => Err(unavailable("missing Algorithm attribute")),
    }
}

fn decode_base64(
    doc: &Document<'_>,
    node: NodeId,
    limit: usize,
) -> Result<Vec<u8>, SignatureCheck> {
    let mut bytes = Vec::new();
    for child in doc.children_iter(node) {
        match doc.node_kind(child) {
            Some(NodeKind::Text(text) | NodeKind::CData(text)) => {
                if bytes.len().saturating_add(text.len()) > limit {
                    return Err(unavailable("base64 field exceeds the size limit"));
                }
                bytes.extend(
                    text.bytes()
                        .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n')),
                );
            }
            Some(NodeKind::Element(_)) => {
                return Err(unavailable("unexpected element inside base64 field"));
            }
            _ => {}
        }
    }
    STANDARD
        .decode(bytes)
        .map_err(|_| unavailable("invalid base64"))
}

fn unsupported(reason: impl Into<String>) -> SignatureCheck {
    SignatureCheck::Unsupported(reason.into())
}

fn unavailable(reason: impl Into<String>) -> SignatureCheck {
    SignatureCheck::Unavailable(reason.into())
}
