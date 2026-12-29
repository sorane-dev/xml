// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room pure-Rust enveloped XML-DSig signer backed by `bergshamra-xml`
//! and `bergshamra-c14n` (Inclusive C14N 1.0 + RSA-SHA256).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{NodeKind, NodeSet, XmlDocument};
use sha2::{Digest, Sha256};

use crate::error::FilingError;
use crate::xml_util::escape_xml;

const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N_ALG: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256_ALG: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// Abstract XML-DSig signer (implemented by JPKI card, PKCS#11, or software keys).
pub trait XmlSigner {
    /// Sign the canonicalized `<SignedInfo>` bytes using RSA PKCS#1 v1.5 with SHA-256.
    fn sign_rsa_sha256(&self, signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError>;

    /// DER-encoded X.509 signing certificate.
    fn certificate_der(&self) -> &[u8];
}

struct VecSink(Vec<u8>);

impl C14nSink for VecSink {
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

fn canonicalize_inclusive(xml: &str, target_id: Option<&str>) -> Result<Vec<u8>, FilingError> {
    let parsed = XmlDocument::parse(xml.to_owned())
        .map_err(|e| FilingError::Xml(format!("failed to parse XML for canonicalization: {e}")))?;
    let doc = parsed
        .parse_doc()
        .map_err(|e| FilingError::Xml(format!("failed to build XML DOM: {e}")))?;

    let root = doc.root();
    let target_node = match target_id {
        Some(id) => doc
            .descendants(root)
            .into_iter()
            .find(|&n| {
                matches!(doc.node_kind(n), Some(NodeKind::Element(_)))
                    && (doc.get_attribute(n, "Id") == Some(id)
                        || doc.get_attribute(n, "id") == Some(id))
            })
            .ok_or_else(|| FilingError::Xml(format!("target element Id=\"{id}\" not found")))?,
        None => doc
            .children(root)
            .iter()
            .copied()
            .find(|&n| matches!(doc.node_kind(n), Some(NodeKind::Element(_))))
            .ok_or_else(|| FilingError::Xml("XML has no root element".to_string()))?,
    };

    let nodes = NodeSet::tree_with_comments(target_node, &doc);
    let mut sink = VecSink(Vec::new());
    let prefixes: &[&str] = &[];
    canonicalize_doc_to(&doc, C14nMode::Inclusive, Some(&nodes), prefixes, &mut sink)
        .map_err(|e| FilingError::Xml(format!("canonicalization failed: {e}")))?;
    Ok(sink.0)
}

/// Sign an XML document by inserting `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">`
/// immediately before the root element's closing tag.
///
/// - When `target_id` is `Some(id)`, the `<Reference>` targets `#<id>` (e.g. `<構成情報 Id="KouseiInfo">`)
///   using Inclusive C14N, verifiable end-to-end by `sorane_xml::signature::xml::verify_xml_signatures`.
/// - When `target_id` is `None`, the `<Reference>` uses `URI=""` with `enveloped-signature` + C14N.
pub fn sign_enveloped_xml_sha256(
    xml: &[u8],
    signer: &dyn XmlSigner,
    signature_id: Option<&str>,
) -> Result<Vec<u8>, FilingError> {
    sign_xml_sha256_with_target(xml, None, signer, signature_id)
}

/// Sign a specific element by `Id` attribute (or the whole document if `target_id` is `None`).
pub fn sign_xml_sha256_with_target(
    xml: &[u8],
    target_id: Option<&str>,
    signer: &dyn XmlSigner,
    signature_id: Option<&str>,
) -> Result<Vec<u8>, FilingError> {
    let xml_str = std::str::from_utf8(xml.strip_prefix(b"\xef\xbb\xbf").unwrap_or(xml))
        .map_err(|e| FilingError::Xml(format!("XML is not valid UTF-8: {e}")))?;

    let (ref_uri, transforms_xml) = match target_id {
        Some(id) => (
            format!("#{id}"),
            format!("<Transforms><Transform Algorithm=\"{C14N_ALG}\"/></Transforms>"),
        ),
        None => (
            String::new(),
            format!(
                "<Transforms><Transform Algorithm=\"{ENVELOPED_TRANSFORM}\"/><Transform Algorithm=\"{C14N_ALG}\"/></Transforms>"
            ),
        ),
    };

    let target_c14n = canonicalize_inclusive(xml_str, target_id)?;
    let digest = Sha256::digest(&target_c14n);
    let digest_b64 = BASE64.encode(digest);

    let signed_info_xml = format!(
        concat!(
            "<SignedInfo xmlns=\"{ds}\">",
            "<CanonicalizationMethod Algorithm=\"{c14n}\"/>",
            "<SignatureMethod Algorithm=\"{sig_alg}\"/>",
            "<Reference URI=\"{ref_uri}\">",
            "{transforms}",
            "<DigestMethod Algorithm=\"{dig_alg}\"/>",
            "<DigestValue>{digest}</DigestValue>",
            "</Reference>",
            "</SignedInfo>"
        ),
        ds = DS_NS,
        c14n = C14N_ALG,
        sig_alg = RSA_SHA256_ALG,
        ref_uri = escape_xml(&ref_uri),
        transforms = transforms_xml,
        dig_alg = SHA256_ALG,
        digest = digest_b64,
    );

    let signed_info_c14n = canonicalize_inclusive(&signed_info_xml, None)?;
    let sig_bytes = signer.sign_rsa_sha256(&signed_info_c14n)?;
    let sig_b64 = BASE64.encode(sig_bytes);
    let cert_b64 = BASE64.encode(signer.certificate_der());

    let signed_info_inner = format!(
        concat!(
            "<SignedInfo>",
            "<CanonicalizationMethod Algorithm=\"{c14n}\"/>",
            "<SignatureMethod Algorithm=\"{sig_alg}\"/>",
            "<Reference URI=\"{ref_uri}\">",
            "{transforms}",
            "<DigestMethod Algorithm=\"{dig_alg}\"/>",
            "<DigestValue>{digest}</DigestValue>",
            "</Reference>",
            "</SignedInfo>"
        ),
        c14n = C14N_ALG,
        sig_alg = RSA_SHA256_ALG,
        ref_uri = escape_xml(&ref_uri),
        transforms = transforms_xml,
        dig_alg = SHA256_ALG,
        digest = digest_b64,
    );

    let id_attr = match signature_id {
        Some(id) if !id.trim().is_empty() => format!(" Id=\"{}\"", escape_xml(id.trim())),
        _ => String::new(),
    };

    let signature_block = format!(
        "<Signature xmlns=\"{ds}\"{id_attr}>{signed_info}<SignatureValue>{sig}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></Signature>",
        ds = DS_NS,
        id_attr = id_attr,
        signed_info = signed_info_inner,
        sig = sig_b64,
        cert = cert_b64,
    );

    let close_pos = xml_str
        .rfind("</")
        .ok_or_else(|| FilingError::Xml("XML root element has no closing tag".to_string()))?;

    let mut out = String::with_capacity(xml_str.len() + signature_block.len());
    out.push_str(&xml_str[..close_pos]);
    out.push_str(&signature_block);
    out.push_str(&xml_str[close_pos..]);
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::Pkcs1v15Sign;
    use rsa::pkcs8::DecodePrivateKey;
    use sorane_xml::signature::xml::verify_xml_signatures;

    const TEST_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/synthetic-test-key.der");
    const TEST_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/synthetic-test-cert.der");

    struct TestSigner {
        key: rsa::PrivateKey,
        cert_der: Vec<u8>,
    }

    impl TestSigner {
        fn new() -> Self {
            let key = rsa::PrivateKey::from_pkcs8_der(TEST_KEY_DER).expect("valid test key");
            Self {
                key,
                cert_der: TEST_CERT_DER.to_vec(),
            }
        }
    }

    impl XmlSigner for TestSigner {
        fn sign_rsa_sha256(&self, signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError> {
            let digest = Sha256::digest(signed_info_c14n);
            self.key
                .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
                .map_err(|e| FilingError::Signing(e.to_string()))
        }

        fn certificate_der(&self) -> &[u8] {
            &self.cert_der
        }
    }

    #[test]
    fn roundtrip_enveloped_xmldsig_verifies_with_sorane_xml() {
        let signer = TestSigner::new();
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Application><Name>Sorane</Name></Application>";
        let signed = sign_enveloped_xml_sha256(xml, &signer, Some("Sig1")).expect("sign");
        let reports = verify_xml_signatures(&signed).expect("verify");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].id.as_deref(), Some("Sig1"));
        assert!(reports[0].integrity_matches(), "{reports:?}");
    }

    #[test]
    fn roundtrip_id_targeted_xmldsig_verifies_with_sorane_xml() {
        let signer = TestSigner::new();
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Root><Body Id="Payload"><Amount>1000</Amount></Body></Root>"#;
        let signed = sign_xml_sha256_with_target(xml, Some("Payload"), &signer, Some("SigTarget"))
            .expect("sign");
        let reports = verify_xml_signatures(&signed).expect("verify");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].id.as_deref(), Some("SigTarget"));
        assert!(reports[0].integrity_matches(), "{reports:?}");

        // Tampering with signed payload must break digest verification.
        let tampered = String::from_utf8(signed)
            .expect("utf8")
            .replace("1000", "9999");
        let bad = verify_xml_signatures(tampered.as_bytes()).expect("verify tampered");
        assert!(!bad[0].integrity_matches());
    }
}
