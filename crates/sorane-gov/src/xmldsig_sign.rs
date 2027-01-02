// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room pure-Rust enveloped XML-DSig signer backed by `bergshamra-xml`
//! and `bergshamra-c14n` (Inclusive C14N 1.0 + RSA-SHA256).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{NodeKind, NodeSet, XmlDocument};
use sha2::{Digest, Sha256, Sha384};

use crate::error::FilingError;
use crate::xml_util::{escape_xml, parse_xml_bounded};

const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const C14N_ALG: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const ECDSA_SHA256_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_SHA384_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ML_DSA_65_ALG: &str = "urn:ietf:params:xml:ns:dsig-pqc:ml-dsa-65";
const ML_DSA_87_ALG: &str = "urn:ietf:params:xml:ns:dsig-pqc:ml-dsa-87";
const SHA256_ALG: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const MAX_C14N_BYTES: usize = 32 * 1024 * 1024;
const MAX_C14N_ESTIMATED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum accepted raw XML input size for XML-DSig canonicalization/signing (16 MiB).
pub const MAX_XMLDSIG_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted canonicalized XML output size (32 MiB) to bound C14N expansion DoS.
pub const MAX_XMLDSIG_C14N_BYTES: usize = 32 * 1024 * 1024;

/// Algorithm-agile XML-DSig signature profile (`SORANE-SEC-GL` Appendix B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlSignatureProfile {
    RsaSha256,
    RsaSha384,
    EcdsaSha256,
    EcdsaSha384,
    MlDsa65,
    MlDsa87,
}

impl XmlSignatureProfile {
    pub const fn signature_method_uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => RSA_SHA256_ALG,
            Self::RsaSha384 => RSA_SHA384_ALG,
            Self::EcdsaSha256 => ECDSA_SHA256_ALG,
            Self::EcdsaSha384 => ECDSA_SHA384_ALG,
            Self::MlDsa65 => ML_DSA_65_ALG,
            Self::MlDsa87 => ML_DSA_87_ALG,
        }
    }

    pub const fn digest_method_uri(self) -> &'static str {
        if self.uses_sha384() {
            SHA384_ALG
        } else {
            SHA256_ALG
        }
    }

    pub const fn uses_sha384(self) -> bool {
        matches!(
            self,
            Self::RsaSha384 | Self::EcdsaSha384 | Self::MlDsa65 | Self::MlDsa87
        )
    }

    pub const fn is_pqc(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }

    /// Target migration sunset date for quantum-vulnerable classical profiles.
    pub const fn sunset_date(self) -> Option<&'static str> {
        if self.is_pqc() {
            None
        } else {
            Some("2035-12-31")
        }
    }
}

/// Abstract XML-DSig signer (implemented by JPKI card, PKCS#11, or software keys).
pub trait XmlSigner {
    /// Sign the canonicalized `<SignedInfo>` bytes using RSA PKCS#1 v1.5 with SHA-256.
    fn sign_rsa_sha256(&self, signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError>;

    /// Algorithm-agility profile for this signer (defaults to legacy `RsaSha256`).
    fn signature_profile(&self) -> XmlSignatureProfile {
        XmlSignatureProfile::RsaSha256
    }

    /// Sign canonicalized `<SignedInfo>` bytes according to [`Self::signature_profile`].
    fn sign_signed_info(&self, signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError> {
        if self.signature_profile() != XmlSignatureProfile::RsaSha256 {
            return Err(FilingError::Signing(format!(
                "signer declared {:?} profile but did not override sign_signed_info",
                self.signature_profile()
            )));
        }
        self.sign_rsa_sha256(signed_info_c14n)
    }

    /// DER-encoded X.509 signing certificate.
    fn certificate_der(&self) -> &[u8];
}

struct VecSink {
    buf: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl VecSink {
    fn with_limit(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            overflowed: false,
        }
    }
}

impl C14nSink for VecSink {
    fn write(&mut self, bytes: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(bytes.len()) > self.limit {
            self.overflowed = true;
            self.buf.clear();
            return;
        }
        self.buf.extend_from_slice(bytes);
    }
}

fn element_matches_target_id(
    doc: &bergshamra_xml::Document<'_>,
    node: bergshamra_xml::NodeId,
    id: &str,
) -> bool {
    if !matches!(doc.node_kind(node), Some(NodeKind::Element(_))) {
        return false;
    }
    doc.get_attribute_exact(node, None, "Id") == Some(id)
        || doc.get_attribute_exact(node, None, "id") == Some(id)
        || doc.get_attribute_exact(node, None, "ID") == Some(id)
        || doc.get_attribute_exact(node, Some(XML_NS), "id") == Some(id)
}

fn check_c14n_namespace_footprint(doc: &roxmltree::Document<'_>) -> Result<(), FilingError> {
    let mut estimated: usize = 0;
    for node in doc.descendants().filter(|n| n.is_element()) {
        let mut ns_bytes: usize = 0;
        for ns in node.namespaces() {
            ns_bytes = ns_bytes
                .saturating_add(ns.name().map_or(0, |p| p.len() + 1))
                .saturating_add(ns.uri().len())
                .saturating_add(9);
        }
        estimated = estimated.saturating_add(ns_bytes);
        if estimated > MAX_C14N_ESTIMATED_BYTES {
            return Err(FilingError::LimitExceeded(format!(
                "XML C14N namespace footprint exceeds {MAX_C14N_ESTIMATED_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

fn canonicalize_inclusive(xml: &str, target_id: Option<&str>) -> Result<Vec<u8>, FilingError> {
    canonicalize_inclusive_with_limit(xml, target_id, MAX_C14N_BYTES)
}

fn reject_unsafe_xml_for_signing(doc: &roxmltree::Document<'_>) -> Result<(), FilingError> {
    const XINCLUDE_2001: &str = "http://www.w3.org/2001/XInclude";
    const XINCLUDE_2003: &str = "http://www.w3.org/2003/XInclude";

    for node in doc.descendants() {
        if !node.is_element() {
            continue;
        }
        if let Some(ns) = node.tag_name().namespace()
            && (ns.eq_ignore_ascii_case(XINCLUDE_2001) || ns.eq_ignore_ascii_case(XINCLUDE_2003))
        {
            return Err(FilingError::Xml(
                "XInclude element is not permitted in XML-DSig input".into(),
            ));
        }
        for attr in node.attributes() {
            if attr.name() == "base" && attr.namespace() == Some(XML_NS) {
                let norm: String = attr
                    .value()
                    .trim()
                    .chars()
                    .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                if norm.contains("://")
                    || norm.starts_with("//")
                    || norm.starts_with("\\\\")
                    || norm.contains("../")
                    || norm.contains("..\\")
                    || norm.starts_with("javascript:")
                    || norm.starts_with("file:")
                    || norm.starts_with("data:")
                    || norm.starts_with("vbscript:")
                {
                    return Err(FilingError::Xml(
                        "external or traversal xml:base attribute is not permitted in XML-DSig input"
                            .into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn canonicalize_inclusive_with_limit(
    xml: &str,
    target_id: Option<&str>,
    max_c14n_bytes: usize,
) -> Result<Vec<u8>, FilingError> {
    if xml.len() > MAX_XMLDSIG_INPUT_BYTES {
        return Err(FilingError::LimitExceeded(format!(
            "XML input size {} exceeds MAX_XMLDSIG_INPUT_BYTES ({MAX_XMLDSIG_INPUT_BYTES})",
            xml.len()
        )));
    }
    let prevalidated = parse_xml_bounded(xml, "XML for canonicalization")?;
    reject_unsafe_xml_for_signing(&prevalidated)?;
    check_c14n_namespace_footprint(&prevalidated)?;
    let parsed = XmlDocument::parse(xml.to_owned())
        .map_err(|e| FilingError::Xml(format!("failed to parse XML for canonicalization: {e}")))?;
    let doc = parsed
        .parse_doc()
        .map_err(|e| FilingError::Xml(format!("failed to build XML DOM: {e}")))?;

    let root = doc.root();
    let target_node = match target_id {
        Some(id) => {
            let matches: Vec<_> = doc
                .descendants(root)
                .into_iter()
                .filter(|&n| element_matches_target_id(&doc, n, id))
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(FilingError::Xml(format!(
                        "target element Id=\"{id}\" not found"
                    )));
                }
                [single] => *single,
                _ => {
                    return Err(FilingError::Xml(format!(
                        "duplicate target element Id=\"{id}\" rejected"
                    )));
                }
            }
        }
        None => root,
    };

    let nodes = NodeSet::tree_without_comments(target_node, &doc);
    let mut sink = VecSink::with_limit(max_c14n_bytes);
    let prefixes: &[&str] = &[];
    canonicalize_doc_to(&doc, C14nMode::Inclusive, Some(&nodes), prefixes, &mut sink)
        .map_err(|e| FilingError::Xml(format!("canonicalization failed: {e}")))?;
    if sink.overflowed {
        return Err(FilingError::LimitExceeded(format!(
            "canonicalized XML exceeds {max_c14n_bytes} bytes"
        )));
    }
    Ok(sink.buf)
}

fn insert_before_root_close(
    xml_str: &str,
    root_range: std::ops::Range<usize>,
    block: &str,
) -> Result<String, FilingError> {
    let root_slice = &xml_str[root_range.clone()];
    if let Some(before_self_close) = root_slice.strip_suffix("/>") {
        let qname = before_self_close
            .get(1..)
            .and_then(|s| s.split(|c: char| c.is_ascii_whitespace()).next())
            .filter(|q| !q.is_empty())
            .ok_or_else(|| FilingError::Xml("malformed self-closing root element".to_string()))?;
        let mut out = String::with_capacity(xml_str.len() + block.len() + qname.len() + 4);
        out.push_str(&xml_str[..root_range.start]);
        out.push_str(before_self_close);
        out.push('>');
        out.push_str(block);
        out.push_str("</");
        out.push_str(qname);
        out.push('>');
        out.push_str(&xml_str[root_range.end..]);
        return Ok(out);
    }

    let rel_close = root_slice
        .rfind("</")
        .ok_or_else(|| FilingError::Xml("XML root element has no closing tag".to_string()))?;
    let close_pos = root_range.start + rel_close;

    let mut out = String::with_capacity(xml_str.len() + block.len());
    out.push_str(&xml_str[..close_pos]);
    out.push_str(block);
    out.push_str(&xml_str[close_pos..]);
    Ok(out)
}

fn canonicalize_last_signed_info_in_context(
    xml_with_sig: &str,
    max_c14n_bytes: usize,
) -> Result<Vec<u8>, FilingError> {
    let parsed = XmlDocument::parse(xml_with_sig.to_owned())
        .map_err(|e| FilingError::Xml(format!("failed to parse SignedInfo context: {e}")))?;
    let doc = parsed
        .parse_doc()
        .map_err(|e| FilingError::Xml(format!("failed to build SignedInfo DOM: {e}")))?;
    let signed_info_node = doc
        .descendants(doc.root())
        .into_iter()
        .rev()
        .find(|&n| {
            matches!(
                doc.node_kind(n),
                Some(NodeKind::Element(el)) if el.matches_name_ns(DS_NS, "SignedInfo")
            )
        })
        .ok_or_else(|| FilingError::Xml("inserted <SignedInfo> element not found".into()))?;
    let nodes = NodeSet::tree_without_comments(signed_info_node, &doc);
    let mut sink = VecSink::with_limit(max_c14n_bytes);
    let prefixes: &[&str] = &[];
    canonicalize_doc_to(&doc, C14nMode::Inclusive, Some(&nodes), prefixes, &mut sink)
        .map_err(|e| FilingError::Xml(format!("SignedInfo canonicalization failed: {e}")))?;
    if sink.overflowed {
        return Err(FilingError::LimitExceeded(format!(
            "canonicalized SignedInfo exceeds {max_c14n_bytes} bytes"
        )));
    }
    Ok(sink.buf)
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
    sign_xml_with_profile(xml, target_id, signer, signature_id)
}

/// Sign an XML document using the algorithm-agile [`XmlSignatureProfile`] reported by `signer`.
pub fn sign_xml_with_profile(
    xml: &[u8],
    target_id: Option<&str>,
    signer: &dyn XmlSigner,
    signature_id: Option<&str>,
) -> Result<Vec<u8>, FilingError> {
    if xml.len() > MAX_XMLDSIG_INPUT_BYTES {
        return Err(FilingError::Xml(format!(
            "XML input size {} exceeds MAX_XMLDSIG_INPUT_BYTES ({MAX_XMLDSIG_INPUT_BYTES})",
            xml.len()
        )));
    }
    let profile = signer.signature_profile();
    let xml_str = std::str::from_utf8(xml.strip_prefix(b"\xef\xbb\xbf").unwrap_or(xml))
        .map_err(|e| FilingError::Xml(format!("XML is not valid UTF-8: {e}")))?;

    // Pre-validate XML with DTDs disabled, XInclude/external xml:base rejected, and bounded
    // size, node count, and depth before invoking bergshamra_xml, and locate the exact root
    // element byte range.
    let prevalidated = parse_xml_bounded(xml_str, "XML to sign")?;
    reject_unsafe_xml_for_signing(&prevalidated)?;
    check_c14n_namespace_footprint(&prevalidated)?;
    let root_elem = prevalidated.root_element();
    let root_range = root_elem.range();
    let target_is_root = target_id.is_some_and(|id| {
        root_elem.attribute("Id") == Some(id)
            || root_elem.attribute("id") == Some(id)
            || root_elem.attribute("ID") == Some(id)
            || root_elem.attribute((XML_NS, "id")) == Some(id)
    });

    let (ref_uri, transforms_xml) = match target_id {
        Some(id) if !target_is_root => (
            format!("#{id}"),
            format!("<Transforms><Transform Algorithm=\"{C14N_ALG}\"/></Transforms>"),
        ),
        Some(id) => (
            format!("#{id}"),
            format!(
                "<Transforms><Transform Algorithm=\"{ENVELOPED_TRANSFORM}\"/><Transform Algorithm=\"{C14N_ALG}\"/></Transforms>"
            ),
        ),
        None => (
            String::new(),
            format!(
                "<Transforms><Transform Algorithm=\"{ENVELOPED_TRANSFORM}\"/><Transform Algorithm=\"{C14N_ALG}\"/></Transforms>"
            ),
        ),
    };

    let target_c14n = canonicalize_inclusive(xml_str, target_id)?;
    let digest_b64 = if profile.uses_sha384() {
        BASE64.encode(Sha384::digest(&target_c14n))
    } else {
        BASE64.encode(Sha256::digest(&target_c14n))
    };
    let sig_alg_uri = profile.signature_method_uri();
    let dig_alg_uri = profile.digest_method_uri();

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
        sig_alg = sig_alg_uri,
        ref_uri = escape_xml(&ref_uri),
        transforms = transforms_xml,
        dig_alg = dig_alg_uri,
        digest = digest_b64,
    );

    let id_attr = match signature_id {
        Some(id) if !id.trim().is_empty() => format!(" Id=\"{}\"", escape_xml(id.trim())),
        _ => String::new(),
    };

    // Canonicalize <SignedInfo> in its actual document context so Inclusive C14N captures any
    // inherited prefixed namespaces and xml:* attributes from the root element.
    let placeholder_sig = format!(
        "<Signature xmlns=\"{ds}\"{id_attr}>{signed_info}</Signature>",
        ds = DS_NS,
        id_attr = id_attr,
        signed_info = signed_info_inner,
    );
    let doc_with_placeholder =
        insert_before_root_close(xml_str, root_range.clone(), &placeholder_sig)?;
    let signed_info_c14n =
        canonicalize_last_signed_info_in_context(&doc_with_placeholder, MAX_C14N_BYTES)?;
    let sig_bytes = signer.sign_signed_info(&signed_info_c14n)?;
    let sig_b64 = BASE64.encode(sig_bytes);
    let cert_b64 = BASE64.encode(signer.certificate_der());

    let signature_block = format!(
        "<Signature xmlns=\"{ds}\"{id_attr}>{signed_info}<SignatureValue>{sig}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></Signature>",
        ds = DS_NS,
        id_attr = id_attr,
        signed_info = signed_info_inner,
        sig = sig_b64,
        cert = cert_b64,
    );

    let out = insert_before_root_close(xml_str, root_range, &signature_block)?;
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

    #[test]
    fn rejects_dtd_duplicate_ids_and_c14n_overflow() {
        let signer = TestSigner::new();

        // DTD rejected before bergshamra_xml.
        let dtd_xml = br#"<?xml version="1.0"?><!DOCTYPE Root [<!ENTITY x "y">]><Root/>"#;
        assert!(sign_enveloped_xml_sha256(dtd_xml, &signer, None).is_err());

        // Duplicate Id / ID / xml:id targets rejected.
        let dup_id_xml = br#"<Root><Body Id="Dup">1</Body><Body ID="Dup">2</Body></Root>"#;
        assert!(sign_xml_sha256_with_target(dup_id_xml, Some("Dup"), &signer, None).is_err());

        let dup_xml_id = br#"<Root><Body Id="Dup">1</Body><Body xml:id="Dup">2</Body></Root>"#;
        assert!(sign_xml_sha256_with_target(dup_xml_id, Some("Dup"), &signer, None).is_err());

        // Bounded C14N sink rejects output exceeding limit.
        let big = format!("<Root>{}</Root>", "A".repeat(256));
        assert!(matches!(
            canonicalize_inclusive_with_limit(&big, None, 64),
            Err(FilingError::LimitExceeded(_))
        ));

        // XInclude 2001/2003 and external xml:base rejected before signing and C14N.
        let xinc_2001 = br#"<?xml version="1.0"?><Root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></Root>"#;
        assert!(sign_enveloped_xml_sha256(xinc_2001, &signer, None).is_err());

        let xinc_2003 = br#"<?xml version="1.0"?><Root xmlns:inc="http://www.w3.org/2003/XInclude"><inc:include href="http://169.254.169.254/"/></Root>"#;
        assert!(sign_enveloped_xml_sha256(xinc_2003, &signer, None).is_err());

        let ext_base = br#"<?xml version="1.0"?><Root xml:base="http://evil.invalid/dir/"><Body>1</Body></Root>"#;
        assert!(sign_enveloped_xml_sha256(ext_base, &signer, None).is_err());
    }

    #[test]
    fn signs_root_with_trailing_comment_containing_close_tag_and_self_closing_root() {
        let signer = TestSigner::new();

        // Trailing comment containing `</Fake>` must not confuse closing-tag insertion.
        let with_comment =
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Application><Name>Sorane</Name></Application><!-- </Fake> -->";
        let signed = sign_enveloped_xml_sha256(with_comment, &signer, Some("SigC"))
            .expect("sign with trailing comment");
        let signed_str = String::from_utf8(signed.clone()).expect("utf8");
        assert!(
            signed_str.ends_with("</Application><!-- </Fake> -->"),
            "signature must be inserted before </Application>, got: {signed_str}"
        );
        let reports = verify_xml_signatures(&signed).expect("verify");
        assert_eq!(reports.len(), 1);
        assert!(reports[0].integrity_matches(), "{reports:?}");

        // Self-closing root element with trailing comment expands and verifies cleanly.
        let self_closing =
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Application a=\"1\"/><!-- </Fake> -->";
        let signed_sc = sign_enveloped_xml_sha256(self_closing, &signer, Some("SigSC"))
            .expect("sign self-closing root");
        let reports_sc = verify_xml_signatures(&signed_sc).expect("verify self-closing");
        assert_eq!(reports_sc.len(), 1);
        assert!(reports_sc[0].integrity_matches(), "{reports_sc:?}");
    }

    struct ProfileMockSigner {
        profile: XmlSignatureProfile,
    }

    impl XmlSigner for ProfileMockSigner {
        fn sign_rsa_sha256(&self, _signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError> {
            Err(FilingError::Signing("use sign_signed_info".into()))
        }

        fn signature_profile(&self) -> XmlSignatureProfile {
            self.profile
        }

        fn sign_signed_info(&self, _signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError> {
            Ok(vec![0xab; 64])
        }

        fn certificate_der(&self) -> &[u8] {
            TEST_CERT_DER
        }
    }

    #[test]
    fn profile_abstraction_emits_sha384_and_rejects_oversized_xml() {
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Doc><Val>ok</Val></Doc>";
        for profile in [
            XmlSignatureProfile::EcdsaSha384,
            XmlSignatureProfile::MlDsa87,
        ] {
            let signer = ProfileMockSigner { profile };
            let out = sign_xml_with_profile(xml, None, &signer, Some("P1")).expect("profile sign");
            let text = String::from_utf8(out).expect("utf8");
            assert!(text.contains(profile.signature_method_uri()));
            assert!(text.contains(SHA384_ALG));
        }
        assert_eq!(XmlSignatureProfile::MlDsa87.sunset_date(), None);
        assert_eq!(
            XmlSignatureProfile::RsaSha256.sunset_date(),
            Some("2035-12-31")
        );

        let oversized = vec![b'a'; MAX_XMLDSIG_INPUT_BYTES + 1];
        let signer = ProfileMockSigner {
            profile: XmlSignatureProfile::MlDsa87,
        };
        assert!(sign_xml_with_profile(&oversized, None, &signer, None).is_err());
    }

    #[test]
    fn signs_and_verifies_prefixed_namespace_xml_and_default_sign_signed_info_fails_closed() {
        // 1. Prefixed-namespace XML round-trip (C14N of SignedInfo in actual document context).
        let signer = TestSigner::new();
        let prefixed = br#"<?xml version="1.0" encoding="UTF-8"?>
<ns:Application xmlns:ns="urn:example:gov:prefixed" xmlns:ext="urn:example:ext">
  <ns:Body ext:flag="1">ok</ns:Body>
</ns:Application>"#;
        let signed = sign_enveloped_xml_sha256(prefixed, &signer, Some("SigPrefixed"))
            .expect("sign prefixed namespace xml");
        let reports = verify_xml_signatures(&signed).expect("verify prefixed xml");
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0].integrity_matches(),
            "prefixed namespace XML signature must verify cleanly: {reports:?}"
        );

        // 2. Default `XmlSigner::sign_signed_info` must fail closed for non-RsaSha256 profiles.
        struct NonRsaDefaultSigner;
        impl XmlSigner for NonRsaDefaultSigner {
            fn sign_rsa_sha256(&self, _signed_info_c14n: &[u8]) -> Result<Vec<u8>, FilingError> {
                Ok(vec![0xaa; 32])
            }
            fn signature_profile(&self) -> XmlSignatureProfile {
                XmlSignatureProfile::EcdsaSha384
            }
            fn certificate_der(&self) -> &[u8] {
                TEST_CERT_DER
            }
        }
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Doc><V>1</V></Doc>";
        let err = sign_xml_with_profile(xml, None, &NonRsaDefaultSigner, None)
            .expect_err("default sign_signed_info must reject non-RsaSha256 profile");
        assert!(matches!(err, FilingError::Signing(_)), "got {err:?}");
    }
}
