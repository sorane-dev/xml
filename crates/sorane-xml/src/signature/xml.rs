// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline XMLDSig verification for standalone XML and package-local references.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use bergshamra_c14n::{C14nMode, C14nSink, canonicalize_doc_to};
use bergshamra_xml::{
    Document, NodeId, NodeKind, NodeSet, XmlDocument,
    document::{IdAttrMatcher, is_ncname, validate_document_qnames},
    uppsala,
};
use percent_encoding::percent_decode_str;
use rsa::{
    PublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::hazmat::PrehashVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use x509_cert::{
    Certificate,
    der::{Decode, referenced::OwnedToRef},
};

use super::{
    SignatureCheck, SignatureValidation, SignerTrust,
    certificate::EmbeddedCertificate,
    eidas::{CryptoPolicy, EidasValidationReport, evaluate_eidas_signature},
    pki::{CertificatePathReport, CertificatePathStatus, CertificateValidator, RevocationStatus},
    timestamp::{TimestampEvidence, signer_paths},
    trust_list::TrustListPool,
};
use crate::{
    GovXmlError,
    xml_util::{
        DoctypePolicy, XMLDSIG_NS, XmlParseOptions, decode_signed_xml, parse_xml_with_options,
    },
};

mod xades;
pub use xades::XadesLtvInfo;

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const SHA256_RSA_MGF1: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
const SHA384_RSA_MGF1: &str = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
const SHA512_RSA_MGF1: &str = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256";
const SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384";
const SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512";
const EXCLUSIVE_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// Maximum size of the original XML input, before decoding.
pub const MAX_XML_SIGNATURE_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_C14N_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOTAL_C14N_BYTES: usize = 64 * 1024 * 1024;
const MAX_C14N_ESTIMATED_BYTES: usize = MAX_C14N_BYTES * 2;
const MAX_SIGNATURES: usize = 16;
const MAX_REFERENCES: usize = 64;
const MAX_CERTIFICATES: usize = 8;
const MAX_CERTIFICATE_TEXT_BYTES: usize = 96 * 1024;
const MAX_XML_DEPTH: usize = 128;

/// Supported XMLDSig `<DigestMethod>` hash algorithms (SHA-2 and RFC 9231 SHA-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum XmlDigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl XmlDigestAlgorithm {
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            SHA256 => Some(Self::Sha256),
            SHA384 => Some(Self::Sha384),
            SHA512 => Some(Self::Sha512),
            SHA3_256 => Some(Self::Sha3_256),
            SHA3_384 => Some(Self::Sha3_384),
            SHA3_512 => Some(Self::Sha3_512),
            _ => None,
        }
    }

    pub(super) fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    pub(super) fn digest_bytes(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
            Self::Sha3_256 => Sha3_256::digest(data).to_vec(),
            Self::Sha3_384 => Sha3_384::digest(data).to_vec(),
            Self::Sha3_512 => Sha3_512::digest(data).to_vec(),
        }
    }
}

/// The local data selected by a checked XMLDSig reference.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XmlReferenceTarget {
    /// The document node selected by an empty URI.
    Document,
    /// A file selected by a detached reference within the supplied ZIP.
    PackageEntry {
        /// Exact normalized ZIP entry name.
        name: String,
    },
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
    /// Display attributes of embedded certificates and their relationship to the signature key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
    /// Digest results for direct SignedInfo references.
    pub references: Vec<XmlReferenceCheck>,
    /// Whether a verified reference covers the direct BODY of an issued cover XML.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_issued_body: bool,
    /// Trust assessment of the certificate, independent of the integrity checks.
    pub signer_trust: SignerTrust,
    /// Digest binding of the matching signer certificate in signed XAdES properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xades_signer_certificate: Option<SignatureCheck>,
    /// Path and revocation evidence when a certificate validator was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
    /// XAdES timestamps over the canonicalized SignatureValue element.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamps: Vec<TimestampEvidence>,
    /// Certificate assessment at TSA-authenticated time, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_certificate_path: Option<CertificatePathReport>,
    /// Detected XAdES long-term validation profile and embedded validation artifact counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xades_ltv: Option<XadesLtvInfo>,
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
/// Accepts RSA-SHA256/384/512, RSASSA-PSS (`sha{256,384,512}-rsa-MGF1`), ECDSA-SHA256/384/512
/// (and, with `experimental-pqc`, draft ML-DSA and SLH-DSA URIs) with SHA-256/384/512 or
/// RFC 9231 SHA3-256/384/512 reference digests, a same-document reference URI, and
/// canonicalization with an optional enveloped-signature transform.
/// Results describe local integrity. PKI trust, XAdES policy, and referenced
/// manifests require additional validation. No external resources are resolved.
pub fn verify_xml_signatures(bytes: &[u8]) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml_signatures_with_policy(bytes, SignatureValidation::default())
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
    verify_xml_signatures_with_policy(
        bytes,
        SignatureValidation {
            signer: Some(validator),
            tsa: None,
        },
    )
}

/// Verify standalone XML with separately configured signer and TSA trust.
pub fn verify_xml_signatures_with_policy(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml(bytes, policy, None)
}

/// Combined XMLDSig/XAdES verification result and eIDAS qualification report (`ETSI EN 319 102-1`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlSignatureEidasAssessment {
    /// Detailed XMLDSig / XAdES integrity, certificate path, and timestamp verification result.
    pub verification: XmlSignatureVerification,
    /// Structured eIDAS / ETSI EN 319 102-1 qualification and validation report.
    pub eidas: EidasValidationReport,
}

/// Evaluate eIDAS signature/seal qualification (`ETSI EN 319 102-1` / `CIR (EU) 2025/1945`) for
/// a verified [`XmlSignatureVerification`] using its matching signer certificate DER and a
/// verified [`TrustListPool`].
pub fn evaluate_xml_signature_eidas(
    verification: &XmlSignatureVerification,
    signer_cert_der: &[u8],
    trust_pool: &TrustListPool,
    crypto_policy: Option<&CryptoPolicy>,
) -> EidasValidationReport {
    let integrity = if verification.integrity_matches() {
        SignatureCheck::Match
    } else if verification.signature_value != SignatureCheck::Match {
        verification.signature_value.clone()
    } else {
        verification
            .references
            .iter()
            .find(|r| r.digest != SignatureCheck::Match)
            .map(|r| r.digest.clone())
            .unwrap_or_else(|| unavailable("missing SignedInfo references"))
    };

    let best_ts = verification
        .timestamps
        .iter()
        .filter(|ev| ev.trusted_interval().is_some())
        .min_by_key(|ev| ev.latest_unix_seconds.unwrap_or(u64::MAX));

    let fallback_path = CertificatePathReport {
        verification_time_unix_seconds: 0,
        status: CertificatePathStatus::Indeterminate,
        chain: Vec::new(),
        revocation: RevocationStatus::NotChecked,
        reason: Some("certificate path validator was not configured".into()),
        matched_anchor_sha256: None,
        direct_trust_anchor: false,
    };
    let path_report = verification
        .certificate_path
        .as_ref()
        .unwrap_or(&fallback_path);

    evaluate_eidas_signature(
        &integrity,
        path_report,
        signer_cert_der,
        best_ts,
        trust_pool,
        crypto_policy,
    )
}

/// Verify standalone XML signatures and evaluate eIDAS qualification against a verified
/// [`TrustListPool`].
pub fn verify_xml_signatures_with_trust_pool(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    trust_pool: &TrustListPool,
    crypto_policy: Option<&CryptoPolicy>,
) -> Result<Vec<XmlSignatureEidasAssessment>, GovXmlError> {
    let verified = verify_xml_inner_with_signers(
        bytes,
        policy,
        None,
        PackageReferenceMode::SiblingOnly,
        false,
    )?;
    Ok(verified
        .into_iter()
        .map(|(verification, signer_der)| {
            let eidas = evaluate_xml_signature_eidas(
                &verification,
                signer_der.as_deref().unwrap_or(&[]),
                trust_pool,
                crypto_policy,
            );
            XmlSignatureEidasAssessment {
                verification,
                eidas,
            }
        })
        .collect())
}

pub(super) type PackageDigest<'a> =
    dyn FnMut(&str, XmlDigestAlgorithm) -> Result<Option<Vec<u8>>, SignatureCheck> + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PackageReferenceMode {
    /// Single sibling filename without directory separators (e-Gov `kousei.xml` / `<DOC>`).
    SiblingOnly,
    /// Container-root-relative path using `/` separators (ETSI ASiC-E / ASiC-S).
    #[cfg(feature = "zip")]
    ContainerRelativePath,
}

pub(super) fn verify_xml(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    package_digest: Option<&mut PackageDigest<'_>>,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml_inner(
        bytes,
        policy,
        package_digest,
        PackageReferenceMode::SiblingOnly,
        false,
    )
}

pub(super) type VerifiedXmlWithSigner = (XmlSignatureVerification, Option<Vec<u8>>);

#[cfg(feature = "zip")]
pub(super) fn verify_xml_with_package_mode_and_signers(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    package_digest: &mut PackageDigest<'_>,
    package_mode: PackageReferenceMode,
) -> Result<Vec<VerifiedXmlWithSigner>, GovXmlError> {
    verify_xml_inner_with_signers(bytes, policy, Some(package_digest), package_mode, false)
}

#[cfg(feature = "zip")]
pub(super) fn verify_issued_xml(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    package_digest: &mut PackageDigest<'_>,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    verify_xml_inner(
        bytes,
        policy,
        Some(package_digest),
        PackageReferenceMode::SiblingOnly,
        true,
    )
}

fn verify_xml_inner(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    package_digest: Option<&mut PackageDigest<'_>>,
    package_mode: PackageReferenceMode,
    issued_only: bool,
) -> Result<Vec<XmlSignatureVerification>, GovXmlError> {
    Ok(
        verify_xml_inner_with_signers(bytes, policy, package_digest, package_mode, issued_only)?
            .into_iter()
            .map(|(report, _)| report)
            .collect(),
    )
}

fn verify_xml_inner_with_signers(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    mut package_digest: Option<&mut PackageDigest<'_>>,
    package_mode: PackageReferenceMode,
    issued_only: bool,
) -> Result<Vec<VerifiedXmlWithSigner>, GovXmlError> {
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
    let root = parsed.root_element();
    let issued = root.tag_name().namespace().is_none()
        && root.has_tag_name("DOC")
        && root.children().any(|node| node.has_tag_name("FRONT"))
        && root
            .children()
            .filter(|node| node.has_tag_name("BODY"))
            .count()
            == 1
        && root
            .children()
            .any(|node| node.has_tag_name((XMLDSIG_NS, "Signature")));
    if issued_only && !issued {
        return Ok(Vec::new());
    }
    if parsed
        .descendants()
        .any(|node| node.ancestors().nth(MAX_XML_DEPTH).is_some())
    {
        return Err(GovXmlError::SizeLimit(format!(
            "signature verification accepts XML depth up to {MAX_XML_DEPTH}"
        )));
    }
    check_c14n_namespace_footprint(&parsed)?;
    drop(parsed);

    let doc = uppsala::parse(&xml).map_err(|error| GovXmlError::XmlParse(error.to_string()))?;
    let signatures = if issued_only {
        doc.document_element()
            .map(|root| doc.child_elements_by_name_ns(root, XMLDSIG_NS, "Signature"))
            .unwrap_or_default()
    } else {
        XmlDocument::find_elements(&doc, XMLDSIG_NS, "Signature")
    };
    if signatures.is_empty() {
        return Ok(Vec::new());
    }
    let (signature_limit, reference_limit) = if package_digest.is_some() {
        (99, 256)
    } else {
        (MAX_SIGNATURES, MAX_REFERENCES)
    };
    if signatures.len() > signature_limit {
        return Err(GovXmlError::SizeLimit(format!(
            "XML contains more than {signature_limit} signatures"
        )));
    }
    validate_document_qnames(&doc).map_err(|error| GovXmlError::XmlParse(error.to_string()))?;
    let ids = if issued {
        IdTargets::for_issued_document(&doc)
    } else {
        let unique = XmlDocument::build_default_id_map(&doc)
            .map_err(|error| GovXmlError::XmlParse(error.to_string()))?;
        IdTargets::Unique(unique)
    };

    let body = issued
        .then(|| {
            doc.document_element().and_then(|root| {
                doc.children_iter(root).find(|&node| {
                    doc.element(node).is_some_and(|element| {
                        element.name.local_name == "BODY" && element.name.namespace_uri.is_none()
                    })
                })
            })
        })
        .flatten();
    let mut count = 0;
    let mut c14n_budget = MAX_TOTAL_C14N_BYTES;
    signatures
        .into_iter()
        .map(|signature| {
            let (mut report, signer_der) = verify_signature(
                &doc,
                &ids,
                signature,
                &mut count,
                reference_limit,
                &mut c14n_budget,
                policy,
                &mut package_digest,
                package_mode,
            )?;
            if let Some(body) = body
                && report.signature_value == SignatureCheck::Match
            {
                report.covers_issued_body = report.references.iter().any(|reference| {
                    reference.digest == SignatureCheck::Match
                        && match &reference.target {
                            Some(XmlReferenceTarget::Document) => true,
                            Some(XmlReferenceTarget::Element { id, .. }) => {
                                ids.resolve(id) == Ok(body)
                            }
                            _ => false,
                        }
                });
            }
            Ok((report, signer_der))
        })
        .collect()
}

enum IdTargets {
    Unique(HashMap<String, NodeId>),
    Issued(HashMap<String, Option<NodeId>>),
}

impl IdTargets {
    fn for_issued_document(doc: &Document<'_>) -> Self {
        // Issued DOC files can repeat ordinary ID attributes (for example,
        // organization codes). Resolve a fragment only when its own ID is unique.
        let matcher = IdAttrMatcher::new(["Id", "ID", "id"]);
        let mut targets = HashMap::new();
        for node in doc
            .descendants(doc.root())
            .into_iter()
            .filter(|&node| doc.has_attributes(node))
        {
            doc.for_each_attribute_full(node, |namespace, _, local, value| {
                if matcher.matches(namespace, local) {
                    targets
                        .entry(value.to_owned())
                        .and_modify(|existing| {
                            if *existing != Some(node) {
                                *existing = None;
                            }
                        })
                        .or_insert(Some(node));
                }
            });
        }
        Self::Issued(targets)
    }

    fn resolve(&self, id: &str) -> Result<NodeId, SignatureCheck> {
        let target = match self {
            Self::Unique(targets) => targets.get(id).copied(),
            Self::Issued(targets) => match targets.get(id) {
                Some(Some(node)) => Some(*node),
                Some(None) => return Err(unavailable("ambiguous reference target ID")),
                None => None,
            },
        };
        target.ok_or_else(|| unavailable("reference target is missing"))
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_signature(
    doc: &Document<'_>,
    ids: &IdTargets,
    signature: NodeId,
    count: &mut usize,
    reference_limit: usize,
    c14n_budget: &mut usize,
    policy: SignatureValidation<'_>,
    package_digest: &mut Option<&mut PackageDigest<'_>>,
    package_mode: PackageReferenceMode,
) -> Result<(XmlSignatureVerification, Option<Vec<u8>>), GovXmlError> {
    let (xades_ltv, ltv_evidence) = xades::extract_ltv(doc, signature);
    let mut result = XmlSignatureVerification {
        id: attr(doc, signature, "Id").map(str::to_owned),
        signature_value: unavailable("expected one SignedInfo element"),
        matching_certificate_sha256: None,
        embedded_certificates: Vec::new(),
        references: Vec::new(),
        covers_issued_body: false,
        signer_trust: SignerTrust::NotEvaluated,
        xades_signer_certificate: None,
        certificate_path: None,
        timestamps: Vec::new(),
        historical_certificate_path: None,
        xades_ltv,
    };
    let Ok(signed_info) = required_child(doc, signature, "SignedInfo") else {
        return Ok((result, None));
    };
    let children: Vec<_> = child_elements(doc, signed_info).collect();
    let [canonicalization, method, references @ ..] = children.as_slice() else {
        result.signature_value = unavailable("incomplete SignedInfo structure");
        return Ok((result, None));
    };
    if !is_dsig(doc, *canonicalization, "CanonicalizationMethod")
        || !is_dsig(doc, *method, "SignatureMethod")
        || references.is_empty()
        || !references
            .iter()
            .all(|&node| is_dsig(doc, node, "Reference"))
    {
        result.signature_value = unavailable("invalid SignedInfo structure");
        return Ok((result, None));
    }
    *count += references.len();
    if *count > reference_limit {
        return Err(GovXmlError::SizeLimit(format!(
            "XML contains more than {reference_limit} signature references"
        )));
    }
    result.references = references
        .iter()
        .map(|&reference| {
            verify_reference(
                doc,
                ids,
                signature,
                reference,
                c14n_budget,
                package_digest,
                package_mode,
            )
        })
        .collect();
    let mut signer_der: Option<Vec<u8>> = None;
    match verify_signature_value(
        doc,
        signature,
        signed_info,
        *canonicalization,
        *method,
        c14n_budget,
    ) {
        Ok(mut certificates) => {
            result.signature_value = SignatureCheck::Match;
            result.embedded_certificates =
                EmbeddedCertificate::for_signers(&certificates.matching, &certificates.other);
            let tsa_override = (!ltv_evidence.is_empty())
                .then(|| {
                    policy.tsa.map(|v| {
                        v.with_embedded_ltv(
                            &ltv_evidence.certificates,
                            &ltv_evidence.crls,
                            &ltv_evidence.ocsp_responses,
                        )
                    })
                })
                .flatten();
            let signer_override = (!ltv_evidence.is_empty())
                .then(|| {
                    policy.signer.map(|v| {
                        v.with_embedded_ltv(
                            &ltv_evidence.certificates,
                            &ltv_evidence.crls,
                            &ltv_evidence.ocsp_responses,
                        )
                    })
                })
                .flatten();
            let effective_tsa = tsa_override.as_ref().or(policy.tsa);
            let effective_signer = signer_override.as_ref().or(policy.signer);

            result.timestamps = xades::timestamps(doc, signature, effective_tsa);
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
                if let Some(validator) = effective_signer {
                    result.certificate_path = Some(validator.indeterminate(
                        "XAdES signer certificate binding could not be established",
                    ));
                    result.signer_trust = if *check == SignatureCheck::Mismatch {
                        SignerTrust::Rejected
                    } else {
                        SignerTrust::Indeterminate
                    };
                }
                return Ok((result, None));
            }
            let unique_signer = match certificates.matching.as_slice() {
                [signer] => Some(signer),
                _ => None,
            };
            signer_der = unique_signer.cloned();
            result.matching_certificate_sha256 =
                unique_signer.map(|der| hex::encode(Sha256::digest(der)));
            if let Some(validator) = effective_signer {
                let interval = (result.integrity_matches()
                    && result.xades_signer_certificate == Some(SignatureCheck::Match))
                .then(|| {
                    result
                        .timestamps
                        .iter()
                        .filter_map(TimestampEvidence::trusted_interval)
                        .min_by_key(|&(_, end)| end)
                })
                .flatten();
                let (report, historical) = match unique_signer {
                    Some(der) => signer_paths(validator, der, &certificates.other, interval),
                    None => (
                        validator.indeterminate(
                            "multiple embedded certificates match the signature key",
                        ),
                        None,
                    ),
                };
                result.signer_trust = SignerTrust::from_path(&report);
                result.historical_certificate_path = historical;
                result.certificate_path = Some(report);
            }
        }
        Err(check) => result.signature_value = check,
    }
    Ok((result, signer_der))
}

#[derive(Default)]
struct SignatureCertificates {
    matching: Vec<Vec<u8>>,
    other: Vec<Vec<u8>>,
}

#[cfg(feature = "experimental-pqc")]
fn xmldsig_pqc_oid(uri: &str) -> Option<x509_cert::der::asn1::ObjectIdentifier> {
    use x509_cert::der::asn1::ObjectIdentifier;
    // Experimental URIs from draft-eastlake-rfc9231bis-xmlsec-uris
    let oid_str = match uri {
        // FIPS 204: ML-DSA
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44" => "2.16.840.1.101.3.4.3.17",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65" => "2.16.840.1.101.3.4.3.18",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87" => "2.16.840.1.101.3.4.3.19",
        // FIPS 205: SLH-DSA (SHA2 & SHAKE parameter sets)
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s" => "2.16.840.1.101.3.4.3.20",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f" => "2.16.840.1.101.3.4.3.21",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s" => "2.16.840.1.101.3.4.3.22",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f" => "2.16.840.1.101.3.4.3.23",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s" => "2.16.840.1.101.3.4.3.24",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f" => "2.16.840.1.101.3.4.3.25",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s" => "2.16.840.1.101.3.4.3.26",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f" => "2.16.840.1.101.3.4.3.27",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s" => "2.16.840.1.101.3.4.3.28",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f" => "2.16.840.1.101.3.4.3.29",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s" => "2.16.840.1.101.3.4.3.30",
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f" => "2.16.840.1.101.3.4.3.31",
        _ => return None,
    };
    Some(ObjectIdentifier::new_unwrap(oid_str))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtendedXmlSigAlg {
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
}

impl ExtendedXmlSigAlg {
    fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            RSA_SHA384 => Some(Self::RsaSha384),
            RSA_SHA512 => Some(Self::RsaSha512),
            ECDSA_SHA256 => Some(Self::EcdsaSha256),
            ECDSA_SHA384 => Some(Self::EcdsaSha384),
            ECDSA_SHA512 => Some(Self::EcdsaSha512),
            SHA256_RSA_MGF1 => Some(Self::RsaPssSha256),
            SHA384_RSA_MGF1 => Some(Self::RsaPssSha384),
            SHA512_RSA_MGF1 => Some(Self::RsaPssSha512),
            _ => None,
        }
    }

    fn is_ecdsa(self) -> bool {
        matches!(
            self,
            Self::EcdsaSha256 | Self::EcdsaSha384 | Self::EcdsaSha512
        )
    }

    fn algorithm_identifier(
        self,
    ) -> Result<x509_cert::spki::AlgorithmIdentifierOwned, SignatureCheck> {
        use x509_cert::der::{Any, asn1::ObjectIdentifier};
        use x509_cert::spki::AlgorithmIdentifierOwned;

        let null_param = || Any::from_der(&[0x05, 0x00]).map_err(|_| unavailable("ASN.1 NULL"));
        match self {
            Self::RsaSha384 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12"),
                parameters: Some(null_param()?),
            }),
            Self::RsaSha512 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13"),
                parameters: Some(null_param()?),
            }),
            Self::EcdsaSha256 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
                parameters: None,
            }),
            Self::EcdsaSha384 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
                parameters: None,
            }),
            Self::EcdsaSha512 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4"),
                parameters: None,
            }),
            Self::RsaPssSha256 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
                parameters: Some(build_rsassa_pss_params_any(
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                    32,
                )?),
            }),
            Self::RsaPssSha384 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
                parameters: Some(build_rsassa_pss_params_any(
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
                    48,
                )?),
            }),
            Self::RsaPssSha512 => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
                parameters: Some(build_rsassa_pss_params_any(
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
                    64,
                )?),
            }),
        }
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// Encode RFC 4055 `RSASSA-PSS-params` for SHA-256/384/512 + MGF1(same hash) + matching saltLength.
fn build_rsassa_pss_params_any(
    hash_oid_content: &[u8],
    salt_len: u8,
) -> Result<x509_cert::der::Any, SignatureCheck> {
    const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    let mut hash_alg_body = der_tlv(0x06, hash_oid_content);
    hash_alg_body.extend_from_slice(&[0x05, 0x00]); // NULL
    let hash_alg = der_tlv(0x30, &hash_alg_body);

    let mut mgf1_body = der_tlv(0x06, OID_MGF1);
    mgf1_body.extend_from_slice(&hash_alg);
    let mgf1_alg = der_tlv(0x30, &mgf1_body);

    let salt_int = der_tlv(0x02, &[salt_len]);

    let mut seq_body = Vec::new();
    seq_body.extend_from_slice(&der_tlv(0xa0, &hash_alg));
    seq_body.extend_from_slice(&der_tlv(0xa1, &mgf1_alg));
    seq_body.extend_from_slice(&der_tlv(0xa2, &salt_int));
    let der = der_tlv(0x30, &seq_body);
    x509_cert::der::Any::from_der(&der)
        .map_err(|_| unavailable("failed to encode RSASSA-PSS-params"))
}

/// Convert RFC 4050 / W3C XMLDSig 1.1 fixed-width raw `r || s` ECDSA signature bytes
/// into ASN.1 DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
fn ecdsa_raw_to_der(raw: &[u8]) -> Result<Vec<u8>, SignatureCheck> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) || raw.len() > 256 {
        return Err(unavailable("invalid XMLDSig ECDSA signature length"));
    }
    let half = raw.len() / 2;
    let encode_pos_int = |slice: &[u8]| -> Result<Vec<u8>, SignatureCheck> {
        let trimmed = match slice.iter().position(|&b| b != 0) {
            Some(idx) => &slice[idx..],
            None => return Err(unavailable("zero ECDSA signature component")),
        };
        let mut body = Vec::with_capacity(trimmed.len() + 1);
        if trimmed[0] & 0x80 != 0 {
            body.push(0x00);
        }
        body.extend_from_slice(trimmed);
        Ok(der_tlv(0x02, &body))
    };
    let mut seq = encode_pos_int(&raw[..half])?;
    seq.extend_from_slice(&encode_pos_int(&raw[half..])?);
    Ok(der_tlv(0x30, &seq))
}

fn verify_extended_signature_value(
    doc: &Document<'_>,
    signature: NodeId,
    signed_info: NodeId,
    canonicalization: NodeId,
    alg: ExtendedXmlSigAlg,
    c14n_budget: &mut usize,
) -> Result<SignatureCertificates, SignatureCheck> {
    use certval::{PkiEnvironment, util::verify_signature_message_rust_crypto};
    use x509_cert::der::asn1::{BitString, ObjectIdentifier};

    const OID_RSA_ENCRYPTION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

    let (mode, prefixes) = canonicalization_parameters(doc, canonicalization)?;
    let value = required_child(doc, signature, "SignatureValue")?;
    let raw_bytes = decode_base64(doc, value, 2048)?;
    let sig_bytes = if alg.is_ecdsa() {
        ecdsa_raw_to_der(&raw_bytes)?
    } else {
        raw_bytes
    };
    let sig_bits = BitString::from_bytes(&sig_bytes)
        .map_err(|_| unavailable("invalid signature value bytes"))?;
    let alg_id = alg.algorithm_identifier()?;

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

    let signed_info_bytes = canonical_bytes(
        doc,
        mode,
        &NodeSet::tree_with_comments(signed_info, doc),
        &prefixes,
        c14n_budget,
    )?;

    let env = PkiEnvironment::new();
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
        let key_compatible = if alg.is_ecdsa() {
            spki.algorithm.oid == OID_EC_PUBLIC_KEY
        } else {
            spki.algorithm.oid == OID_RSA_ENCRYPTION || spki.algorithm.oid == OID_RSASSA_PSS
        };
        let matching = if key_compatible {
            checked = true;
            verify_signature_message_rust_crypto(&env, &signed_info_bytes, &sig_bits, &alg_id, spki)
                .is_ok()
        } else {
            false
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
        Err(unavailable(if alg.is_ecdsa() {
            "no usable embedded ECDSA certificate"
        } else {
            "no usable embedded RSA certificate"
        }))
    }
}

fn verify_signature_value(
    doc: &Document<'_>,
    signature: NodeId,
    signed_info: NodeId,
    canonicalization: NodeId,
    method: NodeId,
    c14n_budget: &mut usize,
) -> Result<SignatureCertificates, SignatureCheck> {
    #[cfg(feature = "experimental-pqc")]
    if let Some(uri) = attr(doc, method, "Algorithm")
        && let Some(pqc_oid) = xmldsig_pqc_oid(uri)
    {
        if child_elements(doc, method).next().is_some() {
            return Err(unsupported(format!("algorithm or parameters for {uri}")));
        }
        return verify_pqc_signature_value(
            doc,
            signature,
            signed_info,
            canonicalization,
            pqc_oid,
            c14n_budget,
        );
    }

    if let Some(uri) = attr(doc, method, "Algorithm")
        && let Some(ext_alg) = ExtendedXmlSigAlg::from_uri(uri)
    {
        if child_elements(doc, method).next().is_some() {
            return Err(unsupported(format!("algorithm or parameters for {uri}")));
        }
        return verify_extended_signature_value(
            doc,
            signature,
            signed_info,
            canonicalization,
            ext_alg,
            c14n_budget,
        );
    }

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
        XmlDigestAlgorithm::Sha256,
        c14n_budget,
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

#[cfg(feature = "experimental-pqc")]
fn verify_pqc_signature_value(
    doc: &Document<'_>,
    signature: NodeId,
    signed_info: NodeId,
    canonicalization: NodeId,
    pqc_oid: x509_cert::der::asn1::ObjectIdentifier,
    c14n_budget: &mut usize,
) -> Result<SignatureCertificates, SignatureCheck> {
    use certval::PkiEnvironment;
    use x509_cert::{der::asn1::BitString, spki::AlgorithmIdentifierOwned};

    // Largest standardized FIPS 205 signature (SLH-DSA-*-256f) is 49,856 bytes (~66.5 KiB Base64).
    const MAX_PQC_SIGNATURE_TEXT_BYTES: usize = 96 * 1024;

    let (mode, prefixes) = canonicalization_parameters(doc, canonicalization)?;
    let value = required_child(doc, signature, "SignatureValue")?;
    let bytes = decode_base64(doc, value, MAX_PQC_SIGNATURE_TEXT_BYTES)?;
    let sig_bits =
        BitString::from_bytes(&bytes).map_err(|_| unavailable("invalid PQC signature value"))?;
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

    let signed_info_bytes = canonical_bytes(
        doc,
        mode,
        &NodeSet::tree_with_comments(signed_info, doc),
        &prefixes,
        c14n_budget,
    )?;
    let alg_id = AlgorithmIdentifierOwned {
        oid: pqc_oid,
        parameters: None,
    };
    let mut env = PkiEnvironment::new();
    env.populate_5280_pki_environment();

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
        let matching = if spki.algorithm.oid == pqc_oid && spki.algorithm.parameters.is_none() {
            checked = true;
            env.verify_signature_message(&env, &signed_info_bytes, &sig_bits, &alg_id, spki)
                .is_ok()
        } else {
            false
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
        Err(unavailable("no usable embedded PQC certificate"))
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_reference(
    doc: &Document<'_>,
    ids: &IdTargets,
    signature: NodeId,
    reference: NodeId,
    c14n_budget: &mut usize,
    package_digest: &mut Option<&mut PackageDigest<'_>>,
    package_mode: PackageReferenceMode,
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
    match reference_digest(
        doc,
        ids,
        signature,
        reference,
        uri,
        &mut result,
        c14n_budget,
        package_digest,
        package_mode,
    ) {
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

#[allow(clippy::too_many_arguments)]
fn reference_digest(
    doc: &Document<'_>,
    ids: &IdTargets,
    signature: NodeId,
    reference: NodeId,
    uri: &str,
    report: &mut XmlReferenceCheck,
    c14n_budget: &mut usize,
    package_digest: &mut Option<&mut PackageDigest<'_>>,
    package_mode: PackageReferenceMode,
) -> Result<bool, SignatureCheck> {
    let (transforms, alg, expected) = reference_fields(doc, reference)?;
    if !uri.is_empty() && !uri.starts_with('#') {
        let resolve = package_digest
            .as_deref_mut()
            .ok_or_else(|| unsupported("external reference"))?;
        if transforms.is_some() {
            return Err(unsupported("transforms on a package file reference"));
        }
        if std::iter::successors(Some(reference), |&node| doc.parent(node)).any(|node| {
            doc.get_attribute_exact(node, Some("http://www.w3.org/XML/1998/namespace"), "base")
                .is_some()
        }) {
            return Err(unsupported("xml:base on a package file reference"));
        }
        let name = match package_mode {
            PackageReferenceMode::SiblingOnly => package_file_name(uri)?,
            #[cfg(feature = "zip")]
            PackageReferenceMode::ContainerRelativePath => normalize_container_relative_path(uri)?,
        };
        report.target = Some(XmlReferenceTarget::PackageEntry {
            name: name.to_string(),
        });
        let digest = resolve(&name, alg)?.ok_or_else(|| unavailable("package entry is missing"))?;
        return Ok(digest == expected);
    }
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
        let target = ids.resolve(&id)?;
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

    Ok(canonical_digest(doc, mode, &nodes, &prefixes, alg, c14n_budget)? == expected)
}

fn reference_fields(
    doc: &Document<'_>,
    reference: NodeId,
) -> Result<(Option<NodeId>, XmlDigestAlgorithm, Vec<u8>), SignatureCheck> {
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
    let alg = match attr(doc, digest_method, "Algorithm") {
        Some(uri) if child_elements(doc, digest_method).next().is_none() => {
            XmlDigestAlgorithm::from_uri(uri)
                .ok_or_else(|| unsupported(format!("algorithm or parameters for {uri}")))?
        }
        Some(uri) => return Err(unsupported(format!("algorithm or parameters for {uri}"))),
        None => return Err(unavailable("missing Algorithm attribute")),
    };
    let expected = decode_base64(doc, digest_value, 256)?;
    if expected.len() != alg.output_len() {
        return Err(unavailable("incorrect digest value length"));
    }
    Ok((transforms, alg, expected))
}

fn decode_package_uri(uri: &str) -> Result<std::borrow::Cow<'_, str>, SignatureCheck> {
    if uri.bytes().any(|byte| matches!(byte, b'#' | b'?'))
        || uri.as_bytes().iter().enumerate().any(|(index, &byte)| {
            byte == b'%'
                && !uri
                    .as_bytes()
                    .get(index + 1..index + 3)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(unsupported("expected a package-local filename URI"));
    }
    percent_decode_str(uri)
        .decode_utf8()
        .map_err(|_| unavailable("package reference is not valid UTF-8"))
}

fn package_file_name(uri: &str) -> Result<std::borrow::Cow<'_, str>, SignatureCheck> {
    let name = decode_package_uri(uri)?;
    if matches!(name.as_ref(), "" | "." | "..")
        || name.contains(['/', '\\', ':'])
        || name.chars().any(char::is_control)
    {
        return Err(unsupported("expected a package-local filename URI"));
    }
    Ok(name)
}

#[cfg(feature = "zip")]
pub(super) fn normalize_container_relative_path(
    uri: &str,
) -> Result<std::borrow::Cow<'_, str>, SignatureCheck> {
    let name = decode_package_uri(uri)?;
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains(['\\', ':'])
        || name.chars().any(char::is_control)
        || name
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Err(unsupported("expected a container-relative path URI"));
    }
    Ok(name)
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
    alg: XmlDigestAlgorithm,
    c14n_budget: &mut usize,
) -> Result<Vec<u8>, SignatureCheck> {
    match alg {
        XmlDigestAlgorithm::Sha256 => {
            canonical_digest_with::<Sha256>(doc, mode, nodes, prefixes, c14n_budget)
        }
        XmlDigestAlgorithm::Sha384 => {
            canonical_digest_with::<Sha384>(doc, mode, nodes, prefixes, c14n_budget)
        }
        XmlDigestAlgorithm::Sha512 => {
            canonical_digest_with::<Sha512>(doc, mode, nodes, prefixes, c14n_budget)
        }
        XmlDigestAlgorithm::Sha3_256 => {
            canonical_digest_with::<Sha3_256>(doc, mode, nodes, prefixes, c14n_budget)
        }
        XmlDigestAlgorithm::Sha3_384 => {
            canonical_digest_with::<Sha3_384>(doc, mode, nodes, prefixes, c14n_budget)
        }
        XmlDigestAlgorithm::Sha3_512 => {
            canonical_digest_with::<Sha3_512>(doc, mode, nodes, prefixes, c14n_budget)
        }
    }
}

fn canonical_digest_with<D: Digest>(
    doc: &Document<'_>,
    mode: C14nMode,
    nodes: &NodeSet,
    prefixes: &[String],
    c14n_budget: &mut usize,
) -> Result<Vec<u8>, SignatureCheck> {
    let limit = (*c14n_budget).min(MAX_C14N_BYTES);
    if limit == 0 {
        return Err(unavailable(
            "cumulative canonicalized XML exceeds the size limit",
        ));
    }
    let mut sink = DigestSink {
        digest: D::new(),
        bytes: 0,
        limit,
    };
    canonicalize_doc_to(doc, mode, Some(nodes), prefixes, &mut sink)
        .map_err(|error| unavailable(format!("canonicalization failed: {error}")))?;
    *c14n_budget = c14n_budget.saturating_sub(sink.bytes);
    if sink.bytes > limit {
        return Err(unavailable("canonicalized XML exceeds the size limit"));
    }
    Ok(sink.digest.finalize().to_vec())
}

struct DigestSink<D: Digest> {
    digest: D,
    bytes: usize,
    limit: usize,
}

impl<D: Digest> C14nSink for DigestSink<D> {
    fn write(&mut self, bytes: &[u8]) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes <= self.limit {
            self.digest.update(bytes);
        }
    }
}

fn canonical_bytes(
    doc: &Document<'_>,
    mode: C14nMode,
    nodes: &NodeSet,
    prefixes: &[String],
    c14n_budget: &mut usize,
) -> Result<Vec<u8>, SignatureCheck> {
    let limit = (*c14n_budget).min(MAX_C14N_BYTES);
    if limit == 0 {
        return Err(unavailable(
            "cumulative canonicalized XML exceeds the size limit",
        ));
    }
    let mut sink = BoundedBufferSink {
        buf: Vec::new(),
        bytes: 0,
        limit,
    };
    canonicalize_doc_to(doc, mode, Some(nodes), prefixes, &mut sink)
        .map_err(|error| unavailable(format!("canonicalization failed: {error}")))?;
    *c14n_budget = c14n_budget.saturating_sub(sink.bytes);
    if sink.bytes > limit {
        return Err(unavailable("canonicalized XML exceeds the size limit"));
    }
    Ok(sink.buf)
}

struct BoundedBufferSink {
    buf: Vec<u8>,
    bytes: usize,
    limit: usize,
}

impl C14nSink for BoundedBufferSink {
    fn write(&mut self, bytes: &[u8]) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes <= self.limit {
            self.buf.extend_from_slice(bytes);
        }
    }
}

/// Estimate the worst-case namespace-inheritance canonicalization footprint across
/// all elements before invoking `bergshamra_c14n::canonicalize_doc_to`.
///
/// `C14nSink::write` cannot short-circuit `canonicalize_doc_to` once a byte cap is
/// exceeded, so a small XML declaring many long `xmlns:*` bindings on an ancestor
/// with thousands of descendant elements could otherwise trigger multi-gigabyte
/// CPU amplification inside C14N.
fn check_c14n_namespace_footprint(doc: &roxmltree::Document<'_>) -> Result<(), GovXmlError> {
    let mut stack = vec![doc.root_element()];
    let mut estimated: usize = 0;
    while let Some(node) = stack.pop() {
        let mut in_scope_ns_bytes: usize = 0;
        for ns in node.namespaces() {
            // ` xmlns:prefix="uri"` (10 fixed bytes) or ` xmlns="uri"` (9 fixed bytes).
            let decl_len = match ns.name() {
                Some(prefix) => 10usize
                    .saturating_add(prefix.len())
                    .saturating_add(ns.uri().len()),
                None => 9usize.saturating_add(ns.uri().len()),
            };
            in_scope_ns_bytes = in_scope_ns_bytes.saturating_add(decl_len);
            if estimated.saturating_add(in_scope_ns_bytes) > MAX_C14N_ESTIMATED_BYTES {
                return Err(GovXmlError::SizeLimit(format!(
                    "estimated XML canonicalization namespace footprint exceeds {MAX_C14N_ESTIMATED_BYTES} bytes"
                )));
            }
        }
        estimated = estimated.saturating_add(in_scope_ns_bytes);
        for child in node.children() {
            if child.is_element() {
                stack.push(child);
            }
        }
    }
    Ok(())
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
