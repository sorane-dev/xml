// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline XMLDSig verification of e-Gov application and issued-document ZIPs.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[cfg(feature = "pdf-signature-verification")]
use super::pdf::{
    MAX_PDF_SIGNATURE_INPUT_BYTES, PdfCoverage, PdfRevisionPostUpdate, PdfSignatureVerification,
    verify_pdf_signatures,
};
use super::{
    SignatureCheck, SignatureValidation,
    pki::CertificateValidator,
    xml::{
        MAX_XML_SIGNATURE_INPUT_BYTES, XmlDigestAlgorithm, XmlReferenceTarget,
        XmlSignatureVerification, verify_issued_xml, verify_xml,
    },
};
use crate::{
    GovXmlError,
    xml_util::sniff_head,
    zip::{MAX_TOTAL_BYTES, MAX_ZIP_ENTRIES, ZipArchive, is_zip_bytes, nested_zip_stem},
};

/// Upper bound on the compressed ZIP input.
pub const MAX_EGOV_ZIP_INPUT_BYTES: usize = MAX_TOTAL_BYTES;
const MAX_METADATA_BYTES: usize = 32 * 1024 * 1024;
#[cfg(feature = "pdf-signature-verification")]
const MAX_PDF_ENTRIES_PER_ZIP: usize = 16;

/// Signature checks from one e-Gov configuration XML file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgovSignatureSource {
    /// ZIP entry holding the signatures.
    pub name: String,
    /// Whether this signed XML is the cover document of an issued e-Gov record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub issued_document: bool,
    /// Signatures found in the XML.
    pub signatures: Vec<XmlSignatureVerification>,
}

/// PDF PAdES / CMS signature checks from a PDF entry embedded in a ZIP package.
#[cfg(feature = "pdf-signature-verification")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgovPdfSignatureSource {
    /// ZIP entry path of the PDF document.
    pub name: String,
    /// Signatures verified inside the PDF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<PdfSignatureVerification>,
    /// Verification error if the PDF could not be parsed for signature checking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Package signatures and explicit coverage of detached file references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgovZipVerification {
    /// Configuration XML files checked, including unsigned ones.
    pub sources: Vec<EgovSignatureSource>,
    /// Embedded PDF signature verification results, when present.
    #[cfg(feature = "pdf-signature-verification")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pdf_sources: Vec<EgovPdfSignatureSource>,
    /// Files named by a fully matching XML signature, regardless of PKI trust.
    pub covered_entries: Vec<String>,
    /// All remaining files, including configuration XML and styling resources.
    pub uncovered_entries: Vec<String>,
}

impl EgovZipVerification {
    /// Whether all discovered signatures match and at least one detached file,
    /// an issued cover document's body, or an embedded PDF signature is covered.
    pub fn integrity_matches(&self) -> bool {
        let xml_covered = !self.covered_entries.is_empty()
            || self
                .sources
                .iter()
                .flat_map(|source| &source.signatures)
                .any(|signature| signature.covers_issued_body);
        let xml_ok = self
            .sources
            .iter()
            .flat_map(|source| &source.signatures)
            .all(XmlSignatureVerification::integrity_matches);
        #[cfg(feature = "pdf-signature-verification")]
        {
            let pdf_present = self
                .pdf_sources
                .iter()
                .any(|src| !src.signatures.is_empty() || src.error.is_some());
            let pdf_ok = self.pdf_sources.iter().all(|src| {
                src.error.is_none()
                    && src.signatures.iter().all(|sig| {
                        sig.check == SignatureCheck::Match
                            && sig.post_signature_update
                                != Some(PdfRevisionPostUpdate::ContentModified)
                            && sig.coverage != PdfCoverage::Unverified
                    })
            });
            (xml_covered || pdf_present) && xml_ok && pdf_ok
        }
        #[cfg(not(feature = "pdf-signature-verification"))]
        {
            xml_covered && xml_ok
        }
    }
}

/// Verify e-Gov application configuration XML or issued cover XML in a ZIP.
///
/// Bulk downloads may contain one additional level of ZIP archives.
///
/// Detached references resolve only to a sibling filename inside the opened ZIP.
/// Files are hashed as original entry bytes, before text decoding or parsing.
pub fn verify_egov_zip(
    bytes: &[u8],
    validator: Option<&CertificateValidator>,
) -> Result<EgovZipVerification, GovXmlError> {
    verify_egov_zip_with_policy(
        bytes,
        SignatureValidation {
            signer: validator,
            tsa: None,
        },
    )
}

/// Verify an e-Gov ZIP with separate document-signing and timestamping trust policies.
pub fn verify_egov_zip_with_policy(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
) -> Result<EgovZipVerification, GovXmlError> {
    if bytes.len() > MAX_EGOV_ZIP_INPUT_BYTES {
        return Err(GovXmlError::SizeLimit(
            "compressed e-Gov ZIP limit exceeded".into(),
        ));
    }
    let mut verification = ZipVerification::default();
    verification.inspect_archive(bytes, "", true, policy)?;
    Ok(EgovZipVerification {
        sources: verification.sources,
        #[cfg(feature = "pdf-signature-verification")]
        pdf_sources: verification.pdf_sources,
        uncovered_entries: verification
            .entries
            .difference(&verification.covered)
            .cloned()
            .collect(),
        covered_entries: verification.covered.into_iter().collect(),
    })
}

#[derive(Default)]
struct ZipVerification {
    sources: Vec<EgovSignatureSource>,
    #[cfg(feature = "pdf-signature-verification")]
    pdf_sources: Vec<EgovPdfSignatureSource>,
    #[cfg(feature = "pdf-signature-verification")]
    pdf_checked_count: usize,
    entries: BTreeSet<String>,
    covered: BTreeSet<String>,
    metadata_bytes: usize,
    expanded_bytes: usize,
}

impl ZipVerification {
    fn inspect_archive(
        &mut self,
        bytes: &[u8],
        prefix: &str,
        allow_nested: bool,
        policy: SignatureValidation<'_>,
    ) -> Result<(), GovXmlError> {
        let archive = ZipArchive::open(bytes)?;
        let mut entries = BTreeMap::new();
        for entry in archive.entries() {
            let path = format!("{prefix}{}", entry.name);
            if !self.entries.insert(path) || entries.insert(entry.name.as_str(), entry).is_some() {
                return Err(GovXmlError::Zip(format!(
                    "duplicate ZIP entry '{prefix}{}'",
                    entry.name
                )));
            }
            self.expanded_bytes += entry.uncompressed_size;
            if self.entries.len() > MAX_ZIP_ENTRIES || self.expanded_bytes > MAX_TOTAL_BYTES {
                return Err(GovXmlError::SizeLimit(
                    "expanded e-Gov ZIP limit exceeded".into(),
                ));
            }
        }

        let mut digests = BTreeMap::new();
        for (&name, entry) in &entries {
            if allow_nested && let Some(stem) = nested_zip_stem(name) {
                let nested = archive.read_signed_entry(entry)?;
                if is_zip_bytes(&nested) {
                    self.inspect_archive(&nested, &format!("{prefix}{stem}/"), false, policy)?;
                }
                continue;
            }

            let (dir, file) = name
                .rsplit_once('/')
                .map_or(("", name), |(dir, file)| (&name[..dir.len() + 1], file));

            #[cfg(feature = "pdf-signature-verification")]
            if file
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pdf"))
            {
                if entry.uncompressed_size > MAX_PDF_SIGNATURE_INPUT_BYTES {
                    self.pdf_sources.push(EgovPdfSignatureSource {
                        name: format!("{prefix}{name}"),
                        signatures: Vec::new(),
                        error: Some(format!(
                            "PDF entry exceeds signature verification size limit ({MAX_PDF_SIGNATURE_INPUT_BYTES} bytes)"
                        )),
                    });
                    continue;
                }
                let pdf_bytes = archive.read_signed_entry(entry)?;
                if pdf_bytes[..pdf_bytes.len().min(1024)]
                    .windows(5)
                    .any(|w| w == b"%PDF-")
                {
                    if self.pdf_checked_count >= MAX_PDF_ENTRIES_PER_ZIP {
                        self.pdf_sources.push(EgovPdfSignatureSource {
                            name: format!("{prefix}{name}"),
                            signatures: Vec::new(),
                            error: Some(format!(
                                "PDF signature verification entry limit ({MAX_PDF_ENTRIES_PER_ZIP}) exceeded"
                            )),
                        });
                        continue;
                    }
                    self.pdf_checked_count += 1;
                    match verify_pdf_signatures(&pdf_bytes, policy) {
                        Ok(signatures) if !signatures.is_empty() => {
                            self.pdf_sources.push(EgovPdfSignatureSource {
                                name: format!("{prefix}{name}"),
                                signatures,
                                error: None,
                            });
                        }
                        Ok(_) => {}
                        Err(err) => {
                            self.pdf_sources.push(EgovPdfSignatureSource {
                                name: format!("{prefix}{name}"),
                                signatures: Vec::new(),
                                error: Some(err.to_string()),
                            });
                        }
                    }
                }
                continue;
            }

            let configuration = is_configuration_xml(file);
            if !configuration
                && !file
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("xml"))
            {
                continue;
            }
            let xml = archive.read_signed_entry(entry)?;
            if !configuration && !may_be_issued_xml(&xml) {
                continue;
            }
            self.metadata_bytes += xml.len();
            if xml.len() > MAX_XML_SIGNATURE_INPUT_BYTES || self.metadata_bytes > MAX_METADATA_BYTES
            {
                return Err(GovXmlError::SizeLimit(
                    "e-Gov signature XML limit exceeded".into(),
                ));
            }
            let mut resolve = |file: &str, alg: XmlDigestAlgorithm| {
                let path = format!("{dir}{file}");
                let Some(entry) = entries.get(path.as_str()) else {
                    return Ok(None);
                };
                let digest = digests
                    .entry((entry.name.as_str(), alg))
                    .or_insert_with(|| {
                        archive
                            .read_signed_entry(entry)
                            .map(|bytes| alg.digest_bytes(&bytes))
                            .map_err(|err| SignatureCheck::Unavailable(err.to_string()))
                    });
                digest.clone().map(Some)
            };
            let mut signatures = if configuration {
                verify_xml(&xml, policy, Some(&mut resolve))?
            } else {
                verify_issued_xml(&xml, policy, &mut resolve)?
            };
            if signatures.is_empty() && !configuration {
                continue;
            }
            for signature in &mut signatures {
                let matches = signature.integrity_matches();
                for reference in &mut signature.references {
                    if let Some(XmlReferenceTarget::PackageEntry { name }) = &mut reference.target {
                        name.insert_str(0, dir);
                        name.insert_str(0, prefix);
                        if matches {
                            self.covered.insert(name.clone());
                        }
                    }
                }
            }
            self.sources.push(EgovSignatureSource {
                name: format!("{prefix}{name}"),
                issued_document: !configuration,
                signatures,
            });
        }
        Ok(())
    }
}

/// Sniff the unqualified DOC tag before applying the strict signature XML parser.
fn may_be_issued_xml(xml: &[u8]) -> bool {
    let head = sniff_head(xml, xml.len());
    head.match_indices("<DOC").any(|(i, _)| {
        head.as_bytes()
            .get(i + 4)
            .is_some_and(|byte| byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/'))
    })
}

fn is_configuration_xml(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .strip_prefix("kousei")
        .and_then(|suffix| suffix.strip_suffix(".xml"))
        .is_some_and(|stamp| {
            stamp.is_empty() || (stamp.len() == 17 && stamp.bytes().all(|b| b.is_ascii_digit()))
        })
}
