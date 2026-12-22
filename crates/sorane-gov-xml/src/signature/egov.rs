// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline XMLDSig verification of e-Gov application ZIPs.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    SignatureCheck, SignatureValidation,
    pki::CertificateValidator,
    xml::{
        MAX_XML_SIGNATURE_INPUT_BYTES, XmlReferenceTarget, XmlSignatureVerification, verify_xml,
    },
};
use crate::{
    GovXmlError,
    zip::{MAX_TOTAL_BYTES, ZipArchive},
};

/// Upper bound on the compressed ZIP input.
pub const MAX_EGOV_ZIP_INPUT_BYTES: usize = MAX_TOTAL_BYTES;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Signature checks from one e-Gov configuration XML file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgovSignatureSource {
    /// ZIP entry holding the signatures.
    pub name: String,
    /// Signatures found in the XML.
    pub signatures: Vec<XmlSignatureVerification>,
}

/// Package signatures and explicit coverage of detached file references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgovZipVerification {
    /// Configuration XML files checked, including unsigned ones.
    pub sources: Vec<EgovSignatureSource>,
    /// Files named by a fully matching XML signature, regardless of PKI trust.
    pub covered_entries: Vec<String>,
    /// All remaining files, including configuration XML and styling resources.
    pub uncovered_entries: Vec<String>,
}

impl EgovZipVerification {
    /// Whether the ZIP contains at least one signature, every discovered signature
    /// matches, and at least one detached file is covered.
    pub fn integrity_matches(&self) -> bool {
        !self.covered_entries.is_empty()
            && self
                .sources
                .iter()
                .flat_map(|source| &source.signatures)
                .all(XmlSignatureVerification::integrity_matches)
    }
}

/// Verify e-Gov signatures in `kousei.xml` and timestamp-suffixed configuration XML.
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
    let archive = ZipArchive::open(bytes)?;
    let mut entries = BTreeMap::new();
    for entry in archive.entries() {
        if entries.insert(entry.name.as_str(), entry).is_some() {
            return Err(GovXmlError::Zip(format!(
                "duplicate ZIP entry '{}'",
                entry.name
            )));
        }
    }

    let mut sources = Vec::new();
    let mut covered = BTreeSet::new();
    let mut digests = BTreeMap::new();
    let mut metadata_bytes = 0;
    for (&name, entry) in &entries {
        let (dir, file) = name
            .rsplit_once('/')
            .map_or(("", name), |(dir, file)| (&name[..dir.len() + 1], file));
        if !is_configuration_xml(file) {
            continue;
        }
        metadata_bytes += entry.uncompressed_size;
        if entry.uncompressed_size > MAX_XML_SIGNATURE_INPUT_BYTES
            || metadata_bytes > MAX_METADATA_BYTES
        {
            return Err(GovXmlError::SizeLimit(
                "e-Gov signature XML limit exceeded".into(),
            ));
        }
        let xml = archive.read_signed_entry(entry)?;
        let mut resolve = |file: &str| {
            let path = format!("{dir}{file}");
            let Some(entry) = entries.get(path.as_str()) else {
                return Ok(None);
            };
            let digest = digests.entry(entry.name.as_str()).or_insert_with(|| {
                archive
                    .read_signed_entry(entry)
                    .map(|bytes| Sha256::digest(bytes).into())
                    .map_err(|err| SignatureCheck::Unavailable(err.to_string()))
            });
            digest.clone().map(Some)
        };
        let mut signatures = verify_xml(&xml, policy, Some(&mut resolve))?;
        for signature in &mut signatures {
            let matches = signature.integrity_matches();
            for reference in &mut signature.references {
                if let Some(XmlReferenceTarget::PackageEntry { name }) = &mut reference.target {
                    name.insert_str(0, dir);
                    if matches {
                        covered.insert(name.clone());
                    }
                }
            }
        }
        sources.push(EgovSignatureSource {
            name: name.to_owned(),
            signatures,
        });
    }

    Ok(EgovZipVerification {
        sources,
        uncovered_entries: entries
            .keys()
            .filter(|&&name| !covered.contains(name))
            .map(|&name| name.to_owned())
            .collect(),
        covered_entries: covered.into_iter().collect(),
    })
}

fn is_configuration_xml(name: &str) -> bool {
    name.strip_prefix("kousei")
        .and_then(|suffix| suffix.strip_suffix(".xml"))
        .is_some_and(|stamp| {
            stamp.is_empty() || (stamp.len() == 17 && stamp.bytes().all(|b| b.is_ascii_digit()))
        })
}
