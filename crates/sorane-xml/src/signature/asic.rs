// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline cryptographic verification of ETSI EN 319 162 / TS 119 162 ASiC-E and ASiC-S
//! ZIP signature containers (`.asice` / `.asics`).
//!
//! Verifies detached XMLDSig / XAdES signatures stored in `META-INF/*signatures*.xml` and
//! `META-INF/*ASiCManifest*.xml` data-object digests against raw ZIP entry bytes without
//! network access.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::{
    SignatureCheck, SignatureValidation,
    pki::CertificateValidator,
    xml::{
        MAX_XML_SIGNATURE_INPUT_BYTES, PackageReferenceMode, XmlDigestAlgorithm,
        XmlReferenceTarget, XmlSignatureVerification, normalize_container_relative_path,
        verify_xml_with_package_mode,
    },
};
use crate::{
    GovXmlError,
    xml_util::{DoctypePolicy, XmlParseOptions, decode_signed_xml, parse_xml_with_options},
    zip::{MAX_TOTAL_BYTES, MAX_ZIP_ENTRIES, ZipArchive},
};

/// Upper bound on the compressed ASiC ZIP input.
pub const MAX_ASIC_ZIP_INPUT_BYTES: usize = MAX_TOTAL_BYTES;
const MAX_METADATA_BYTES: usize = 32 * 1024 * 1024;
const MAX_MANIFEST_ENTRIES: usize = 256;

/// Recognized ETSI EN 319 162 ASiC container profile.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsicContainerKind {
    /// Associated Signature Container — Extended (`application/vnd.etsi.asic-e+zip`).
    AsicE,
    /// Associated Signature Container — Simple (`application/vnd.etsi.asic-s+zip`).
    AsicS,
    /// Container with ASiC signature/manifest entries but no recognized `mimetype`.
    Unknown,
}

/// Digest check for one `<DataObjectReference>` inside an `ASiCManifest` XML.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicManifestEntryCheck {
    /// Literal `URI` attribute from `<DataObjectReference>`.
    pub uri: String,
    /// Optional `MimeType` attribute from `<DataObjectReference>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Validated container-relative ZIP entry path when the URI is supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_entry: Option<String>,
    /// Digest algorithm URI from `<ds:DigestMethod Algorithm="...">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<String>,
    /// Result of comparing the ZIP entry's raw byte digest with `<ds:DigestValue>`.
    pub digest: SignatureCheck,
}

/// Verification result for one `META-INF/*ASiCManifest*.xml` entry.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicManifestVerification {
    /// ZIP entry path of the manifest XML.
    pub name: String,
    /// `URI` attribute of `<SigReference>`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_reference_uri: Option<String>,
    /// `MimeType` attribute of `<SigReference>`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_reference_mime_type: Option<String>,
    /// Digest verification checks for each `<DataObjectReference>`.
    pub entries: Vec<AsicManifestEntryCheck>,
    /// Whether a matching `XAdESSignatures` signature cryptographically covers this manifest file.
    pub covered_by_signature: bool,
}

impl AsicManifestVerification {
    /// Return `true` when the manifest contains at least one data-object reference and every
    /// entry digest matches its ZIP entry bytes.
    pub fn all_digests_match(&self) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|entry| entry.digest == SignatureCheck::Match)
    }
}

/// Signature checks from one `META-INF/*signatures*.xml` file inside an ASiC container.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicSignatureSource {
    /// ZIP entry path holding the XAdES/XMLDSig signatures.
    pub name: String,
    /// Signatures verified inside this XML file.
    pub signatures: Vec<XmlSignatureVerification>,
}

/// Complete verification report for an ETSI ASiC-E or ASiC-S ZIP container.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicZipVerification {
    /// Detected ASiC container profile (`asic_e`, `asic_s`, or `unknown`).
    pub container_kind: AsicContainerKind,
    /// Trimmed ASCII value of the root `mimetype` entry, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
    /// Signature XML files inspected under `META-INF/`.
    pub sources: Vec<AsicSignatureSource>,
    /// `ASiCManifest` XML files inspected under `META-INF/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<AsicManifestVerification>,
    /// ZIP entries cryptographically covered by matching signatures (directly or via a
    /// signature-covered matching `ASiCManifest`).
    pub covered_entries: Vec<String>,
    /// All remaining ZIP entries not in `covered_entries` (typically `mimetype`, signature XMLs,
    /// and any unsigned files).
    pub uncovered_entries: Vec<String>,
}

impl AsicZipVerification {
    /// Whether at least one signature was verified, every discovered signature and covered
    /// manifest digest matches, no manifest contains a digest mismatch, and at least one
    /// container entry is covered.
    pub fn integrity_matches(&self) -> bool {
        let sig_count: usize = self.sources.iter().map(|s| s.signatures.len()).sum();
        if sig_count == 0 || self.covered_entries.is_empty() {
            return false;
        }
        let all_sigs_ok = self
            .sources
            .iter()
            .flat_map(|source| &source.signatures)
            .all(XmlSignatureVerification::integrity_matches);
        if !all_sigs_ok {
            return false;
        }
        self.manifests.iter().all(|manifest| {
            let no_mismatch = manifest
                .entries
                .iter()
                .all(|entry| entry.digest != SignatureCheck::Mismatch);
            if manifest.covered_by_signature {
                no_mismatch && manifest.all_digests_match()
            } else {
                no_mismatch
            }
        })
    }
}

/// Return `true` if `bytes` is a ZIP archive classified as an ETSI ASiC-E or ASiC-S container.
pub fn is_asic_zip(bytes: &[u8]) -> bool {
    crate::formats::egov::is_asic_zip(bytes)
}

/// Verify detached XAdES/XMLDSig signatures and `ASiCManifest` digests in an ETSI ASiC-E/S ZIP.
///
/// Relative URIs resolve from the container root against exact raw ZIP entry bytes (before any
/// text decoding or XML parsing). No external resources are resolved.
pub fn verify_asic_zip(
    bytes: &[u8],
    validator: Option<&CertificateValidator>,
) -> Result<AsicZipVerification, GovXmlError> {
    verify_asic_zip_with_policy(
        bytes,
        SignatureValidation {
            signer: validator,
            tsa: None,
        },
    )
}

/// Verify an ETSI ASiC-E or ASiC-S ZIP container with separate signer and TSA trust policies.
pub fn verify_asic_zip_with_policy(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
) -> Result<AsicZipVerification, GovXmlError> {
    if bytes.len() > MAX_ASIC_ZIP_INPUT_BYTES {
        return Err(GovXmlError::SizeLimit(
            "compressed ASiC ZIP limit exceeded".into(),
        ));
    }

    let archive = ZipArchive::open(bytes)?;
    let mut all_entry_names = BTreeSet::new();
    let mut entries = BTreeMap::new();
    let mut expanded_bytes = 0usize;

    for entry in archive.entries() {
        if !all_entry_names.insert(entry.name.clone())
            || entries.insert(entry.name.as_str(), entry).is_some()
        {
            return Err(GovXmlError::Zip(format!(
                "duplicate ZIP entry '{}'",
                entry.name
            )));
        }
        expanded_bytes = expanded_bytes.saturating_add(entry.uncompressed_size);
        if all_entry_names.len() > MAX_ZIP_ENTRIES || expanded_bytes > MAX_TOTAL_BYTES {
            return Err(GovXmlError::SizeLimit(
                "expanded ASiC ZIP limit exceeded".into(),
            ));
        }
    }

    let mimetype = entries
        .get("mimetype")
        .filter(|entry| entry.uncompressed_size <= 256)
        .and_then(|entry| archive.read_signed_entry(entry).ok())
        .and_then(|raw| String::from_utf8(raw).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut container_kind = match mimetype.as_deref() {
        Some(m) if m.eq_ignore_ascii_case("application/vnd.etsi.asic-e+zip") => {
            AsicContainerKind::AsicE
        }
        Some(m) if m.eq_ignore_ascii_case("application/vnd.etsi.asic-s+zip") => {
            AsicContainerKind::AsicS
        }
        _ => AsicContainerKind::Unknown,
    };

    let mut metadata_bytes = 0usize;
    let mut digests: BTreeMap<(&str, XmlDigestAlgorithm), Result<Vec<u8>, SignatureCheck>> =
        BTreeMap::new();
    let mut sources = Vec::new();
    let mut directly_covered = BTreeSet::new();
    let mut manifest_paths = Vec::new();

    for (&name, entry) in &entries {
        if is_asic_signatures_xml_path(name) {
            let xml = archive.read_signed_entry(entry)?;
            metadata_bytes = metadata_bytes.saturating_add(xml.len());
            if xml.len() > MAX_XML_SIGNATURE_INPUT_BYTES || metadata_bytes > MAX_METADATA_BYTES {
                return Err(GovXmlError::SizeLimit(
                    "ASiC signature XML limit exceeded".into(),
                ));
            }
            let mut resolve = |target: &str, alg: XmlDigestAlgorithm| {
                resolve_entry_digest(&archive, &entries, &mut digests, target, alg)
            };
            let signatures = verify_xml_with_package_mode(
                &xml,
                policy,
                &mut resolve,
                PackageReferenceMode::ContainerRelativePath,
            )?;
            for sig in &signatures {
                if sig.integrity_matches() {
                    for reference in &sig.references {
                        if let Some(XmlReferenceTarget::PackageEntry { name: entry_name }) =
                            &reference.target
                        {
                            directly_covered.insert(entry_name.clone());
                        }
                    }
                }
            }
            sources.push(AsicSignatureSource {
                name: name.to_owned(),
                signatures,
            });
        } else if is_asic_manifest_xml_path(name) {
            manifest_paths.push((name, *entry));
        }
    }

    let mut covered = directly_covered.clone();
    let mut manifests = Vec::with_capacity(manifest_paths.len());

    for (name, entry) in manifest_paths {
        let xml = archive.read_signed_entry(entry)?;
        metadata_bytes = metadata_bytes.saturating_add(xml.len());
        if xml.len() > MAX_XML_SIGNATURE_INPUT_BYTES || metadata_bytes > MAX_METADATA_BYTES {
            return Err(GovXmlError::SizeLimit(
                "ASiC manifest XML limit exceeded".into(),
            ));
        }
        let covered_by_signature = directly_covered.contains(name);
        let manifest = verify_asic_manifest_xml(
            name,
            &xml,
            covered_by_signature,
            &archive,
            &entries,
            &mut digests,
        )?;
        if manifest.covered_by_signature && manifest.all_digests_match() {
            for item in &manifest.entries {
                if let Some(resolved) = &item.resolved_entry {
                    covered.insert(resolved.clone());
                }
            }
        }
        manifests.push(manifest);
    }

    if container_kind == AsicContainerKind::Unknown {
        if !manifests.is_empty() || sources.len() > 1 {
            container_kind = AsicContainerKind::AsicE;
        } else if !sources.is_empty() {
            container_kind = AsicContainerKind::AsicS;
        }
    }

    let uncovered_entries = all_entry_names.difference(&covered).cloned().collect();
    let covered_entries = covered.into_iter().collect();

    Ok(AsicZipVerification {
        container_kind,
        mimetype,
        sources,
        manifests,
        covered_entries,
        uncovered_entries,
    })
}

fn resolve_entry_digest<'a>(
    archive: &ZipArchive<'_>,
    entries: &BTreeMap<&'a str, &'a crate::zip::ZipEntryInfo>,
    digests: &mut BTreeMap<(&'a str, XmlDigestAlgorithm), Result<Vec<u8>, SignatureCheck>>,
    target: &str,
    alg: XmlDigestAlgorithm,
) -> Result<Option<Vec<u8>>, SignatureCheck> {
    let Some(entry) = entries.get(target) else {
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
}

fn verify_asic_manifest_xml<'a>(
    manifest_name: &str,
    xml_bytes: &[u8],
    covered_by_signature: bool,
    archive: &ZipArchive<'_>,
    entries: &BTreeMap<&'a str, &'a crate::zip::ZipEntryInfo>,
    digests: &mut BTreeMap<(&'a str, XmlDigestAlgorithm), Result<Vec<u8>, SignatureCheck>>,
) -> Result<AsicManifestVerification, GovXmlError> {
    let decoded = decode_signed_xml(xml_bytes)?;
    let parsed = parse_xml_with_options(
        &decoded,
        XmlParseOptions::default()
            .with_max_bytes(MAX_XML_SIGNATURE_INPUT_BYTES)
            .with_doctype_policy(DoctypePolicy::RejectAll),
    )?;
    let root = parsed.root_element();
    if root.tag_name().name() != "ASiCManifest" {
        return Err(GovXmlError::XmlParse(format!(
            "ASiC manifest '{manifest_name}' must have <ASiCManifest> root element"
        )));
    }

    let sig_ref = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SigReference");
    let sig_reference_uri = sig_ref.and_then(|n| n.attribute("URI").map(str::to_owned));
    let sig_reference_mime_type = sig_ref.and_then(|n| n.attribute("MimeType").map(str::to_owned));

    let mut checks = Vec::new();
    for node in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "DataObjectReference")
    {
        if checks.len() >= MAX_MANIFEST_ENTRIES {
            return Err(GovXmlError::SizeLimit(format!(
                "ASiC manifest '{manifest_name}' exceeds {MAX_MANIFEST_ENTRIES} data object references"
            )));
        }
        let uri = node.attribute("URI").unwrap_or("").to_owned();
        let mime_type = node.attribute("MimeType").map(str::to_owned);
        let digest_method = node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "DigestMethod");
        let digest_value_node = node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "DigestValue");
        let alg_uri = digest_method
            .and_then(|n| n.attribute("Algorithm"))
            .map(str::to_owned);

        let (resolved_entry, digest) = if uri.is_empty() {
            (
                None,
                SignatureCheck::Unavailable("missing DataObjectReference URI".into()),
            )
        } else {
            match normalize_container_relative_path(&uri) {
                Err(check) => (None, check),
                Ok(resolved) => {
                    let resolved_owned = resolved.into_owned();
                    let check = verify_manifest_entry_digest(
                        &resolved_owned,
                        alg_uri.as_deref(),
                        digest_value_node,
                        archive,
                        entries,
                        digests,
                    );
                    (Some(resolved_owned), check)
                }
            }
        };

        checks.push(AsicManifestEntryCheck {
            uri,
            mime_type,
            resolved_entry,
            digest_algorithm: alg_uri,
            digest,
        });
    }

    Ok(AsicManifestVerification {
        name: manifest_name.to_owned(),
        sig_reference_uri,
        sig_reference_mime_type,
        entries: checks,
        covered_by_signature,
    })
}

fn verify_manifest_entry_digest<'a>(
    resolved_entry: &str,
    alg_uri: Option<&str>,
    digest_value_node: Option<roxmltree::Node<'_, '_>>,
    archive: &ZipArchive<'_>,
    entries: &BTreeMap<&'a str, &'a crate::zip::ZipEntryInfo>,
    digests: &mut BTreeMap<(&'a str, XmlDigestAlgorithm), Result<Vec<u8>, SignatureCheck>>,
) -> SignatureCheck {
    let Some(uri) = alg_uri else {
        return SignatureCheck::Unavailable("missing DigestMethod Algorithm attribute".into());
    };
    let Some(alg) = XmlDigestAlgorithm::from_uri(uri) else {
        return SignatureCheck::Unsupported(format!("digest algorithm {uri}"));
    };
    let Some(dv_node) = digest_value_node else {
        return SignatureCheck::Unavailable("missing DigestValue element".into());
    };
    let text: String = dv_node
        .children()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect();
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.len() > 256 {
        return SignatureCheck::Unavailable("DigestValue exceeds size limit".into());
    }
    let Ok(expected) = STANDARD.decode(compact.as_bytes()) else {
        return SignatureCheck::Unavailable("invalid Base64 in DigestValue".into());
    };
    if expected.len() != alg.output_len() {
        return SignatureCheck::Unavailable("incorrect digest value length".into());
    }
    match resolve_entry_digest(archive, entries, digests, resolved_entry, alg) {
        Ok(Some(actual)) => {
            if actual == expected {
                SignatureCheck::Match
            } else {
                SignatureCheck::Mismatch
            }
        }
        Ok(None) => SignatureCheck::Unavailable("package entry is missing".into()),
        Err(check) => check,
    }
}

fn is_asic_signatures_xml_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("meta-inf/") else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(".xml") && rest.contains("signatures")
}

fn is_asic_manifest_xml_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("meta-inf/") else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(".xml") && rest.contains("asicmanifest")
}
