// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline cryptographic verification of ETSI EN 319 162 / TS 119 162 ASiC-E and ASiC-S
//! ZIP signature containers (`.asice` / `.asics`).
//!
//! Supports:
//! - Detached XAdES/XMLDSig signatures in `META-INF/*signatures*.xml`,
//! - Detached CAdES/CMS signatures in `META-INF/*signature*.p7s` (including CAdES-T
//!   `id-aa-signatureTimeStampToken` and historical signer path validation),
//! - Detached RFC 3161 timestamps in `META-INF/*timestamp*.tst` (ASiC-S and ASiC-E
//!   `ASiCArchiveManifest` evidence containers), and
//! - `META-INF/*ASiCManifest*.xml` / `META-INF/*ASiCArchiveManifest*.xml` data-object digests
//!   verified against raw ZIP entry bytes without network access.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::{
    SignatureCheck, SignatureValidation, SignerTrust,
    cades::{CadesLevel, CadesSignedAttributes, verify_cades_detached},
    certificate::EmbeddedCertificate,
    cms::{self, MAX_CMS_BYTES, oid, unavailable, unsupported},
    eidas::{CryptoPolicy, EidasValidationReport},
    pki::{CertificatePathReport, CertificateValidator},
    timestamp::{TimestampEvidence, inspect_token},
    trust_list::TrustListPool,
    xml::{
        MAX_XML_SIGNATURE_INPUT_BYTES, PackageReferenceMode, XmlDigestAlgorithm,
        XmlReferenceTarget, XmlSignatureVerification, evaluate_xml_signature_eidas,
        normalize_container_relative_path, verify_xml_with_package_mode_and_signers,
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
const MAX_CMS_OR_TST_SOURCES: usize = 32;
const ID_DATA: der::asn1::ObjectIdentifier = oid("1.2.840.113549.1.7.1");

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

fn is_zero_triple(value: &(usize, usize, usize)) -> bool {
    *value == (0, 0, 0)
}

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

/// Verification result for one `META-INF/*ASiCManifest*.xml` or `ASiCArchiveManifest` entry.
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
    /// Whether a matching XAdES signature, CAdES `.p7s`, or RFC 3161 `.tst` cryptographically
    /// covers this manifest file.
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
    /// Optional per-signature eIDAS qualification reports (populated by
    /// [`verify_asic_zip_with_trust_pool`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eidas_reports: Vec<EidasValidationReport>,
}

/// Verification result for one detached CAdES / CMS signature (`META-INF/*signature*.p7s`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicCmsSignatureSource {
    /// ZIP entry path of the `.p7s` CMS signature.
    pub name: String,
    /// Container entry whose raw bytes were signed by this detached CMS signature
    /// (typically `META-INF/ASiCManifest*.xml` in ASiC-E or the single root payload in ASiC-S).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entry: Option<String>,
    /// Result of verifying the detached CMS `SignedData` against `target_entry`.
    pub check: SignatureCheck,
    /// SHA-256 fingerprint of the matching CMS signing certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_certificate_sha256: Option<String>,
    /// Display attributes of the signer and auxiliary certificates embedded in CMS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
    /// Whether an ESS `signing-certificate` / `signing-certificate-v2` attribute bound the signer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_certificate_binding: bool,
    /// PKI trust assessment of the CMS signer certificate.
    pub signer_trust: SignerTrust,
    /// Certificate path and revocation report when a signer validator was configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
    /// Historical certificate path assessment at authenticated CAdES-T timestamp time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_certificate_path: Option<CertificatePathReport>,
    /// Optional CAdES-T RFC 3161 signature timestamp (`id-aa-signatureTimeStampToken`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimestampEvidence>,
    /// Detected CAdES Baseline conformance level (`ETSI EN 319 122-1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cades_level: Option<CadesLevel>,
    /// Extracted CAdES signed attributes (`signing-time`, `signing-certificate-v2`, policy OID, MIME).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cades_signed_attributes: Option<CadesSignedAttributes>,
    /// Count of embedded `archive-time-stamp-v3` / `v2` unsigned attributes.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub archive_timestamp_count: usize,
    /// Count of embedded CAdES LTV `(certificates, crls, ocsp_responses)`.
    #[serde(default, skip_serializing_if = "is_zero_triple")]
    pub embedded_ltv_counts: (usize, usize, usize),
    /// Optional eIDAS qualification & ETSI EN 319 102-1 report (populated by
    /// [`verify_asic_zip_with_trust_pool`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eidas: Option<EidasValidationReport>,
}

/// Verification result for one detached RFC 3161 timestamp (`META-INF/*timestamp*.tst`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsicTimestampSource {
    /// ZIP entry path of the `.tst` RFC 3161 `TimeStampToken`.
    pub name: String,
    /// Container entry whose raw bytes were covered by the timestamp imprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entry: Option<String>,
    /// RFC 3161 timestamp verification evidence.
    pub evidence: TimestampEvidence,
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
    /// XAdES/XMLDSig signature XML files inspected under `META-INF/`.
    pub sources: Vec<AsicSignatureSource>,
    /// Detached CAdES/CMS `.p7s` signatures inspected under `META-INF/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cms_sources: Vec<AsicCmsSignatureSource>,
    /// Detached RFC 3161 `.tst` timestamps inspected under `META-INF/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamp_sources: Vec<AsicTimestampSource>,
    /// `ASiCManifest` / `ASiCArchiveManifest` XML files inspected under `META-INF/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<AsicManifestVerification>,
    /// ZIP entries cryptographically covered by matching signatures or timestamps (directly or
    /// via a signature/timestamp-covered matching `ASiCManifest`).
    pub covered_entries: Vec<String>,
    /// All remaining ZIP entries not in `covered_entries` (typically `mimetype`, signature files,
    /// and any unsigned files).
    pub uncovered_entries: Vec<String>,
}

impl AsicZipVerification {
    /// Whether at least one cryptographic signature or timestamp was verified, every discovered
    /// XAdES signature, CAdES `.p7s` signature, RFC 3161 `.tst` timestamp, and covered manifest
    /// digest matches, no manifest contains a digest mismatch, and at least one container entry
    /// is covered.
    pub fn integrity_matches(&self) -> bool {
        let xml_sig_count: usize = self.sources.iter().map(|s| s.signatures.len()).sum();
        let total_artifacts = xml_sig_count + self.cms_sources.len() + self.timestamp_sources.len();
        if total_artifacts == 0 || self.covered_entries.is_empty() {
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
        let all_cms_ok = self
            .cms_sources
            .iter()
            .all(|cms_src| cms_src.check == SignatureCheck::Match);
        if !all_cms_ok {
            return false;
        }
        let all_tst_ok = self
            .timestamp_sources
            .iter()
            .all(|tst_src| tst_src.evidence.check == SignatureCheck::Match);
        if !all_tst_ok {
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

/// Verify detached XAdES, CAdES (`.p7s`), RFC 3161 (`.tst`), and `ASiCManifest` digests in an
/// ETSI ASiC-E/S ZIP container.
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
    verify_asic_zip_inner(bytes, policy, None, None)
}

/// Verify an ETSI ASiC-E or ASiC-S ZIP container with signer/TSA trust policies and evaluate
/// eIDAS qualification (`ETSI EN 319 102-1`) against a verified [`TrustListPool`].
pub fn verify_asic_zip_with_trust_pool(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    trust_pool: &TrustListPool,
    crypto_policy: Option<&CryptoPolicy>,
) -> Result<AsicZipVerification, GovXmlError> {
    verify_asic_zip_inner(bytes, policy, Some(trust_pool), crypto_policy)
}

fn verify_asic_zip_inner(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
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
    let mut cms_sources = Vec::new();
    let mut timestamp_sources = Vec::new();
    let mut directly_covered = BTreeSet::new();
    let mut manifest_paths = Vec::new();
    let mut cms_paths = Vec::new();
    let mut tst_paths = Vec::new();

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
            let verified_with_signers = verify_xml_with_package_mode_and_signers(
                &xml,
                policy,
                &mut resolve,
                PackageReferenceMode::ContainerRelativePath,
            )?;
            let mut signatures = Vec::with_capacity(verified_with_signers.len());
            let mut eidas_reports = Vec::new();
            for (sig, signer_der) in verified_with_signers {
                if sig.integrity_matches() {
                    for reference in &sig.references {
                        if let Some(XmlReferenceTarget::PackageEntry { name: entry_name }) =
                            &reference.target
                        {
                            directly_covered.insert(entry_name.clone());
                        }
                    }
                }
                if let Some(pool) = trust_pool {
                    eidas_reports.push(evaluate_xml_signature_eidas(
                        &sig,
                        signer_der.as_deref().unwrap_or(&[]),
                        pool,
                        crypto_policy,
                    ));
                }
                signatures.push(sig);
            }
            sources.push(AsicSignatureSource {
                name: name.to_owned(),
                signatures,
                eidas_reports,
            });
        } else if is_asic_manifest_xml_path(name) {
            manifest_paths.push((name, *entry));
        } else if is_asic_cms_signature_path(name) {
            cms_paths.push((name, *entry));
        } else if is_asic_timestamp_path(name) {
            tst_paths.push((name, *entry));
        }
    }

    let mut covered = directly_covered.clone();
    let mut manifests = Vec::with_capacity(manifest_paths.len());
    let mut manifest_bound_artifacts: BTreeSet<String> = BTreeSet::new();

    for (name, entry) in manifest_paths {
        let xml = archive.read_signed_entry(entry)?;
        metadata_bytes = metadata_bytes.saturating_add(xml.len());
        if xml.len() > MAX_XML_SIGNATURE_INPUT_BYTES || metadata_bytes > MAX_METADATA_BYTES {
            return Err(GovXmlError::SizeLimit(
                "ASiC manifest XML limit exceeded".into(),
            ));
        }
        let mut covered_by_signature = covered.contains(name);
        let mut manifest = verify_asic_manifest_xml(
            name,
            &xml,
            covered_by_signature,
            &archive,
            &entries,
            &mut digests,
        )?;

        // Check if this manifest's <SigReference URI="..."> binds a detached CAdES (.p7s) or
        // RFC 3161 (.tst) artifact over the raw manifest bytes.
        if let Some(sig_ref_uri) = manifest.sig_reference_uri.as_deref()
            && let Ok(resolved_sig) = normalize_container_relative_path(sig_ref_uri)
        {
            let sig_path = resolved_sig.into_owned();
            if is_asic_cms_signature_path(&sig_path) {
                if cms_sources.len() >= MAX_CMS_OR_TST_SOURCES {
                    return Err(GovXmlError::SizeLimit(
                        "ASiC CMS signature count limit exceeded".into(),
                    ));
                }
                manifest_bound_artifacts.insert(sig_path.to_ascii_lowercase());
                let cms_result = if let Some(sig_entry) = entries.get(sig_path.as_str()) {
                    let sig_bytes = archive.read_signed_entry(sig_entry)?;
                    metadata_bytes = metadata_bytes.saturating_add(sig_bytes.len());
                    if sig_bytes.len() > MAX_CMS_BYTES || metadata_bytes > MAX_METADATA_BYTES {
                        return Err(GovXmlError::SizeLimit(
                            "ASiC CMS signature size limit exceeded".into(),
                        ));
                    }
                    verify_asic_detached_cms(
                        &sig_path,
                        name,
                        &sig_bytes,
                        &xml,
                        policy,
                        trust_pool,
                        crypto_policy,
                    )
                } else {
                    AsicCmsSignatureSource::failed(
                        sig_path,
                        Some(name.to_owned()),
                        unavailable("referenced CMS signature entry is missing"),
                    )
                };
                if cms_result.check == SignatureCheck::Match {
                    covered_by_signature = true;
                    covered.insert(name.to_owned());
                }
                cms_sources.push(cms_result);
            } else if is_asic_timestamp_path(&sig_path) {
                if timestamp_sources.len() >= MAX_CMS_OR_TST_SOURCES {
                    return Err(GovXmlError::SizeLimit(
                        "ASiC timestamp count limit exceeded".into(),
                    ));
                }
                manifest_bound_artifacts.insert(sig_path.to_ascii_lowercase());
                let tst_result = if let Some(tst_entry) = entries.get(sig_path.as_str()) {
                    let tst_bytes = archive.read_signed_entry(tst_entry)?;
                    metadata_bytes = metadata_bytes.saturating_add(tst_bytes.len());
                    if tst_bytes.len() > MAX_CMS_BYTES || metadata_bytes > MAX_METADATA_BYTES {
                        return Err(GovXmlError::SizeLimit(
                            "ASiC timestamp token size limit exceeded".into(),
                        ));
                    }
                    AsicTimestampSource {
                        name: sig_path,
                        target_entry: Some(name.to_owned()),
                        evidence: inspect_token(&tst_bytes, &[&xml], false, policy.tsa),
                    }
                } else {
                    AsicTimestampSource {
                        name: sig_path,
                        target_entry: Some(name.to_owned()),
                        evidence: TimestampEvidence::failed(unavailable(
                            "referenced timestamp entry is missing",
                        )),
                    }
                };
                if tst_result.evidence.check == SignatureCheck::Match {
                    covered_by_signature = true;
                    covered.insert(name.to_owned());
                }
                timestamp_sources.push(tst_result);
            }
        }

        manifest.covered_by_signature = covered_by_signature;
        if manifest.covered_by_signature && manifest.all_digests_match() {
            for item in &manifest.entries {
                if let Some(resolved) = &item.resolved_entry {
                    covered.insert(resolved.clone());
                }
            }
        }
        manifests.push(manifest);
    }

    // Fixed-point propagation for chained ASiCArchiveManifest -> ASiCManifest ordering.
    loop {
        let mut changed = false;
        for manifest in &mut manifests {
            if !manifest.covered_by_signature && covered.contains(&manifest.name) {
                manifest.covered_by_signature = true;
                changed = true;
                if manifest.all_digests_match() {
                    for item in &manifest.entries {
                        if let Some(resolved) = &item.resolved_entry {
                            covered.insert(resolved.clone());
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Handle standalone ASiC-S detached `.p7s` / `.tst` entries not referenced by any manifest.
    let non_meta_payloads: Vec<&str> = entries
        .keys()
        .copied()
        .filter(|name| {
            !name.eq_ignore_ascii_case("mimetype")
                && !name.to_ascii_lowercase().starts_with("meta-inf/")
        })
        .collect();
    let single_root_payload = match non_meta_payloads.as_slice() {
        [only] if !only.contains('/') => Some(*only),
        _ => None,
    };

    for (name, entry) in cms_paths {
        if manifest_bound_artifacts.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        if cms_sources.len() >= MAX_CMS_OR_TST_SOURCES {
            return Err(GovXmlError::SizeLimit(
                "ASiC CMS signature count limit exceeded".into(),
            ));
        }
        let sig_bytes = archive.read_signed_entry(entry)?;
        metadata_bytes = metadata_bytes.saturating_add(sig_bytes.len());
        if sig_bytes.len() > MAX_CMS_BYTES || metadata_bytes > MAX_METADATA_BYTES {
            return Err(GovXmlError::SizeLimit(
                "ASiC CMS signature size limit exceeded".into(),
            ));
        }
        let cms_result = if let Some(target_name) = single_root_payload
            && let Some(target_entry) = entries.get(target_name)
        {
            let target_bytes = archive.read_signed_entry(target_entry)?;
            let res = verify_asic_detached_cms(
                name,
                target_name,
                &sig_bytes,
                &target_bytes,
                policy,
                trust_pool,
                crypto_policy,
            );
            if res.check == SignatureCheck::Match {
                covered.insert(target_name.to_owned());
            }
            res
        } else {
            AsicCmsSignatureSource::failed(
                name.to_owned(),
                None,
                unavailable("ASiC-S detached CMS signature requires one root-level payload entry"),
            )
        };
        cms_sources.push(cms_result);
    }

    for (name, entry) in tst_paths {
        if manifest_bound_artifacts.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        if timestamp_sources.len() >= MAX_CMS_OR_TST_SOURCES {
            return Err(GovXmlError::SizeLimit(
                "ASiC timestamp count limit exceeded".into(),
            ));
        }
        let tst_bytes = archive.read_signed_entry(entry)?;
        metadata_bytes = metadata_bytes.saturating_add(tst_bytes.len());
        if tst_bytes.len() > MAX_CMS_BYTES || metadata_bytes > MAX_METADATA_BYTES {
            return Err(GovXmlError::SizeLimit(
                "ASiC timestamp token size limit exceeded".into(),
            ));
        }
        let tst_result = if let Some(target_name) = single_root_payload
            && let Some(target_entry) = entries.get(target_name)
        {
            let target_bytes = archive.read_signed_entry(target_entry)?;
            let evidence = inspect_token(&tst_bytes, &[&target_bytes], false, policy.tsa);
            if evidence.check == SignatureCheck::Match {
                covered.insert(target_name.to_owned());
            }
            AsicTimestampSource {
                name: name.to_owned(),
                target_entry: Some(target_name.to_owned()),
                evidence,
            }
        } else {
            AsicTimestampSource {
                name: name.to_owned(),
                target_entry: None,
                evidence: TimestampEvidence::failed(unavailable(
                    "ASiC-S detached timestamp requires one root-level payload entry",
                )),
            }
        };
        timestamp_sources.push(tst_result);
    }

    if container_kind == AsicContainerKind::Unknown {
        if !manifests.is_empty() || sources.len() > 1 || cms_sources.len() > 1 {
            container_kind = AsicContainerKind::AsicE;
        } else if !sources.is_empty() || !cms_sources.is_empty() || !timestamp_sources.is_empty() {
            container_kind = AsicContainerKind::AsicS;
        }
    }

    let uncovered_entries = all_entry_names.difference(&covered).cloned().collect();
    let covered_entries = covered.into_iter().collect();

    Ok(AsicZipVerification {
        container_kind,
        mimetype,
        sources,
        cms_sources,
        timestamp_sources,
        manifests,
        covered_entries,
        uncovered_entries,
    })
}

impl AsicCmsSignatureSource {
    fn failed(name: String, target_entry: Option<String>, check: SignatureCheck) -> Self {
        Self {
            name,
            target_entry,
            check,
            matching_certificate_sha256: None,
            embedded_certificates: Vec::new(),
            has_certificate_binding: false,
            signer_trust: SignerTrust::NotEvaluated,
            certificate_path: None,
            historical_certificate_path: None,
            timestamp: None,
            cades_level: None,
            cades_signed_attributes: None,
            archive_timestamp_count: 0,
            embedded_ltv_counts: (0, 0, 0),
            eidas: None,
        }
    }
}

fn verify_asic_detached_cms(
    sig_name: &str,
    target_name: &str,
    cms_bytes: &[u8],
    target_bytes: &[u8],
    policy: SignatureValidation<'_>,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
) -> AsicCmsSignatureSource {
    match cms::decode_signed_data(cms_bytes, false) {
        Ok(decoded)
            if decoded.encap_content_info.econtent_type != ID_DATA
                || decoded.encap_content_info.econtent.is_some() =>
        {
            return AsicCmsSignatureSource::failed(
                sig_name.to_owned(),
                Some(target_name.to_owned()),
                unsupported("expected detached CMS id-data SignedData"),
            );
        }
        Err(check) => {
            return AsicCmsSignatureSource::failed(
                sig_name.to_owned(),
                Some(target_name.to_owned()),
                check,
            );
        }
        Ok(_) => {}
    }

    let cades = verify_cades_detached(cms_bytes, target_bytes, policy, trust_pool, crypto_policy);
    let matching_certificate_sha256 = cades
        .embedded_certificates
        .iter()
        .find(|cert| cert.matching_key)
        .map(|cert| cert.sha256.clone());

    let mut best_ts: Option<TimestampEvidence> = None;
    for evidence in cades.signature_timestamps {
        let better = match &best_ts {
            None => true,
            Some(current) => {
                (evidence.trusted_interval().is_some() && current.trusted_interval().is_none())
                    || (evidence.check == SignatureCheck::Match
                        && current.check != SignatureCheck::Match)
            }
        };
        if better {
            best_ts = Some(evidence);
        }
    }

    AsicCmsSignatureSource {
        name: sig_name.to_owned(),
        target_entry: Some(target_name.to_owned()),
        check: cades.integrity,
        matching_certificate_sha256,
        embedded_certificates: cades.embedded_certificates,
        has_certificate_binding: cades.signed_attributes.has_signing_certificate_v2,
        signer_trust: cades.signer_trust,
        certificate_path: cades.certificate_path,
        historical_certificate_path: cades.historical_certificate_path,
        timestamp: best_ts,
        cades_level: Some(cades.level),
        cades_signed_attributes: Some(cades.signed_attributes),
        archive_timestamp_count: cades.archive_timestamp_count,
        embedded_ltv_counts: cades.embedded_ltv_counts,
        eidas: cades.eidas,
    }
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
    if root.tag_name().name() != "ASiCManifest"
        || root
            .tag_name()
            .namespace()
            .is_some_and(|ns| ns != "http://uri.etsi.org/02918/v1.2.1#")
    {
        return Err(GovXmlError::XmlParse(format!(
            "ASiC manifest '{manifest_name}' must have <ASiCManifest> root element in ETSI ASiC namespace"
        )));
    }
    if parsed.descendants().any(|n| {
        n.is_element()
            && n.attribute(("http://www.w3.org/XML/1998/namespace", "base"))
                .is_some()
    }) {
        return Err(GovXmlError::XmlParse(format!(
            "ASiC manifest '{manifest_name}' contains disallowed xml:base attribute"
        )));
    }

    let sig_refs: Vec<_> = root
        .children()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "SigReference"
                && n.tag_name()
                    .namespace()
                    .is_none_or(|ns| ns == "http://uri.etsi.org/02918/v1.2.1#")
        })
        .collect();
    if sig_refs.len() > 1 {
        return Err(GovXmlError::XmlParse(format!(
            "ASiC manifest '{manifest_name}' contains multiple <SigReference> elements"
        )));
    }
    let sig_ref = sig_refs.first().copied();
    let sig_reference_uri = sig_ref.and_then(|n| n.attribute("URI").map(str::to_owned));
    let sig_reference_mime_type = sig_ref.and_then(|n| n.attribute("MimeType").map(str::to_owned));

    let mut checks = Vec::new();
    for node in root.children().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "DataObjectReference"
            && n.tag_name()
                .namespace()
                .is_none_or(|ns| ns == "http://uri.etsi.org/02918/v1.2.1#")
    }) {
        if checks.len() >= MAX_MANIFEST_ENTRIES {
            return Err(GovXmlError::SizeLimit(format!(
                "ASiC manifest '{manifest_name}' exceeds {MAX_MANIFEST_ENTRIES} data object references"
            )));
        }
        let uri = node.attribute("URI").unwrap_or("").to_owned();
        let mime_type = node.attribute("MimeType").map(str::to_owned);
        let digest_methods: Vec<_> = node
            .children()
            .filter(|n| {
                n.is_element()
                    && n.tag_name().name() == "DigestMethod"
                    && n.tag_name().namespace() == Some(crate::xml_util::XMLDSIG_NS)
            })
            .collect();
        let digest_values: Vec<_> = node
            .children()
            .filter(|n| {
                n.is_element()
                    && n.tag_name().name() == "DigestValue"
                    && n.tag_name().namespace() == Some(crate::xml_util::XMLDSIG_NS)
            })
            .collect();
        let alg_uri = match digest_methods.as_slice() {
            [only] => only.attribute("Algorithm").map(str::to_owned),
            _ => None,
        };
        let digest_value_node = match digest_values.as_slice() {
            [only] => Some(*only),
            _ => None,
        };

        let (resolved_entry, digest) = if uri.is_empty() {
            (
                None,
                SignatureCheck::Unavailable("missing DataObjectReference URI".into()),
            )
        } else if digest_methods.len() != 1 || digest_values.len() != 1 {
            (
                None,
                SignatureCheck::Unavailable(
                    "DataObjectReference must have unique ds:DigestMethod and ds:DigestValue"
                        .into(),
                ),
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
    if dv_node.children().any(|n| n.is_element()) {
        return SignatureCheck::Unavailable("DigestValue must not contain child elements".into());
    }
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
    !rest.contains('/')
        && rest.ends_with(".xml")
        && (rest.contains("asicmanifest") || rest.contains("asicarchivemanifest"))
}

fn is_asic_cms_signature_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("meta-inf/") else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(".p7s") && rest.contains("signature")
}

fn is_asic_timestamp_path(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("meta-inf/") else {
        return false;
    };
    !rest.contains('/') && rest.ends_with(".tst") && rest.contains("timestamp")
}
