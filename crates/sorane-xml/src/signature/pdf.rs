// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verification of detached CMS and RFC 3161 timestamps in PDF signatures.

use std::collections::BTreeSet;

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId, StringFormat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    SignatureCheck, SignatureValidation, SignerTrust,
    certificate::EmbeddedCertificate,
    cms::{self, MAX_CMS_BYTES, malformed, oid, unavailable, unsupported},
    pki::{
        CertificatePathReport, MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES,
        MAX_TOTAL_TRUST_INPUT_BYTES, MAX_TRUST_INPUTS_PER_TYPE,
    },
    timestamp::{TimestampEvidence, inspect_token, signer_paths},
};
use crate::GovXmlError;

/// Maximum PDF input size for signature verification.
pub const MAX_PDF_SIGNATURE_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_FIELDS: usize = 4096;
const MAX_PAGES: usize = 4096;
const MAX_SIGNATURES: usize = 16;
const MAX_DSS_VRI_ENTRIES: usize = 64;
const DATA: der::asn1::ObjectIdentifier = oid("1.2.840.113549.1.7.1");
const SIGNATURE_TIMESTAMP: der::asn1::ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.14");

/// Revision coverage established from the original PDF bytes.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfCoverage {
    /// The ByteRange and Contents binding could not be established.
    Unverified,
    /// The signature covers a PDF revision before the end of the supplied file.
    EarlierRevision,
    /// The signature covers the supplied PDF through its final byte.
    CurrentRevision,
}

/// Classification of incremental PDF bytes appended after a signature's ByteRange end.
///
/// Helps distinguish legitimate PAdES-LT/LTA updates (DSS/VRI/DocTimeStamp) from
/// content-modifying incremental updates (PDF Shadow Attacks).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfRevisionPostUpdate {
    /// The signature covers the entire supplied PDF with no trailing bytes.
    None,
    /// Trailing incremental bytes appear to contain only LTV/DSS, DocTimeStamp, or signature structures.
    LtvOnly,
    /// Trailing incremental bytes touch page content, resources, actions, or other non-LTV objects.
    ContentModified,
    /// Post-signature update classification was not available (e.g. ByteRange unverified).
    Unknown,
}

/// PAdES / PDF Document Security Store (`/DSS`) long-term validation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfLtvInfo {
    /// Detected PAdES conformance level (`PAdES-B`, `PAdES-T`, `PAdES-LT`, `PAdES-LTA`).
    pub profile: String,
    /// Number of certificates recorded in `/DSS` (`/Certs` and `/VRI/*/Cert`).
    pub dss_certs_count: usize,
    /// Number of CRLs recorded in `/DSS` (`/CRLs` and `/VRI/*/CRL`).
    pub dss_crls_count: usize,
    /// Number of OCSP responses recorded in `/DSS` (`/OCSPs` and `/VRI/*/OCSP`).
    pub dss_ocsps_count: usize,
    /// Number of signature entries in `/DSS/VRI`.
    pub dss_vri_count: usize,
    /// Whether a verified PDF document timestamp (`ETSI.RFC3161`) covers this revision or later.
    pub has_document_timestamp: bool,
}

/// Result for a signature dictionary reached through the PDF's form fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfSignatureVerification {
    /// Signature dictionary object number and generation.
    pub object_id: (u32, u16),
    /// Signature dictionary SubFilter.
    pub sub_filter: String,
    /// Whether this entry is a document timestamp.
    pub document_timestamp: bool,
    /// Two signed byte ranges as offset/length pairs.
    pub byte_range: Option<[usize; 4]>,
    /// End offset of the checked revision.
    pub signed_revision_end: Option<usize>,
    /// Scope of the ByteRange, independent of the signature check.
    pub coverage: PdfCoverage,
    /// Result of checking CMS or the RFC 3161 token and signed bytes.
    pub check: SignatureCheck,
    /// SHA-256 fingerprint of the CMS signing certificate.
    pub matching_certificate_sha256: Option<String>,
    /// Display attributes of the CMS signer and other embedded certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
    /// Document signing certificate trust.
    pub signer_trust: SignerTrust,
    /// Document signer path and revocation report, when requested.
    pub certificate_path: Option<CertificatePathReport>,
    /// Certificate assessment at authenticated timestamp time, when available.
    pub historical_certificate_path: Option<CertificatePathReport>,
    /// A CMS signature-value timestamp or PDF document timestamp, if present.
    pub timestamp: Option<TimestampEvidence>,
    /// Detected PAdES long-term validation profile and `/DSS` artifact counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pades_ltv: Option<PdfLtvInfo>,
    /// Claimed signer name from the PDF signature dictionary (`/Name`), unauthenticated outside CMS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_name: Option<String>,
    /// Claimed signing reason from the PDF signature dictionary (`/Reason`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Claimed signing location from the PDF signature dictionary (`/Location`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Claimed signing time from the PDF signature dictionary (`/M`), formatted for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_time: Option<String>,
    /// DocMDP certification permission level (`/P`: 1 = no changes, 2 = form fill/sign, 3 = annotate/form/sign).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_mdp_permission: Option<u8>,
    /// Classification of any incremental bytes appended after `signed_revision_end`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_signature_update: Option<PdfRevisionPostUpdate>,
}

/// Check signatures reachable through AcroForm fields, page widget annotations,
/// and catalog `/Perms`, using original PDF bytes.
///
/// Supports unencrypted PDFs as well as permission-protected PDFs encrypted with an
/// empty user password, while rejecting damaged/recovered cross-reference tables.
pub fn verify_pdf_signatures(
    bytes: &[u8],
    policy: SignatureValidation<'_>,
) -> Result<Vec<PdfSignatureVerification>, GovXmlError> {
    if bytes.len() > MAX_PDF_SIGNATURE_INPUT_BYTES {
        return Err(GovXmlError::SizeLimit(
            "PDF signature input limit exceeded".into(),
        ));
    }
    let doc = load_pdf(bytes).map_err(|reason| pdf_error(&reason))?;
    let dss = extract_pdf_dss(&doc);
    let signer_override = (!dss.is_empty())
        .then(|| {
            policy
                .signer
                .map(|v| v.with_embedded_ltv(&dss.certs, &dss.crls, &dss.ocsps))
        })
        .flatten();
    let tsa_override = (!dss.is_empty())
        .then(|| {
            policy
                .tsa
                .map(|v| v.with_embedded_ltv(&dss.certs, &dss.crls, &dss.ocsps))
        })
        .flatten();
    let effective_policy = SignatureValidation {
        signer: signer_override.as_ref().or(policy.signer),
        tsa: tsa_override.as_ref().or(policy.tsa),
    };
    let mut reports: Vec<PdfSignatureVerification> = signature_ids(&doc)?
        .into_iter()
        .map(|id| {
            let dict = doc
                .objects
                .get(&id)
                .and_then(|value| value.as_dict().ok())
                .ok_or_else(|| pdf_error("signature field does not identify a dictionary"))?;
            Ok(verify_signature(&doc, bytes, id, dict, effective_policy))
        })
        .collect::<Result<Vec<_>, GovXmlError>>()?;

    let doc_ts_ends: Vec<usize> = reports
        .iter()
        .filter(|r| r.document_timestamp && r.check == SignatureCheck::Match)
        .filter_map(|r| r.signed_revision_end)
        .collect();
    let has_dss_data = dss.certs_count > 0 || dss.crls_count > 0 || dss.ocsps_count > 0;
    for report in &mut reports {
        let covered_by_doc_ts = (report.document_timestamp
            && report.check == SignatureCheck::Match)
            || report
                .signed_revision_end
                .is_some_and(|sig_end| doc_ts_ends.iter().any(|&ts_end| ts_end >= sig_end));
        let profile = if has_dss_data && covered_by_doc_ts {
            Some("PAdES-LTA")
        } else if has_dss_data {
            Some("PAdES-LT")
        } else if report.timestamp.is_some() || covered_by_doc_ts {
            Some("PAdES-T")
        } else if report.sub_filter == "ETSI.CAdES.detached" {
            Some("PAdES-B")
        } else {
            None
        };
        if let Some(profile) = profile {
            report.pades_ltv = Some(PdfLtvInfo {
                profile: profile.to_owned(),
                dss_certs_count: dss.certs_count,
                dss_crls_count: dss.crls_count,
                dss_ocsps_count: dss.ocsps_count,
                dss_vri_count: dss.vri_count,
                has_document_timestamp: covered_by_doc_ts,
            });
        }
    }
    Ok(reports)
}

fn load_pdf(bytes: &[u8]) -> Result<Document, String> {
    let header_window = &bytes[..bytes.len().min(1024)];
    let header_offset = header_window
        .windows(5)
        .position(|w| w == b"%PDF-")
        .ok_or_else(|| "missing %PDF- header".to_owned())?;
    let xref_offset = footer_xref(bytes)
        .ok_or_else(|| "missing or malformed PDF startxref/%%EOF footer".to_owned())?;

    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                max_decompressed_size: Some(MAX_PDF_STREAM_BYTES),
                ..LoadOptions::default()
            },
        )
    };
    let doc = load(true)
        .or_else(|_| load(false))
        .map_err(|err| format!("could not parse PDF: {err}"))?;

    if doc.is_encrypted() {
        return Err("PDF is password-protected".to_owned());
    }
    if doc.xref_recovery.is_some() {
        return Err("PDF cross-reference table required recovery".to_owned());
    }
    if doc.xref_start.saturating_add(header_offset) != xref_offset {
        return Err("PDF startxref offset does not match parsed cross-reference table".to_owned());
    }
    Ok(doc)
}

fn footer_xref(bytes: &[u8]) -> Option<usize> {
    let tail_start = bytes.len().saturating_sub(1024);
    let tail = &bytes[tail_start..];
    let eof_pos = tail.windows(5).rposition(|w| w == b"%%EOF")?;
    let after_eof = &tail[eof_pos + 5..];
    if after_eof
        .iter()
        .any(|&b| !pdf_whitespace(b) && b != b'%' && b != b'\x00')
    {
        return None;
    }
    let before_eof = &tail[..eof_pos];
    let before_eof_trimmed = trim_pdf_whitespace_end(before_eof);
    if !before_eof[before_eof_trimmed.len()..]
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n'))
    {
        return None;
    }
    let separator = before_eof_trimmed
        .iter()
        .rposition(|&b| pdf_whitespace(b))?;
    let (start, offset) = before_eof_trimmed.split_at(separator);
    let before_keyword = trim_pdf_whitespace_end(start).strip_suffix(b"startxref")?;
    if !before_keyword.is_empty() && !before_keyword.last().is_some_and(|&b| pdf_whitespace(b)) {
        return None;
    }
    let offset = trim_pdf_whitespace(offset);
    if offset.is_empty() || !offset.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let offset = std::str::from_utf8(offset).ok()?.parse().ok()?;
    (offset < bytes.len()).then_some(offset)
}

fn trim_pdf_whitespace_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if pdf_whitespace(last) {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_pdf_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if pdf_whitespace(first) {
            bytes = rest;
        } else {
            break;
        }
    }
    trim_pdf_whitespace_end(bytes)
}

fn record_signature_value(
    value: &Object,
    signatures: &mut BTreeSet<ObjectId>,
) -> Result<(), GovXmlError> {
    if matches!(value, Object::Null) {
        return Ok(());
    }
    if let Ok(id) = value.as_reference() {
        signatures.insert(id);
        if signatures.len() > MAX_SIGNATURES {
            return Err(GovXmlError::SizeLimit(
                "PDF signature count limit exceeded".into(),
            ));
        }
    }
    Ok(())
}

fn signature_ids(doc: &Document) -> Result<BTreeSet<ObjectId>, GovXmlError> {
    let catalog = doc.catalog().map_err(|_| pdf_error("missing catalog"))?;
    let mut visited = BTreeSet::new();
    let mut signatures = BTreeSet::new();
    let mut count = 0usize;

    // 1. Standard /AcroForm /Fields tree.
    if catalog.has(b"AcroForm")
        && let Ok(form) = catalog
            .get_deref(b"AcroForm", doc)
            .and_then(Object::as_dict)
        && let Ok(fields) = form.get_deref(b"Fields", doc).and_then(Object::as_array)
    {
        if fields.len() > MAX_FIELDS {
            return Err(GovXmlError::SizeLimit(
                "PDF form field limit exceeded".into(),
            ));
        }
        let mut pending: Vec<_> = fields.iter().map(|field| (field, false)).collect();
        while let Some((object, inherits_sig)) = pending.pop() {
            count += 1;
            if pending.len() + count > MAX_FIELDS {
                return Err(GovXmlError::SizeLimit(
                    "PDF form field limit exceeded".into(),
                ));
            }
            let Ok((id, resolved)) = doc.dereference(object) else {
                continue;
            };
            if id.is_some_and(|id| !visited.insert(id)) {
                continue;
            }
            let Ok(field) = resolved.as_dict() else {
                continue;
            };
            let is_sig = field
                .get(b"FT")
                .ok()
                .map_or(inherits_sig, |kind| kind.as_name().ok() == Some(b"Sig"));
            if is_sig && let Ok(value) = field.get(b"V") {
                record_signature_value(value, &mut signatures)?;
            }
            if field.has(b"Kids")
                && let Ok(kids) = field.get_deref(b"Kids", doc).and_then(Object::as_array)
            {
                if pending.len() + count + kids.len() > MAX_FIELDS {
                    return Err(GovXmlError::SizeLimit(
                        "PDF form field limit exceeded".into(),
                    ));
                }
                pending.extend(kids.iter().map(|child| (child, is_sig)));
            }
        }
    }

    // 2. Fallback: signature widget annotations attached to page /Annots
    //    (covers PDFs where signing tools omit a field from /AcroForm/Fields).
    if let Ok(pages_root) = catalog.get(b"Pages") {
        let mut page_stack = vec![pages_root];
        let mut visited_pages = BTreeSet::new();
        let mut page_count = 0usize;
        while let Some(node_ref) = page_stack.pop() {
            page_count += 1;
            if page_count > MAX_PAGES {
                break;
            }
            let Ok((node_id, node_obj)) = doc.dereference(node_ref) else {
                continue;
            };
            if node_id.is_some_and(|id| !visited_pages.insert(id)) {
                continue;
            }
            let Ok(node_dict) = node_obj.as_dict() else {
                continue;
            };
            if let Ok(kids) = node_dict.get_deref(b"Kids", doc).and_then(Object::as_array) {
                for child in kids.iter().take(MAX_PAGES) {
                    page_stack.push(child);
                }
            }
            if let Ok(annots) = node_dict
                .get_deref(b"Annots", doc)
                .and_then(Object::as_array)
            {
                for annot_ref in annots.iter().take(MAX_FIELDS) {
                    count += 1;
                    if count > MAX_FIELDS * 2 {
                        break;
                    }
                    let Ok((annot_id, annot_obj)) = doc.dereference(annot_ref) else {
                        continue;
                    };
                    if annot_id.is_some_and(|id| !visited.insert(id)) {
                        continue;
                    }
                    let Ok(annot) = annot_obj.as_dict() else {
                        continue;
                    };
                    let is_sig = annot.get(b"FT").ok().and_then(|v| v.as_name().ok())
                        == Some(b"Sig")
                        || annot
                            .get_deref(b"Parent", doc)
                            .ok()
                            .and_then(|p| p.as_dict().ok())
                            .and_then(|p| p.get(b"FT").ok())
                            .and_then(|v| v.as_name().ok())
                            == Some(b"Sig");
                    if is_sig {
                        if let Ok(value) = annot.get(b"V") {
                            record_signature_value(value, &mut signatures)?;
                        } else if let Ok(parent) =
                            annot.get_deref(b"Parent", doc).and_then(Object::as_dict)
                            && let Ok(value) = parent.get(b"V")
                        {
                            record_signature_value(value, &mut signatures)?;
                        }
                    }
                }
            }
        }
    }

    // 3. Catalog /Perms (/DocMDP, /UR3) indirect signature dictionaries.
    if let Ok(perms) = catalog.get_deref(b"Perms", doc).and_then(Object::as_dict) {
        for key in [b"DocMDP".as_slice(), b"UR3".as_slice()] {
            if let Ok(value) = perms.get(key) {
                record_signature_value(value, &mut signatures)?;
            }
        }
    }

    Ok(signatures)
}

fn verify_signature(
    doc: &Document,
    bytes: &[u8],
    id: ObjectId,
    dict: &Dictionary,
    policy: SignatureValidation<'_>,
) -> PdfSignatureVerification {
    let sub_filter = dict
        .get_deref(b"SubFilter", doc)
        .and_then(Object::as_name)
        .unwrap_or_default();
    let document_timestamp = sub_filter == b"ETSI.RFC3161";
    let mut report = PdfSignatureVerification {
        object_id: id,
        sub_filter: String::from_utf8_lossy(sub_filter).into_owned(),
        document_timestamp,
        byte_range: None,
        signed_revision_end: None,
        coverage: PdfCoverage::Unverified,
        check: unavailable("invalid PDF ByteRange or Contents span"),
        matching_certificate_sha256: None,
        embedded_certificates: Vec::new(),
        signer_trust: SignerTrust::NotEvaluated,
        certificate_path: None,
        historical_certificate_path: None,
        timestamp: None,
        pades_ltv: None,
        signer_name: pdf_dict_text(doc, dict, b"Name"),
        reason: pdf_dict_text(doc, dict, b"Reason"),
        location: pdf_dict_text(doc, dict, b"Location"),
        signing_time: pdf_dict_text(doc, dict, b"M").map(|raw| format_pdf_date(&raw)),
        doc_mdp_permission: extract_doc_mdp_permission(doc, dict),
        post_signature_update: None,
    };
    let Some([0, gap_start, gap_end, tail]) = byte_range(doc, dict) else {
        return report;
    };
    report.byte_range = Some([0, gap_start, gap_end, tail]);
    let Some(end) = gap_end.checked_add(tail).filter(|&end| end <= bytes.len()) else {
        return report;
    };
    let Ok(Object::String(contents, format)) = dict.get_deref(b"Contents", doc) else {
        return report;
    };
    if gap_start >= gap_end
        || tail == 0
        || !bind_contents(bytes, end, id, dict, gap_start, gap_end, contents, *format)
    {
        return report;
    }
    report.signed_revision_end = Some(end);
    if end == bytes.len() {
        report.coverage = PdfCoverage::CurrentRevision;
        report.post_signature_update = Some(PdfRevisionPostUpdate::None);
    } else {
        report.coverage = PdfCoverage::EarlierRevision;
        report.post_signature_update = Some(
            match crate::security_audit::classify_post_signature_bytes(&bytes[end..]) {
                crate::security_audit::PostUpdateKind::Empty => PdfRevisionPostUpdate::None,
                crate::security_audit::PostUpdateKind::LtvOnly => PdfRevisionPostUpdate::LtvOnly,
                crate::security_audit::PostUpdateKind::ContentModified => {
                    PdfRevisionPostUpdate::ContentModified
                }
            },
        );
    }

    let signed = [&bytes[..gap_start], &bytes[gap_end..end]];
    let kind = match dict.get_deref(b"Type", doc).map(Object::as_name) {
        Ok(Ok(kind)) => Some(kind),
        Err(_) => None,
        Ok(Err(_)) => {
            report.check = unavailable("invalid PDF signature dictionary Type");
            return report;
        }
    };
    let checked = match (kind, sub_filter) {
        (Some(b"DocTimeStamp") | None, b"ETSI.RFC3161") => {
            let stamp = inspect_token(contents, &signed, true, policy.tsa);
            let status = stamp.check.clone();
            report.timestamp = Some(stamp);
            Ok(status)
        }
        (Some(b"Sig") | None, b"ETSI.CAdES.detached" | b"adbe.pkcs7.detached") => {
            check_detached(contents, &signed, policy, &mut report)
        }
        (Some(b"Sig") | None, b"adbe.pkcs7.sha1") => {
            check_sha1_encapsulated(contents, &signed, policy, &mut report)
        }
        _ => Err(unsupported("PDF signature type or SubFilter")),
    };
    report.check = checked.unwrap_or_else(|check| check);
    report
}

fn byte_range(doc: &Document, dict: &Dictionary) -> Option<[usize; 4]> {
    let range = dict.get_deref(b"ByteRange", doc).ok()?.as_array().ok()?;
    let [start, first, second, last] = range.as_slice() else {
        return None;
    };
    let number = |value: &Object| {
        let resolved = doc.dereference(value).ok()?.1;
        usize::try_from(resolved.as_i64().ok()?).ok()
    };
    Some([
        number(start)?,
        number(first)?,
        number(second)?,
        number(last)?,
    ])
}

#[allow(clippy::too_many_arguments)]
fn bind_contents(
    full_bytes: &[u8],
    revision_end: usize,
    id: ObjectId,
    dict: &Dictionary,
    gap_start: usize,
    gap_end: usize,
    contents: &[u8],
    format: StringFormat,
) -> bool {
    if contents.is_empty()
        || contents.len() > MAX_CMS_BYTES
        || gap_end - gap_start > 3 * MAX_CMS_BYTES
    {
        return false;
    }
    let revision = &full_bytes[..revision_end];
    let gap = &revision[gap_start..gap_end];

    let (probe_pos, probe_byte, changed) = match format {
        StringFormat::Hexadecimal => {
            let (hex_slice, hex_offset) = if let Some(inner) = gap
                .strip_prefix(b"<")
                .and_then(|bytes| bytes.strip_suffix(b">"))
            {
                (inner, gap_start + 1)
            } else if gap_start > 0
                && full_bytes[gap_start - 1] == b'<'
                && full_bytes.get(gap_end) == Some(&b'>')
            {
                (gap, gap_start)
            } else {
                return false;
            };
            let mut digits = hex_slice
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, byte)| !pdf_whitespace(*byte));
            let Some((first_index, first)) = digits.next() else {
                return false;
            };
            let mut filtered: Vec<_> = std::iter::once(first)
                .chain(digits.map(|(_, digit)| digit))
                .collect();
            if filtered.len() % 2 == 1 {
                filtered.push(b'0');
            }
            if hex::decode(&filtered).ok().as_deref() != Some(contents) {
                return false;
            }
            let new_digit = if first == b'0' { b'1' } else { b'0' };
            let mut changed = contents.to_owned();
            changed[0] = (changed[0] & 0x0f) | ((new_digit - b'0') << 4);
            (hex_offset + first_index, new_digit, changed)
        }
        StringFormat::Literal => {
            let Some(inner) = gap
                .strip_prefix(b"(")
                .and_then(|bytes| bytes.strip_suffix(b")"))
            else {
                return false;
            };
            let Some(decoded) = decode_pdf_literal_string(inner) else {
                return false;
            };
            if decoded != contents {
                return false;
            }
            // Pick an unescaped, non-delimiter ASCII byte inside the literal string to mutate
            // in-place without changing PDF token boundaries or length.
            let Some((raw_idx, decoded_idx, replacement)) =
                find_mutable_literal_byte(inner, &decoded)
            else {
                return false;
            };
            let mut changed = contents.to_owned();
            changed[decoded_idx] = replacement;
            (gap_start + 1 + raw_idx, replacement, changed)
        }
    };

    // Prove that this exact token in the ByteRange gap is the selected dictionary's Contents.
    // Changing a single byte preserves PDF lengths, offsets and grammar.
    // In the re-parsed PDF, only Contents may differ.
    let verify_probed = |source: &[u8]| -> bool {
        let mut probed = source.to_owned();
        probed[probe_pos] = probe_byte;
        let Ok(parsed) = load_pdf(&probed) else {
            return false;
        };
        if !signature_ids(&parsed).is_ok_and(|ids| ids.contains(&id)) {
            return false;
        }
        let Some(projected) = parsed.objects.get(&id).and_then(|obj| obj.as_dict().ok()) else {
            return false;
        };
        match projected.get_deref(b"Contents", &parsed) {
            Ok(Object::String(actual, actual_fmt))
                if actual == &changed && *actual_fmt == format => {}
            _ => return false,
        }
        dict.len() == projected.len()
            && dict
                .iter()
                .all(|(key, value)| key == b"Contents" || projected.get(key).ok() == Some(value))
    };

    if verify_probed(revision) {
        return true;
    }
    // For earlier revisions whose ByteRange ends just before %%EOF (common in some LTV PDFs),
    // verify the Contents binding against the full document while keeping EarlierRevision coverage.
    revision_end < full_bytes.len() && verify_probed(full_bytes)
}

fn decode_pdf_literal_string(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        let &esc = input.get(i)?;
        match esc {
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'(' | b')' | b'\\' => {
                out.push(esc);
                i += 1;
            }
            b'\r' => {
                i += 1;
                if input.get(i) == Some(&b'\n') {
                    i += 1;
                }
            }
            b'\n' => {
                i += 1;
            }
            b'0'..=b'7' => {
                let mut val = (esc - b'0') as u16;
                i += 1;
                for _ in 0..2 {
                    if let Some(&d @ b'0'..=b'7') = input.get(i) {
                        val = (val << 3) | ((d - b'0') as u16);
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push((val & 0xff) as u8);
            }
            _ => {
                out.push(esc);
                i += 1;
            }
        }
    }
    Some(out)
}

fn find_mutable_literal_byte(raw: &[u8], decoded: &[u8]) -> Option<(usize, usize, u8)> {
    let mut i = 0usize;
    let mut d = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'\\' {
            i += 1;
            let &esc = raw.get(i)?;
            match esc {
                b'\r' => {
                    i += 1;
                    if raw.get(i) == Some(&b'\n') {
                        i += 1;
                    }
                }
                b'\n' => {
                    i += 1;
                }
                b'0'..=b'7' => {
                    i += 1;
                    for _ in 0..2 {
                        if matches!(raw.get(i), Some(b'0'..=b'7')) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    d += 1;
                }
                _ => {
                    i += 1;
                    d += 1;
                }
            }
            continue;
        }
        if !matches!(b, b'(' | b')' | b'\\' | b'\r' | b'\n') && d < decoded.len() {
            let replacement = if b == b'A' { b'B' } else { b'A' };
            return Some((i, d, replacement));
        }
        i += 1;
        d += 1;
    }
    None
}

fn pdf_whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn check_detached(
    contents: &[u8],
    signed: &[&[u8]],
    policy: SignatureValidation<'_>,
    report: &mut PdfSignatureVerification,
) -> Result<SignatureCheck, SignatureCheck> {
    let cms = cms::decode_signed_data(contents, true)?;
    if cms.encap_content_info.econtent_type != DATA || cms.encap_content_info.econtent.is_some() {
        return Err(unsupported("expected detached CMS data"));
    }
    verify_cms_for_content(&cms, signed, policy, report)
}

fn check_sha1_encapsulated(
    contents: &[u8],
    signed: &[&[u8]],
    policy: SignatureValidation<'_>,
    report: &mut PdfSignatureVerification,
) -> Result<SignatureCheck, SignatureCheck> {
    let cms = cms::decode_signed_data(contents, true)?;
    if cms.encap_content_info.econtent_type != DATA {
        return Err(unsupported("expected id-data for adbe.pkcs7.sha1"));
    }
    let Some(ref econtent) = cms.encap_content_info.econtent else {
        return Err(malformed());
    };
    let embedded: der::asn1::OctetString = econtent.decode_as().map_err(|_| malformed())?;
    let expected = sha1_chunks(signed);
    if embedded.as_bytes() != expected.as_slice() {
        return Err(SignatureCheck::Mismatch);
    }
    let payload = [embedded.as_bytes()];
    verify_cms_for_content(&cms, &payload, policy, report)
}

fn verify_cms_for_content(
    cms: &cms::DecodedSignedData,
    content: &[&[u8]],
    policy: SignatureValidation<'_>,
    report: &mut PdfSignatureVerification,
) -> Result<SignatureCheck, SignatureCheck> {
    let signer = cms
        .signer_infos
        .0
        .get(0)
        .filter(|_| cms.signer_infos.0.len() == 1)
        .ok_or_else(|| unavailable("expected one CMS signer in PDF signature"))?;
    let verified = cms::verify_signer(cms, signer, content)?;
    report.embedded_certificates = EmbeddedCertificate::for_signers(
        std::slice::from_ref(&verified.certificate),
        &verified.intermediates,
    );
    if report.sub_filter == "ETSI.CAdES.detached" && !verified.has_certificate_binding {
        return Err(unavailable(
            "PAdES signer has no signed certificate binding",
        ));
    }
    report.matching_certificate_sha256 = Some(hex::encode(Sha256::digest(&verified.certificate)));
    if let Some(attrs) = &signer.unsigned_attrs {
        let tokens = cms::attribute_values(attrs, SIGNATURE_TIMESTAMP);
        let mut best: Option<TimestampEvidence> = None;
        for token in tokens {
            use der::Encode;
            let evidence = match token.to_der() {
                Ok(encoded) => {
                    inspect_token(&encoded, &[signer.signature.as_bytes()], false, policy.tsa)
                }
                Err(_) => TimestampEvidence::failed(malformed()),
            };
            let better = match &best {
                None => true,
                Some(current) => {
                    (evidence.trusted_interval().is_some() && current.trusted_interval().is_none())
                        || (evidence.check == SignatureCheck::Match
                            && current.check != SignatureCheck::Match)
                }
            };
            if better {
                best = Some(evidence);
            }
        }
        report.timestamp = best;
    }
    if let Some(validator) = policy.signer {
        let interval = report
            .timestamp
            .as_ref()
            .filter(|_| verified.has_certificate_binding)
            .and_then(TimestampEvidence::trusted_interval);
        let (selected, historical) = signer_paths(
            validator,
            &verified.certificate,
            &verified.intermediates,
            interval,
        );
        report.signer_trust = SignerTrust::from_path(&selected);
        report.certificate_path = Some(selected);
        report.historical_certificate_path = historical;
    }
    Ok(SignatureCheck::Match)
}

/// Pure-Rust RFC 3174 SHA-1 digest over chunked slices, used solely to verify legacy
/// `adbe.pkcs7.sha1` PDF signatures without adding external crate dependencies.
fn sha1_chunks(chunks: &[&[u8]]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut total_bits: u64 = 0;

    let compress = |h: &mut [u32; 5], block: &[u8; 64]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };

    for chunk in chunks {
        total_bits = total_bits.wrapping_add((chunk.len() as u64).wrapping_mul(8));
        let mut offset = 0usize;
        while offset < chunk.len() {
            let take = (64 - buf_len).min(chunk.len() - offset);
            buf[buf_len..buf_len + take].copy_from_slice(&chunk[offset..offset + take]);
            buf_len += take;
            offset += take;
            if buf_len == 64 {
                compress(&mut h, &buf);
                buf_len = 0;
            }
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        buf[buf_len..64].fill(0);
        compress(&mut h, &buf);
        buf_len = 0;
    }
    buf[buf_len..56].fill(0);
    buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
    compress(&mut h, &buf);

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Default)]
struct PdfDssEvidence {
    certs: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsps: Vec<Vec<u8>>,
    certs_count: usize,
    crls_count: usize,
    ocsps_count: usize,
    vri_count: usize,
}

impl PdfDssEvidence {
    fn is_empty(&self) -> bool {
        self.certs.is_empty() && self.crls.is_empty() && self.ocsps.is_empty()
    }
}

fn read_dss_stream(doc: &Document, item: &Object, max_len: usize) -> Option<Vec<u8>> {
    let (_, resolved) = doc.dereference(item).ok()?;
    let Object::Stream(stream) = resolved else {
        return None;
    };
    let bytes = if stream.is_compressed() {
        stream.decompressed_content().ok()?
    } else {
        stream.content.clone()
    };
    (!bytes.is_empty() && bytes.len() <= max_len).then_some(bytes)
}

fn collect_dss_array(
    doc: &Document,
    dict: &Dictionary,
    key: &[u8],
    max_item_len: usize,
    target: &mut Vec<Vec<u8>>,
    count: &mut usize,
    total_bytes: &mut usize,
) {
    let Ok(items) = dict.get_deref(key, doc).and_then(Object::as_array) else {
        return;
    };
    for item in items.iter().take(MAX_TRUST_INPUTS_PER_TYPE * 2) {
        let Some(bytes) = read_dss_stream(doc, item, max_item_len) else {
            continue;
        };
        if target.iter().any(|existing| existing == &bytes) {
            continue;
        }
        *count += 1;
        if target.len() >= MAX_TRUST_INPUTS_PER_TYPE
            || total_bytes.saturating_add(bytes.len()) > MAX_TOTAL_TRUST_INPUT_BYTES
        {
            continue;
        }
        *total_bytes = total_bytes.saturating_add(bytes.len());
        target.push(bytes);
    }
}

fn extract_pdf_dss(doc: &Document) -> PdfDssEvidence {
    let mut out = PdfDssEvidence::default();
    let Ok(catalog) = doc.catalog() else {
        return out;
    };
    let Ok(dss) = catalog.get_deref(b"DSS", doc).and_then(Object::as_dict) else {
        return out;
    };
    let mut total_bytes = 0usize;
    collect_dss_array(
        doc,
        dss,
        b"Certs",
        MAX_CERTIFICATE_BYTES,
        &mut out.certs,
        &mut out.certs_count,
        &mut total_bytes,
    );
    collect_dss_array(
        doc,
        dss,
        b"CRLs",
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut out.crls,
        &mut out.crls_count,
        &mut total_bytes,
    );
    collect_dss_array(
        doc,
        dss,
        b"OCSPs",
        MAX_REVOCATION_EVIDENCE_BYTES,
        &mut out.ocsps,
        &mut out.ocsps_count,
        &mut total_bytes,
    );
    if let Ok(vri) = dss.get_deref(b"VRI", doc).and_then(Object::as_dict) {
        for (_, entry_obj) in vri.iter().take(MAX_DSS_VRI_ENTRIES) {
            if let Ok((_, resolved)) = doc.dereference(entry_obj)
                && let Ok(entry_dict) = resolved.as_dict()
            {
                out.vri_count += 1;
                collect_dss_array(
                    doc,
                    entry_dict,
                    b"Cert",
                    MAX_CERTIFICATE_BYTES,
                    &mut out.certs,
                    &mut out.certs_count,
                    &mut total_bytes,
                );
                collect_dss_array(
                    doc,
                    entry_dict,
                    b"CRL",
                    MAX_REVOCATION_EVIDENCE_BYTES,
                    &mut out.crls,
                    &mut out.crls_count,
                    &mut total_bytes,
                );
                collect_dss_array(
                    doc,
                    entry_dict,
                    b"OCSP",
                    MAX_REVOCATION_EVIDENCE_BYTES,
                    &mut out.ocsps,
                    &mut out.ocsps_count,
                    &mut total_bytes,
                );
            }
        }
    }
    out
}

fn pdf_dict_text(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    let Ok(Object::String(raw, _)) = dict.get_deref(key, doc) else {
        return None;
    };
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    let decoded = if let Some(rest) = raw.strip_prefix(&[0xfe, 0xff]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_be_bytes(pair))
            .collect();
        String::from_utf16_lossy(&units)
    } else if let Some(rest) = raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    let trimmed = decoded.trim().trim_matches('\0');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn format_pdf_date(raw: &str) -> String {
    let body = raw.strip_prefix("D:").unwrap_or(raw);
    let b = body.as_bytes();
    if b.len() >= 14 && b[..14].iter().all(u8::is_ascii_digit) {
        let date = format!(
            "{}-{}-{} {}:{}:{}",
            &body[0..4],
            &body[4..6],
            &body[6..8],
            &body[8..10],
            &body[10..12],
            &body[12..14]
        );
        let tz = &body[14..];
        if tz.is_empty() {
            return date;
        }
        if tz == "Z" || tz == "Z00'00'" {
            return format!("{date}Z");
        }
        if (tz.starts_with('+') || tz.starts_with('-')) && tz.len() >= 3 {
            let clean = tz.replace('\'', "");
            if clean.len() >= 5 && clean[1..5].bytes().all(|c| c.is_ascii_digit()) {
                return format!("{date}{}:{}", &clean[0..3], &clean[3..5]);
            }
            return format!("{date}{clean}");
        }
        return format!("{date} {tz}");
    }
    raw.to_owned()
}

fn extract_doc_mdp_permission(doc: &Document, dict: &Dictionary) -> Option<u8> {
    let refs = dict.get_deref(b"Reference", doc).ok()?.as_array().ok()?;
    for item in refs.iter().take(16) {
        let Ok((_, resolved)) = doc.dereference(item) else {
            continue;
        };
        let Ok(ref_dict) = resolved.as_dict() else {
            continue;
        };
        if ref_dict
            .get_deref(b"TransformMethod", doc)
            .ok()
            .and_then(|v| v.as_name().ok())
            != Some(b"DocMDP")
        {
            continue;
        }
        let Ok(params) = ref_dict
            .get_deref(b"TransformParams", doc)
            .and_then(Object::as_dict)
        else {
            continue;
        };
        if let Ok(p) = params.get_deref(b"P", doc).and_then(Object::as_i64)
            && matches!(p, 1..=3)
        {
            return Some(p as u8);
        }
        // Per ISO 32000-1 Table 254, default /P for DocMDP is 2.
        return Some(2);
    }
    None
}

fn pdf_error(reason: &str) -> GovXmlError {
    GovXmlError::Unsupported(format!("PDF signature verification: {reason}"))
}
