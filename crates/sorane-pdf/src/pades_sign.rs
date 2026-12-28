// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, Sans-IO PAdES signature creation, `/DSS` (PAdES-B-LT) long-term validation
//! embedding, and `ETSI.RFC3161` Document TimeStamp (PAdES-B-LTA) incremental updates.
//!
//! Every operation appends an ISO 32000-1 incremental update without modifying prior signed
//! byte ranges, preserving earlier signatures and keeping post-signature updates classified
//! as [`crate::PostUpdateKind::LtvOnly`] rather than Shadow Attacks.

use std::{fmt::Write as _, io::Write as _};

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId, Stream, StringFormat};
use sorane_trust::{
    CmsSignOptions, CmsSigner, DigestAlgorithm, PreparedCmsSignature, build_timestamp_req_der,
    prepare_detached_cms_slices,
};

use crate::{audit::is_pdf_bytes, error::PdfError};

const MAX_SIGN_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SIGN_STREAM_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_RESERVED_CONTENTS_BYTES: usize = 16_384;
const MAX_RESERVED_CONTENTS_BYTES: usize = 512 * 1024;
const BYTERANGE_PLACEHOLDER: &str = "/ByteRange [0 0000000000 0000000000 0000000000]          ";

/// Options controlling PAdES detached CMS signature insertion ([`prepare_pades_signature`] / [`sign_pdf_pades`]).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PadesSignOptions {
    /// CMS signing options (digest algorithm, signature algorithm, attributes).
    pub cms_options: CmsSignOptions,
    /// Optional AcroForm signature field name (`/T`); auto-generated uniquely when `None`.
    pub field_name: Option<String>,
    /// Claimed signer display name (`/Name`).
    pub signer_name: Option<String>,
    /// Claimed signing reason (`/Reason`).
    pub reason: Option<String>,
    /// Claimed signing location (`/Location`).
    pub location: Option<String>,
    /// Optional claimed signing time as UTC Unix seconds (`/M (D:YYYYMMDDHHMMSSZ)`).
    pub signing_time_unix_seconds: Option<u64>,
    /// Optional DocMDP certification permission level (`1`, `2`, or `3`).
    /// When set, adds `/Reference` (`/TransformMethod /DocMDP`) and Catalog `/Perms /DocMDP`.
    pub doc_mdp_permission: Option<u8>,
    /// Reserved raw byte capacity inside `/Contents <...>` (default: 16 KiB = 32,768 hex chars).
    pub reserved_contents_bytes: usize,
}

impl PadesSignOptions {
    /// Create default PAdES signing options with the given [`CmsSignOptions`].
    pub fn new(cms_options: CmsSignOptions) -> Self {
        Self {
            cms_options,
            field_name: None,
            signer_name: None,
            reason: None,
            location: None,
            signing_time_unix_seconds: None,
            doc_mdp_permission: None,
            reserved_contents_bytes: DEFAULT_RESERVED_CONTENTS_BYTES,
        }
    }
}

/// Prepared two-phase PAdES signature holding the incremental PDF buffer with patched `/ByteRange`
/// and the canonical CMS `SignedAttributes` DER ready for external/KMS/WebCrypto signing.
#[derive(Debug, Clone)]
pub struct PreparedPadesSignature {
    pdf_bytes: Vec<u8>,
    byte_range: [usize; 4],
    hex_start: usize,
    hex_capacity: usize,
    cms: PreparedCmsSignature,
}

impl PreparedPadesSignature {
    /// Exact `[offset1, len1, offset2, len2]` byte range covered by this signature.
    pub const fn byte_range(&self) -> [usize; 4] {
        self.byte_range
    }

    /// Canonical DER-encoded CMS `SET OF Attribute` bytes that the signing key must sign.
    pub fn signed_attrs_der(&self) -> &[u8] {
        self.cms.signed_attrs_der()
    }

    /// Finalize the PAdES-signed PDF by embedding `signature_bytes` and an optional
    /// RFC 3161 `TimeStampToken` (`id-aa-signatureTimeStampToken`, upgrading to PAdES-B-T).
    pub fn finalize(
        mut self,
        signature_bytes: &[u8],
        signature_timestamp_token_der: Option<&[u8]>,
    ) -> Result<Vec<u8>, PdfError> {
        let cms_der = self
            .cms
            .finalize(signature_bytes, signature_timestamp_token_der)?;
        embed_hex_contents(
            &mut self.pdf_bytes,
            self.hex_start,
            self.hex_capacity,
            &cms_der,
        )?;
        Ok(self.pdf_bytes)
    }
}

/// Prepare a PAdES-B-B / PAdES-B-T incremental update over `pdf_bytes` without invoking the
/// signing key yet (Sans-IO two-phase signing for KMS, HSM, or WebCrypto).
pub fn prepare_pades_signature(
    pdf_bytes: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &PadesSignOptions,
) -> Result<PreparedPadesSignature, PdfError> {
    if let Some(perm) = options.doc_mdp_permission
        && !(1..=3).contains(&perm)
    {
        return Err(PdfError::InvalidPdf(
            "DocMDP permission level must be 1, 2, or 3".into(),
        ));
    }
    let reserved_bytes = validate_reserved_capacity(options.reserved_contents_bytes)?;
    let (doc, prev_xref) = load_signable_pdf(pdf_bytes)?;

    let mut next_id = doc.max_id.saturating_add(1);
    let mut alloc_id = || -> ObjectId {
        let id = (next_id, 0);
        next_id = next_id.saturating_add(1);
        id
    };

    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| PdfError::InvalidPdf("PDF trailer missing /Root catalog reference".into()))?;
    let mut catalog_dict = doc
        .get_dictionary(catalog_id)
        .map_err(|_| PdfError::InvalidPdf("failed to resolve PDF /Catalog dictionary".into()))?
        .clone();

    let first_page_id =
        doc.get_pages().values().next().copied().ok_or_else(|| {
            PdfError::InvalidPdf("PDF must contain at least one page to sign".into())
        })?;
    let mut page_dict = doc
        .get_dictionary(first_page_id)
        .map_err(|_| PdfError::InvalidPdf("failed to resolve target /Page dictionary".into()))?
        .clone();

    let sig_id = alloc_id();
    let widget_id = alloc_id();

    let field_name = options
        .field_name
        .clone()
        .unwrap_or_else(|| unique_signature_field_name(&doc, "Signature"));

    // Build /AcroForm update preserving any existing form fields.
    let (acroform_id, mut acroform_dict) =
        resolve_or_create_acroform(&doc, &catalog_dict, &mut alloc_id)?;
    let mut fields = acroform_dict
        .get_deref(b"Fields", &doc)
        .and_then(Object::as_array)
        .cloned()
        .unwrap_or_default();
    fields.push(Object::Reference(widget_id));
    acroform_dict.set("Fields", Object::Array(fields));
    acroform_dict.set("SigFlags", Object::Integer(3)); // SignaturesExist | AppendOnly
    catalog_dict.set("AcroForm", Object::Reference(acroform_id));

    if options.doc_mdp_permission.is_some() {
        let mut perms = catalog_dict
            .get_deref(b"Perms", &doc)
            .and_then(Object::as_dict)
            .cloned()
            .unwrap_or_default();
        perms.set("DocMDP", Object::Reference(sig_id));
        catalog_dict.set("Perms", Object::Dictionary(perms));
    }

    // Attach invisible widget annotation to page 1's /Annots array.
    let mut annots = page_dict
        .get_deref(b"Annots", &doc)
        .and_then(Object::as_array)
        .cloned()
        .unwrap_or_default();
    annots.push(Object::Reference(widget_id));
    page_dict.set("Annots", Object::Array(annots));

    let widget_dict = Dictionary::from_iter([
        ("Type", Object::Name(b"Annot".to_vec())),
        ("Subtype", Object::Name(b"Widget".to_vec())),
        ("FT", Object::Name(b"Sig".to_vec())),
        ("T", Object::string_literal(field_name)),
        (
            "Rect",
            Object::Array(vec![0.into(), 0.into(), 0.into(), 0.into()]),
        ),
        ("F", Object::Integer(132)), // Print | Locked
        ("P", Object::Reference(first_page_id)),
        ("V", Object::Reference(sig_id)),
    ]);

    let sig_body_prefix = build_sig_dict_prefix(
        "Sig",
        "ETSI.CAdES.detached",
        options.signer_name.as_deref(),
        options.reason.as_deref(),
        options.location.as_deref(),
        options.signing_time_unix_seconds,
        options.doc_mdp_permission,
    );

    let extra_objects = vec![
        (catalog_id, Object::Dictionary(catalog_dict)),
        (first_page_id, Object::Dictionary(page_dict)),
        (acroform_id, Object::Dictionary(acroform_dict)),
        (widget_id, Object::Dictionary(widget_dict)),
    ];

    let (pdf_out, byte_range, hex_start, hex_capacity) = append_signature_incremental_update(
        pdf_bytes,
        &doc,
        prev_xref,
        next_id,
        extra_objects,
        sig_id,
        &sig_body_prefix,
        reserved_bytes,
    )?;

    let s1 = &pdf_out[byte_range[0]..byte_range[0] + byte_range[1]];
    let s2 = &pdf_out[byte_range[2]..byte_range[2] + byte_range[3]];
    let cms = prepare_detached_cms_slices(
        &[s1, s2],
        signer_cert_der,
        chain_certs_der,
        &options.cms_options,
    )?;

    Ok(PreparedPadesSignature {
        pdf_bytes: pdf_out,
        byte_range,
        hex_start,
        hex_capacity,
        cms,
    })
}

/// Sign `pdf_bytes` synchronously with a [`CmsSigner`], producing a PAdES-B-B (or PAdES-B-T
/// when `signature_timestamp_token_der` is provided) incrementally-updated PDF.
pub fn sign_pdf_pades(
    pdf_bytes: &[u8],
    signer: &dyn CmsSigner,
    options: &PadesSignOptions,
    signature_timestamp_token_der: Option<&[u8]>,
) -> Result<Vec<u8>, PdfError> {
    let prepared = prepare_pades_signature(
        pdf_bytes,
        signer.certificate_der(),
        signer.certificate_chain_der(),
        options,
    )?;
    let sig_bytes = signer.sign_signed_attrs(prepared.signed_attrs_der())?;
    prepared.finalize(&sig_bytes, signature_timestamp_token_der)
}

/// Optional per-signature `/DSS/VRI` validation entry (keyed by uppercase hex SHA-1 of the signature
/// `/Contents` DER bytes, per ETSI EN 319 142-1 §5.4.2).
#[derive(Debug, Clone, Default)]
pub struct PdfVriEntry {
    /// Uppercase 40-character hex SHA-1 of the target signature's `/Contents` bytes.
    pub signature_sha1_hex: String,
    /// DER X.509 certificates associated with this signature.
    pub certs: Vec<Vec<u8>>,
    /// DER X.509 CRLs associated with this signature.
    pub crls: Vec<Vec<u8>>,
    /// DER RFC 6960 OCSP responses associated with this signature.
    pub ocsps: Vec<Vec<u8>>,
}

/// Long-term validation artifacts to embed into a PDF Document Security Store (`/DSS`)
/// to upgrade a signed PDF to PAdES-B-LT.
#[derive(Debug, Clone, Default)]
pub struct PdfDssData {
    /// DER X.509 certificates (`/DSS /Certs`).
    pub certs: Vec<Vec<u8>>,
    /// DER X.509 CRLs (`/DSS /CRLs`).
    pub crls: Vec<Vec<u8>>,
    /// DER RFC 6960 OCSP responses (`/DSS /OCSPs`).
    pub ocsps: Vec<Vec<u8>>,
    /// Optional signature-specific `/DSS /VRI` dictionary entries.
    pub vri_entries: Vec<PdfVriEntry>,
}

impl PdfDssData {
    /// Return `true` when no certificates, CRLs, OCSP responses, or VRI entries are present.
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
            && self.crls.is_empty()
            && self.ocsps.is_empty()
            && self.vri_entries.is_empty()
    }
}

/// Append an ISO 32000-2 / ETSI EN 319 142-1 `/DSS` (Document Security Store) incremental update
/// to `pdf_bytes` without disturbing existing signatures or page objects (classified as
/// [`crate::PostUpdateKind::LtvOnly`]).
pub fn append_pdf_dss(pdf_bytes: &[u8], dss: &PdfDssData) -> Result<Vec<u8>, PdfError> {
    if dss.is_empty() {
        return Err(PdfError::InvalidPdf(
            "DSS update requires at least one certificate, CRL, OCSP response, or VRI entry".into(),
        ));
    }
    let (doc, prev_xref) = load_signable_pdf(pdf_bytes)?;

    let mut next_id = doc.max_id.saturating_add(1);
    let mut alloc_id = || -> ObjectId {
        let id = (next_id, 0);
        next_id = next_id.saturating_add(1);
        id
    };

    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| PdfError::InvalidPdf("PDF trailer missing /Root catalog reference".into()))?;
    let mut catalog_dict = doc
        .get_dictionary(catalog_id)
        .map_err(|_| PdfError::InvalidPdf("failed to resolve PDF /Catalog dictionary".into()))?
        .clone();

    let (dss_id, mut dss_dict) = match catalog_dict.get(b"DSS") {
        Ok(Object::Reference(id)) => {
            let existing = doc
                .get_dictionary(*id)
                .map_err(|_| PdfError::InvalidPdf("broken /DSS reference in /Catalog".into()))?
                .clone();
            (*id, existing)
        }
        Ok(Object::Dictionary(d)) => (alloc_id(), d.clone()),
        _ => (alloc_id(), Dictionary::new()),
    };

    let mut new_objects: Vec<(ObjectId, Object)> = Vec::new();
    append_dss_stream_array(
        &doc,
        &mut dss_dict,
        b"Certs",
        &dss.certs,
        &mut next_id,
        &mut new_objects,
    );
    append_dss_stream_array(
        &doc,
        &mut dss_dict,
        b"CRLs",
        &dss.crls,
        &mut next_id,
        &mut new_objects,
    );
    append_dss_stream_array(
        &doc,
        &mut dss_dict,
        b"OCSPs",
        &dss.ocsps,
        &mut next_id,
        &mut new_objects,
    );

    if !dss.vri_entries.is_empty() {
        let mut vri_dict = dss_dict
            .get_deref(b"VRI", &doc)
            .and_then(Object::as_dict)
            .cloned()
            .unwrap_or_default();
        for entry in &dss.vri_entries {
            let key = entry.signature_sha1_hex.trim().to_ascii_uppercase();
            if key.len() != 40 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(PdfError::InvalidPdf(
                    "VRI entry key must be a 40-character hex SHA-1 digest".into(),
                ));
            }
            let mut sig_vri = Dictionary::new();
            append_dss_stream_array(
                &doc,
                &mut sig_vri,
                b"Cert",
                &entry.certs,
                &mut next_id,
                &mut new_objects,
            );
            append_dss_stream_array(
                &doc,
                &mut sig_vri,
                b"CRL",
                &entry.crls,
                &mut next_id,
                &mut new_objects,
            );
            append_dss_stream_array(
                &doc,
                &mut sig_vri,
                b"OCSP",
                &entry.ocsps,
                &mut next_id,
                &mut new_objects,
            );
            let vri_entry_id = (next_id, 0);
            next_id = next_id.saturating_add(1);
            new_objects.push((vri_entry_id, Object::Dictionary(sig_vri)));
            vri_dict.set(key, Object::Reference(vri_entry_id));
        }
        dss_dict.set("VRI", Object::Dictionary(vri_dict));
    }

    catalog_dict.set("DSS", Object::Reference(dss_id));
    new_objects.push((dss_id, Object::Dictionary(dss_dict)));
    new_objects.push((catalog_id, Object::Dictionary(catalog_dict)));

    append_plain_incremental_update(pdf_bytes, &doc, prev_xref, next_id, new_objects)
}

fn append_dss_stream_array(
    doc: &Document,
    dict: &mut Dictionary,
    key: &[u8],
    blobs: &[Vec<u8>],
    next_id: &mut u32,
    new_objects: &mut Vec<(ObjectId, Object)>,
) {
    if blobs.is_empty() {
        return;
    }
    let mut refs = dict
        .get_deref(key, doc)
        .and_then(Object::as_array)
        .cloned()
        .unwrap_or_default();
    for blob in blobs {
        let id = (*next_id, 0);
        *next_id = next_id.saturating_add(1);
        let stream = Stream::new(
            Dictionary::from_iter([("Length", Object::Integer(blob.len() as i64))]),
            blob.clone(),
        );
        new_objects.push((id, Object::Stream(stream)));
        refs.push(Object::Reference(id));
    }
    dict.set(key, Object::Array(refs));
}

/// Options controlling `ETSI.RFC3161` Document TimeStamp (`PAdES-B-LTA`) insertion.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PdfDocTimestampOptions {
    /// Optional AcroForm signature field name (`/T`); auto-generated uniquely when `None`.
    pub field_name: Option<String>,
    /// Reserved raw byte capacity inside `/Contents <...>` (default: 16 KiB).
    pub reserved_contents_bytes: usize,
}

impl Default for PdfDocTimestampOptions {
    fn default() -> Self {
        Self {
            field_name: None,
            reserved_contents_bytes: DEFAULT_RESERVED_CONTENTS_BYTES,
        }
    }
}

/// Prepared two-phase PDF Document TimeStamp (`ETSI.RFC3161`) ready for a TSA request.
#[derive(Debug, Clone)]
pub struct PreparedPdfDocTimestamp {
    pdf_bytes: Vec<u8>,
    byte_range: [usize; 4],
    hex_start: usize,
    hex_capacity: usize,
}

impl PreparedPdfDocTimestamp {
    /// Exact `[offset1, len1, offset2, len2]` byte range covered by this document timestamp.
    pub const fn byte_range(&self) -> [usize; 4] {
        self.byte_range
    }

    /// Return the two byte slices covered by `ByteRange` for hashing or local TSA token issuance.
    pub fn covered_slices(&self) -> (&[u8], &[u8]) {
        let [o1, l1, o2, l2] = self.byte_range;
        (&self.pdf_bytes[o1..o1 + l1], &self.pdf_bytes[o2..o2 + l2])
    }

    /// Build a DER-encoded RFC 3161 `TimeStampReq` covering this document timestamp's ByteRange.
    pub fn timestamp_req_der(&self, digest_alg: DigestAlgorithm) -> Result<Vec<u8>, PdfError> {
        let (s1, s2) = self.covered_slices();
        let mut combined = Vec::with_capacity(s1.len() + s2.len());
        combined.extend_from_slice(s1);
        combined.extend_from_slice(s2);
        Ok(build_timestamp_req_der(digest_alg, &combined)?)
    }

    /// Embed a DER-encoded RFC 3161 `TimeStampToken` (`ContentInfo` `SignedData`) into `/Contents`
    /// and return the finalized PAdES-B-LTA PDF bytes.
    pub fn finalize(mut self, timestamp_token_der: &[u8]) -> Result<Vec<u8>, PdfError> {
        if timestamp_token_der.is_empty() {
            return Err(PdfError::InvalidPdf(
                "Document TimeStamp token DER must not be empty".into(),
            ));
        }
        embed_hex_contents(
            &mut self.pdf_bytes,
            self.hex_start,
            self.hex_capacity,
            timestamp_token_der,
        )?;
        Ok(self.pdf_bytes)
    }
}

/// Prepare an incremental `ETSI.RFC3161` Document TimeStamp (`/Type /DocTimeStamp`) update over
/// `pdf_bytes` (upgrading a PAdES-B-LT PDF to PAdES-B-LTA without touching page content streams).
pub fn prepare_pdf_doc_timestamp(
    pdf_bytes: &[u8],
    options: &PdfDocTimestampOptions,
) -> Result<PreparedPdfDocTimestamp, PdfError> {
    let reserved_bytes = validate_reserved_capacity(options.reserved_contents_bytes)?;
    let (doc, prev_xref) = load_signable_pdf(pdf_bytes)?;

    let mut next_id = doc.max_id.saturating_add(1);
    let mut alloc_id = || -> ObjectId {
        let id = (next_id, 0);
        next_id = next_id.saturating_add(1);
        id
    };

    let catalog_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| PdfError::InvalidPdf("PDF trailer missing /Root catalog reference".into()))?;
    let mut catalog_dict = doc
        .get_dictionary(catalog_id)
        .map_err(|_| PdfError::InvalidPdf("failed to resolve PDF /Catalog dictionary".into()))?
        .clone();

    let ts_id = alloc_id();
    let field_id = alloc_id();
    let field_name = options
        .field_name
        .clone()
        .unwrap_or_else(|| unique_signature_field_name(&doc, "DocTimeStamp"));

    let (acroform_id, mut acroform_dict) =
        resolve_or_create_acroform(&doc, &catalog_dict, &mut alloc_id)?;
    let mut fields = acroform_dict
        .get_deref(b"Fields", &doc)
        .and_then(Object::as_array)
        .cloned()
        .unwrap_or_default();
    fields.push(Object::Reference(field_id));
    acroform_dict.set("Fields", Object::Array(fields));
    acroform_dict.set("SigFlags", Object::Integer(3));
    catalog_dict.set("AcroForm", Object::Reference(acroform_id));

    let field_dict = Dictionary::from_iter([
        ("FT", Object::Name(b"Sig".to_vec())),
        ("T", Object::string_literal(field_name)),
        ("V", Object::Reference(ts_id)),
    ]);

    let sig_body_prefix =
        build_sig_dict_prefix("DocTimeStamp", "ETSI.RFC3161", None, None, None, None, None);

    let extra_objects = vec![
        (catalog_id, Object::Dictionary(catalog_dict)),
        (acroform_id, Object::Dictionary(acroform_dict)),
        (field_id, Object::Dictionary(field_dict)),
    ];

    let (pdf_out, byte_range, hex_start, hex_capacity) = append_signature_incremental_update(
        pdf_bytes,
        &doc,
        prev_xref,
        next_id,
        extra_objects,
        ts_id,
        &sig_body_prefix,
        reserved_bytes,
    )?;

    Ok(PreparedPdfDocTimestamp {
        pdf_bytes: pdf_out,
        byte_range,
        hex_start,
        hex_capacity,
    })
}

fn validate_reserved_capacity(reserved_bytes: usize) -> Result<usize, PdfError> {
    if !(512..=MAX_RESERVED_CONTENTS_BYTES).contains(&reserved_bytes) {
        return Err(PdfError::SizeLimit(format!(
            "reserved_contents_bytes ({reserved_bytes}) must be between 512 and {MAX_RESERVED_CONTENTS_BYTES}"
        )));
    }
    Ok(reserved_bytes)
}

fn load_signable_pdf(pdf_bytes: &[u8]) -> Result<(Document, usize), PdfError> {
    if pdf_bytes.len() > MAX_SIGN_INPUT_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds signing limit ({MAX_SIGN_INPUT_BYTES} bytes)",
            pdf_bytes.len()
        )));
    }
    if !is_pdf_bytes(pdf_bytes) {
        return Err(PdfError::InvalidPdf(
            "input does not carry a valid %PDF- header".into(),
        ));
    }
    let doc = Document::load_mem_with_options(
        pdf_bytes,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_SIGN_STREAM_BYTES),
            ..LoadOptions::default()
        },
    )
    .map_err(|err| {
        PdfError::InvalidPdf(format!("failed to parse PDF strictly for signing: {err}"))
    })?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PdfError::Unsupported(
            "encrypted PDFs are not supported for incremental PAdES signing".into(),
        ));
    }
    let prev_xref = find_last_startxref(pdf_bytes)?;
    Ok((doc, prev_xref))
}

fn find_last_startxref(bytes: &[u8]) -> Result<usize, PdfError> {
    let tail_start = bytes.len().saturating_sub(2048);
    let tail = &bytes[tail_start..];
    let needle = b"startxref";
    let rel = tail
        .windows(needle.len())
        .rposition(|w| w == needle)
        .ok_or_else(|| PdfError::InvalidPdf("PDF trailer missing startxref offset".into()))?;
    let after = &tail[rel + needle.len()..];
    let text = String::from_utf8_lossy(after);
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| PdfError::InvalidPdf("missing numeric offset after startxref".into()))?;
    token
        .parse::<usize>()
        .map_err(|_| PdfError::InvalidPdf(format!("invalid startxref offset '{token}'")))
}

fn resolve_or_create_acroform(
    doc: &Document,
    catalog: &Dictionary,
    alloc_id: &mut impl FnMut() -> ObjectId,
) -> Result<(ObjectId, Dictionary), PdfError> {
    match catalog.get(b"AcroForm") {
        Ok(Object::Reference(id)) => {
            let dict = doc
                .get_dictionary(*id)
                .map_err(|_| PdfError::InvalidPdf("broken /AcroForm reference in /Catalog".into()))?
                .clone();
            Ok((*id, dict))
        }
        Ok(Object::Dictionary(d)) => Ok((alloc_id(), d.clone())),
        _ => Ok((alloc_id(), Dictionary::new())),
    }
}

fn unique_signature_field_name(doc: &Document, prefix: &str) -> String {
    let mut existing = std::collections::BTreeSet::new();
    for obj in doc.objects.values() {
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };
        if let Ok(t) = dict.get(b"T")
            && let Ok(name) = lopdf::decode_text_string(t)
        {
            existing.insert(name);
        }
    }
    for n in 1usize..=4096 {
        let candidate = format!("{prefix}{n}");
        if !existing.contains(&candidate) {
            return candidate;
        }
    }
    format!("{prefix}Extra")
}

fn build_sig_dict_prefix(
    type_name: &str,
    sub_filter: &str,
    signer_name: Option<&str>,
    reason: Option<&str>,
    location: Option<&str>,
    signing_time_unix: Option<u64>,
    doc_mdp_permission: Option<u8>,
) -> String {
    let mut s = format!("<< /Type /{type_name} /Filter /Adobe.PPKLite /SubFilter /{sub_filter}");
    if let Some(name) = signer_name {
        let _ = write!(s, " /Name ({})", pdf_escape_literal(name));
    }
    if let Some(r) = reason {
        let _ = write!(s, " /Reason ({})", pdf_escape_literal(r));
    }
    if let Some(loc) = location {
        let _ = write!(s, " /Location ({})", pdf_escape_literal(loc));
    }
    if let Some(unix_secs) = signing_time_unix {
        let _ = write!(s, " /M ({})", format_pdf_date_utc(unix_secs));
    }
    if let Some(p) = doc_mdp_permission {
        let _ = write!(
            s,
            " /Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P {p} /V /1.2 >> >>]"
        );
    }
    s.push(' ');
    s
}

#[allow(clippy::too_many_arguments)]
fn append_signature_incremental_update(
    original_pdf: &[u8],
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    extra_objects: Vec<(ObjectId, Object)>,
    sig_id: ObjectId,
    sig_body_prefix: &str,
    reserved_contents_bytes: usize,
) -> Result<(Vec<u8>, [usize; 4], usize, usize), PdfError> {
    let hex_capacity = reserved_contents_bytes * 2;
    let mut out = Vec::with_capacity(original_pdf.len() + hex_capacity + 4096);
    out.extend_from_slice(original_pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }

    let mut entries: Vec<(u32, u16, usize)> = Vec::with_capacity(extra_objects.len() + 1);
    for (id, obj) in extra_objects {
        let offset = out.len();
        write_indirect_object(&mut out, id, &obj);
        entries.push((id.0, id.1, offset));
    }

    // Write signature dictionary with fixed-width /ByteRange and zeroed /Contents <...>.
    let sig_offset = out.len();
    let _ = writeln!(out, "{} {} obj", sig_id.0, sig_id.1);
    out.extend_from_slice(sig_body_prefix.as_bytes());
    let br_pos = out.len();
    out.extend_from_slice(BYTERANGE_PLACEHOLDER.as_bytes());
    out.push(b' ');
    let contents_key_pos = out.len();
    out.extend_from_slice(b"/Contents <");
    let hex_start = out.len();
    out.resize(hex_start + hex_capacity, b'0');
    out.extend_from_slice(b"> >>\nendobj\n");
    entries.push((sig_id.0, sig_id.1, sig_offset));

    write_incremental_xref_and_trailer(&mut out, doc, prev_xref, next_id, &mut entries)?;

    // Patch /ByteRange to cover everything except `<hex...>` (including the angle brackets).
    let gap_start = contents_key_pos + "/Contents ".len();
    let gap_end = hex_start + hex_capacity + 1;
    let tail_len = out.len().saturating_sub(gap_end);
    let actual_br = format!("/ByteRange [0 {gap_start} {gap_end} {tail_len}]");
    if actual_br.len() > BYTERANGE_PLACEHOLDER.len() {
        return Err(PdfError::SizeLimit(
            "PDF byte offsets exceed /ByteRange placeholder width".into(),
        ));
    }
    let padded_br = format!("{actual_br:<width$}", width = BYTERANGE_PLACEHOLDER.len());
    out[br_pos..br_pos + BYTERANGE_PLACEHOLDER.len()].copy_from_slice(padded_br.as_bytes());

    Ok((
        out,
        [0, gap_start, gap_end, tail_len],
        hex_start,
        hex_capacity,
    ))
}

fn append_plain_incremental_update(
    original_pdf: &[u8],
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    objects: Vec<(ObjectId, Object)>,
) -> Result<Vec<u8>, PdfError> {
    let mut out = Vec::with_capacity(original_pdf.len() + 4096);
    out.extend_from_slice(original_pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut entries: Vec<(u32, u16, usize)> = Vec::with_capacity(objects.len());
    for (id, obj) in objects {
        let offset = out.len();
        write_indirect_object(&mut out, id, &obj);
        entries.push((id.0, id.1, offset));
    }
    write_incremental_xref_and_trailer(&mut out, doc, prev_xref, next_id, &mut entries)?;
    Ok(out)
}

fn write_incremental_xref_and_trailer(
    out: &mut Vec<u8>,
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    entries: &mut [(u32, u16, usize)],
) -> Result<(), PdfError> {
    entries.sort_by_key(|&(num, _, _)| num);
    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");

    // Group contiguous object numbers into minimal xref subsections.
    let mut i = 0;
    while i < entries.len() {
        let start_num = entries[i].0;
        let mut end = i + 1;
        while end < entries.len() && entries[end].0 == entries[end - 1].0 + 1 {
            end += 1;
        }
        let count = end - i;
        let _ = writeln!(out, "{start_num} {count}");
        for &(_, gen_num, offset) in &entries[i..end] {
            let _ = writeln!(out, "{offset:010} {gen_num:05} n ");
        }
        i = end;
    }

    let mut trailer = Dictionary::new();
    trailer.set("Size", Object::Integer(i64::from(next_id)));
    if let Ok(root) = doc.trailer.get(b"Root") {
        trailer.set("Root", root.clone());
    }
    if let Ok(info) = doc.trailer.get(b"Info") {
        trailer.set("Info", info.clone());
    }
    if let Ok(id_arr) = doc.trailer.get(b"ID") {
        trailer.set("ID", id_arr.clone());
    }
    trailer.set("Prev", Object::Integer(prev_xref as i64));

    out.extend_from_slice(b"trailer\n");
    write_pdf_dict(out, &trailer);
    let _ = write!(out, "\nstartxref\n{xref_offset}\n%%EOF\n");
    Ok(())
}

fn embed_hex_contents(
    pdf_bytes: &mut [u8],
    hex_start: usize,
    hex_capacity: usize,
    der_bytes: &[u8],
) -> Result<(), PdfError> {
    let encoded = hex::encode(der_bytes);
    if encoded.len() > hex_capacity {
        return Err(PdfError::SizeLimit(format!(
            "CMS/timestamp DER ({} bytes) exceeds reserved /Contents slot ({} bytes)",
            der_bytes.len(),
            hex_capacity / 2
        )));
    }
    pdf_bytes[hex_start..hex_start + encoded.len()].copy_from_slice(encoded.as_bytes());
    Ok(())
}

fn write_indirect_object(out: &mut Vec<u8>, id: ObjectId, obj: &Object) {
    let _ = writeln!(out, "{} {} obj", id.0, id.1);
    write_pdf_object(out, obj);
    out.extend_from_slice(b"\nendobj\n");
}

fn write_pdf_object(out: &mut Vec<u8>, obj: &Object) {
    match obj {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        Object::Real(r) => {
            let _ = write!(out, "{r}");
        }
        Object::Name(n) => {
            out.push(b'/');
            for &b in n {
                if (0x21..=0x7E).contains(&b)
                    && !matches!(
                        b,
                        b'#' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                    )
                {
                    out.push(b);
                } else {
                    let _ = write!(out, "#{b:02X}");
                }
            }
        }
        Object::String(bytes, fmt) => match fmt {
            StringFormat::Hexadecimal => {
                out.push(b'<');
                out.extend_from_slice(hex::encode(bytes).as_bytes());
                out.push(b'>');
            }
            StringFormat::Literal => {
                out.push(b'(');
                for &b in bytes {
                    match b {
                        b'\\' => out.extend_from_slice(b"\\\\"),
                        b'(' => out.extend_from_slice(b"\\("),
                        b')' => out.extend_from_slice(b"\\)"),
                        b'\r' => out.extend_from_slice(b"\\r"),
                        b'\n' => out.extend_from_slice(b"\\n"),
                        _ => out.push(b),
                    }
                }
                out.push(b')');
            }
        },
        Object::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                write_pdf_object(out, item);
            }
            out.push(b']');
        }
        Object::Dictionary(d) => write_pdf_dict(out, d),
        Object::Stream(s) => {
            let mut dict = s.dict.clone();
            dict.set("Length", Object::Integer(s.content.len() as i64));
            write_pdf_dict(out, &dict);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&s.content);
            out.extend_from_slice(b"\nendstream");
        }
        Object::Reference(r) => {
            let _ = write!(out, "{} {} R", r.0, r.1);
        }
    }
}

fn write_pdf_dict(out: &mut Vec<u8>, dict: &Dictionary) {
    out.extend_from_slice(b"<<");
    for (k, v) in dict.iter() {
        out.push(b' ');
        write_pdf_object(out, &Object::Name(k.clone()));
        out.push(b' ');
        write_pdf_object(out, v);
    }
    out.extend_from_slice(b" >>");
}

fn pdf_escape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_pdf_date_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("D:{year:04}{m:02}{d:02}{hour:02}{minute:02}{second:02}Z")
}
