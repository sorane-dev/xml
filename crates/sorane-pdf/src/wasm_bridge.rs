// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-compilable JSON and WebCrypto bridge helpers backing the `wasm32` bindings in
//! the `wasm` module. Keeping all JSON schema parsing, option mapping, base64 encoding, and
//! IEEE P1363-to-DER ECDSA conversion here allows full native `cargo test` coverage without
//! requiring a browser runtime.

use serde::{Deserialize, Serialize};
use sorane_trust::{all_trust_presets, base64_encode};

#[cfg(feature = "pades")]
use sorane_trust::{
    CmsSignOptions, DigestAlgorithm, SignatureAlgorithm, SignatureValidation,
    decode_standard_base64,
    pki::{CertificateValidationOptions, CertificateValidator},
};

use crate::{
    PdfAfRelationship, PdfAttachmentSpec, PdfAuditOptions, PdfDisarmOptions, PdfDisarmReport,
    PdfError, audit_pdf_security_with_options, disarm_pdf, embed_pdf_a3_hybrid,
    embed_pdf_attachments, embed_pdf_xmp, inspect_pdf, render_pdf_page_svg, render_pdf_pages_html,
    render_pdf_pages_svg,
};

#[cfg(feature = "pades")]
use crate::{
    PadesSignOptions, PdfDocTimestampOptions, PdfDssData, PdfVisibleSignature, PdfVriEntry,
    PreparedPadesSignature, PreparedPdfDocTimestamp, append_pdf_dss, prepare_pades_signature,
    prepare_pdf_doc_timestamp, verify_pdf_signatures,
};

#[derive(Debug, Deserialize)]
struct AuditOptionsJson {
    max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct DisarmOptionsJson {
    #[serde(default)]
    strict: bool,
}

#[derive(Debug, Serialize)]
struct DisarmResultJson {
    report: PdfDisarmReport,
    disarmed_pdf_base64: String,
}

#[derive(Debug, Deserialize)]
struct AttachmentOptionsJson {
    filename: String,
    mime_type: Option<String>,
    description: Option<String>,
    relationship: Option<String>,
    creation_date_unix: Option<u64>,
    mod_date_unix: Option<u64>,
}

#[derive(Debug, Serialize)]
struct TrustAnchorJson<'a> {
    id: &'a str,
    label: &'a str,
    source_url: &'a str,
    fingerprint_source_url: &'a str,
    sha256: &'a str,
    der_base64: String,
}

#[derive(Debug, Serialize)]
struct TrustPresetJson<'a> {
    id: &'a str,
    label: &'a str,
    default_enabled: bool,
    anchors: Vec<TrustAnchorJson<'a>>,
    intermediates: Vec<TrustAnchorJson<'a>>,
}

/// Inspect raw PDF bytes and serialize [`crate::PdfInspection`] as JSON.
pub fn inspect_pdf_json(bytes: &[u8]) -> Result<String, PdfError> {
    let info = inspect_pdf(bytes)?;
    serialize_json(&info)
}

/// Render a single 1-indexed PDF page into a Strict-CSP-safe standalone SVG document.
pub fn render_pdf_page_svg_str(bytes: &[u8], page_number: u32) -> Result<String, PdfError> {
    Ok(render_pdf_page_svg(bytes, page_number)?.svg)
}

/// Render up to `max_pages` (default 16, clamped to `1..=64`) PDF pages as JSON.
pub fn render_pdf_pages_svg_json(
    bytes: &[u8],
    max_pages: Option<usize>,
) -> Result<String, PdfError> {
    let limit = max_pages.unwrap_or(16).clamp(1, 64);
    let pages = render_pdf_pages_svg(bytes, limit)?;
    serialize_json(&pages)
}

/// Render up to `max_pages` (default 16, clamped to `1..=64`) PDF pages into a Strict-CSP-safe HTML fragment.
pub fn render_pdf_pages_html_str(
    bytes: &[u8],
    max_pages: Option<usize>,
) -> Result<String, PdfError> {
    let limit = max_pages.unwrap_or(16).clamp(1, 64);
    let info = inspect_pdf(bytes)?;
    let pages = render_pdf_pages_svg(bytes, limit)?;
    Ok(render_pdf_pages_html(&info, &pages))
}

/// Statically audit raw PDF bytes with optional JSON options (`{"max_bytes": ...}`).
pub fn audit_pdf_security_json(
    bytes: &[u8],
    options_json: Option<&str>,
) -> Result<String, PdfError> {
    let mut opts = PdfAuditOptions::default();
    if let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) {
        let parsed: AuditOptionsJson = parse_json(raw, "audit options")?;
        if let Some(max_bytes) = parsed.max_bytes {
            opts.max_bytes = max_bytes;
        }
    }
    let report = audit_pdf_security_with_options(bytes, &opts);
    serialize_json(&report)
}

/// Disarm active PDF content and return JSON containing `{ report, disarmed_pdf_base64 }`.
pub fn disarm_pdf_json(bytes: &[u8], options_json: Option<&str>) -> Result<String, PdfError> {
    let opts = parse_disarm_options(options_json)?;
    let disarmed = disarm_pdf(bytes, &opts)?;
    let payload = DisarmResultJson {
        report: disarmed.report,
        disarmed_pdf_base64: base64_encode(&disarmed.bytes),
    };
    serialize_json(&payload)
}

/// Disarm active PDF content and return the reconstructed PDF bytes directly.
pub fn disarm_pdf_bytes(bytes: &[u8], options_json: Option<&str>) -> Result<Vec<u8>, PdfError> {
    let opts = parse_disarm_options(options_json)?;
    Ok(disarm_pdf(bytes, &opts)?.bytes)
}

/// Embed one PDF/A-3 Associated File attachment described by `options_json` via an incremental update.
pub fn embed_pdf_attachment_bytes(
    pdf_bytes: &[u8],
    payload: &[u8],
    options_json: &str,
) -> Result<Vec<u8>, PdfError> {
    let spec = parse_attachment_spec(payload, options_json)?;
    embed_pdf_attachments(pdf_bytes, &[spec])
}

/// Embed uncompressed XMP metadata XML into Catalog `/Metadata` via an incremental update.
pub fn embed_pdf_xmp_bytes(pdf_bytes: &[u8], xmp_bytes: &[u8]) -> Result<Vec<u8>, PdfError> {
    embed_pdf_xmp(pdf_bytes, xmp_bytes)
}

/// Embed one PDF/A-3 Associated File and optional uncompressed XMP metadata in a single incremental update.
pub fn embed_pdf_a3_hybrid_bytes(
    pdf_bytes: &[u8],
    payload: &[u8],
    xmp_bytes: Option<&[u8]>,
    options_json: &str,
) -> Result<Vec<u8>, PdfError> {
    let spec = parse_attachment_spec(payload, options_json)?;
    embed_pdf_a3_hybrid(pdf_bytes, &[spec], xmp_bytes)
}

/// Return bundled Japanese public-document CA trust presets as JSON (empty array unless
/// `jp-trust-anchors` feature is enabled).
pub fn trust_presets_json() -> Result<String, PdfError> {
    let presets: Vec<TrustPresetJson<'_>> = all_trust_presets()
        .iter()
        .map(|preset| TrustPresetJson {
            id: preset.id,
            label: preset.label,
            default_enabled: preset.default_enabled,
            anchors: preset
                .anchors
                .iter()
                .map(|a| TrustAnchorJson {
                    id: a.id,
                    label: a.label,
                    source_url: a.source_url,
                    fingerprint_source_url: a.fingerprint_source_url,
                    sha256: a.sha256,
                    der_base64: base64_encode(a.der),
                })
                .collect(),
            intermediates: preset
                .intermediates
                .iter()
                .map(|a| TrustAnchorJson {
                    id: a.id,
                    label: a.label,
                    source_url: a.source_url,
                    fingerprint_source_url: a.fingerprint_source_url,
                    sha256: a.sha256,
                    der_base64: base64_encode(a.der),
                })
                .collect(),
        })
        .collect();
    serialize_json(&presets)
}

fn parse_disarm_options(options_json: Option<&str>) -> Result<PdfDisarmOptions, PdfError> {
    let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) else {
        return Ok(PdfDisarmOptions::standard());
    };
    let parsed: DisarmOptionsJson = parse_json(raw, "disarm options")?;
    Ok(if parsed.strict {
        PdfDisarmOptions::strict()
    } else {
        PdfDisarmOptions::standard()
    })
}

fn parse_attachment_spec(
    payload: &[u8],
    options_json: &str,
) -> Result<PdfAttachmentSpec, PdfError> {
    let parsed: AttachmentOptionsJson = parse_json(options_json, "attachment options")?;
    let mime = parsed
        .mime_type
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let mut spec = PdfAttachmentSpec::new(parsed.filename, mime, payload.to_vec());
    spec.description = parsed.description;
    if let Some(rel) = parsed.relationship {
        spec.relationship = PdfAfRelationship::parse(&rel).ok_or_else(|| {
            PdfError::InvalidPdf(format!(
                "unsupported PDF/A-3 AFRelationship `{rel}` (expected alternative, data, source, supplement, or unspecified)"
            ))
        })?;
    }
    spec.creation_date_unix = parsed.creation_date_unix;
    spec.mod_date_unix = parsed.mod_date_unix;
    Ok(spec)
}

/// Convert an IEEE P1363 raw ECDSA signature (`r || s`, as returned by browser WebCrypto
/// `crypto.subtle.sign({ name: "ECDSA", ... })`) into ASN.1 DER `ECDSA-Sig-Value`
/// (`SEQUENCE { r INTEGER, s INTEGER }`) required by CMS / PAdES `SignerInfo.signature`.
pub fn ecdsa_p1363_to_der(raw_rs: &[u8]) -> Result<Vec<u8>, PdfError> {
    if raw_rs.len() < 2 || !raw_rs.len().is_multiple_of(2) || raw_rs.len() > 256 {
        return Err(PdfError::InvalidPdf(format!(
            "invalid IEEE P1363 ECDSA signature length {} (expected even length 2..=256, e.g. 64 for P-256 or 96 for P-384)",
            raw_rs.len()
        )));
    }
    let half = raw_rs.len() / 2;
    let r_der = encode_der_uint(&raw_rs[..half]);
    let s_der = encode_der_uint(&raw_rs[half..]);
    let content_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(4 + content_len);
    out.push(0x30); // SEQUENCE
    push_der_length(&mut out, content_len);
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    Ok(out)
}

fn encode_der_uint(be_bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len().saturating_sub(1));
    let trimmed = &be_bytes[first_nonzero..];
    let needs_pad = trimmed.first().is_some_and(|&b| b >= 0x80);
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(4 + len);
    out.push(0x02); // INTEGER
    push_der_length(&mut out, len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn push_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

#[cfg(feature = "pades")]
#[derive(Debug, Deserialize)]
struct VisibleSignatureJson {
    page_number: u32,
    rect: [f64; 4],
    title: Option<String>,
    #[serde(default)]
    lines: Vec<String>,
}

#[cfg(feature = "pades")]
#[derive(Debug, Deserialize)]
struct PadesSignOptionsJson {
    digest_algorithm: Option<String>,
    signature_algorithm: Option<String>,
    field_name: Option<String>,
    signer_name: Option<String>,
    reason: Option<String>,
    location: Option<String>,
    signing_time_unix_seconds: Option<u64>,
    doc_mdp_permission: Option<u8>,
    reserved_contents_bytes: Option<usize>,
    include_algorithm_protection: Option<bool>,
    include_ess_issuer_serial: Option<bool>,
    visible_signature: Option<VisibleSignatureJson>,
}

#[cfg(feature = "pades")]
#[derive(Debug, Deserialize)]
struct DocTimestampOptionsJson {
    field_name: Option<String>,
    reserved_contents_bytes: Option<usize>,
}

#[cfg(feature = "pades")]
#[derive(Debug, Deserialize)]
struct VriEntryJson {
    signature_sha1_hex: String,
    #[serde(default)]
    certs_base64: Vec<String>,
    #[serde(default)]
    crls_base64: Vec<String>,
    #[serde(default)]
    ocsps_base64: Vec<String>,
}

/// Verify PDF / PAdES signatures (integrity, ByteRange, CMS/CAdES, RFC 3161, Shadow Attack) as JSON.
#[cfg(feature = "pades")]
pub fn verify_pdf_signatures_json(bytes: &[u8]) -> Result<String, PdfError> {
    let report = verify_pdf_signatures(bytes, SignatureValidation::default())?;
    serialize_json(&report)
}

/// Verify PDF / PAdES signatures and certificate paths using offline DER trust material as JSON.
#[cfg(feature = "pades")]
pub fn verify_pdf_signatures_with_trust_json(
    bytes: &[u8],
    trust_anchors: Vec<Vec<u8>>,
    intermediates: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsp_responses: Vec<Vec<u8>>,
    verification_time_unix_seconds: u64,
    require_revocation: bool,
) -> Result<String, PdfError> {
    let options = CertificateValidationOptions {
        verification_time_unix_seconds,
        trust_anchors,
        intermediates,
        crls,
        ocsp_responses,
        require_revocation,
    };
    let validator = CertificateValidator::new(&options)?;
    let policy = SignatureValidation {
        signer: Some(&validator),
        tsa: None,
    };
    let report = verify_pdf_signatures(bytes, policy)?;
    serialize_json(&report)
}

/// Parse a digest algorithm name (`sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`).
#[cfg(feature = "pades")]
pub fn parse_digest_algorithm(raw: &str) -> Result<DigestAlgorithm, PdfError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sha256" | "sha-256" => Ok(DigestAlgorithm::Sha256),
        "sha384" | "sha-384" => Ok(DigestAlgorithm::Sha384),
        "sha512" | "sha-512" => Ok(DigestAlgorithm::Sha512),
        "sha3-256" | "sha3_256" => Ok(DigestAlgorithm::Sha3_256),
        "sha3-384" | "sha3_384" => Ok(DigestAlgorithm::Sha3_384),
        "sha3-512" | "sha3_512" => Ok(DigestAlgorithm::Sha3_512),
        other => Err(PdfError::InvalidPdf(format!(
            "unsupported digest algorithm `{other}`"
        ))),
    }
}

/// Parse a CMS signature algorithm name (`ecdsa-sha256`, `rsa-pkcs1v15-sha256`, `ml-dsa-65`, etc.).
#[cfg(feature = "pades")]
pub fn parse_signature_algorithm(raw: &str) -> Result<SignatureAlgorithm, PdfError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rsa-pkcs1v15-sha256" | "rs256" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "rsa-pkcs1v15-sha384" | "rs384" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "rsa-pkcs1v15-sha512" | "rs512" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "ecdsa-sha256" | "es256" => Ok(SignatureAlgorithm::EcdsaSha256),
        "ecdsa-sha384" | "es384" => Ok(SignatureAlgorithm::EcdsaSha384),
        "ecdsa-sha512" | "es512" => Ok(SignatureAlgorithm::EcdsaSha512),
        "ml-dsa-44" | "mldsa44" => Ok(SignatureAlgorithm::MlDsa44),
        "ml-dsa-65" | "mldsa65" => Ok(SignatureAlgorithm::MlDsa65),
        "ml-dsa-87" | "mldsa87" => Ok(SignatureAlgorithm::MlDsa87),
        other => Err(PdfError::InvalidPdf(format!(
            "unsupported signature algorithm `{other}`"
        ))),
    }
}

/// Prepare a two-phase PAdES-B-B / PAdES-B-T signature from JSON options (ideal for WebCrypto/KMS).
#[cfg(feature = "pades")]
pub fn prepare_pades_signature_from_json(
    pdf_bytes: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options_json: Option<&str>,
) -> Result<PreparedPadesSignature, PdfError> {
    let parsed: PadesSignOptionsJson = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw, "PAdES sign options")?,
        None => PadesSignOptionsJson {
            digest_algorithm: None,
            signature_algorithm: None,
            field_name: None,
            signer_name: None,
            reason: None,
            location: None,
            signing_time_unix_seconds: None,
            doc_mdp_permission: None,
            reserved_contents_bytes: None,
            include_algorithm_protection: None,
            include_ess_issuer_serial: None,
            visible_signature: None,
        },
    };

    let digest_alg = match parsed.digest_algorithm.as_deref() {
        Some(raw) => parse_digest_algorithm(raw)?,
        None => DigestAlgorithm::Sha256,
    };
    let sig_alg = match parsed.signature_algorithm.as_deref() {
        Some(raw) => parse_signature_algorithm(raw)?,
        None => SignatureAlgorithm::EcdsaSha256,
    };

    let mut cms_opts = CmsSignOptions::new(digest_alg, sig_alg);
    if let Some(v) = parsed.include_algorithm_protection {
        cms_opts.include_algorithm_protection = v;
    }
    if let Some(v) = parsed.include_ess_issuer_serial {
        cms_opts.include_ess_issuer_serial = v;
    }

    let mut pades_opts = PadesSignOptions::new(cms_opts);
    pades_opts.field_name = parsed.field_name;
    pades_opts.signer_name = parsed.signer_name;
    pades_opts.reason = parsed.reason;
    pades_opts.location = parsed.location;
    pades_opts.signing_time_unix_seconds = parsed.signing_time_unix_seconds;
    pades_opts.doc_mdp_permission = parsed.doc_mdp_permission;
    if let Some(cap) = parsed.reserved_contents_bytes {
        pades_opts.reserved_contents_bytes = cap;
    }
    if let Some(vis) = parsed.visible_signature {
        let mut v = PdfVisibleSignature::new(vis.page_number, vis.rect);
        v.title = vis.title;
        v.lines = vis.lines;
        pades_opts.visible_signature = Some(v);
    }

    prepare_pades_signature(pdf_bytes, signer_cert_der, chain_certs_der, &pades_opts)
}

/// Append a `/DSS` (Document Security Store) incremental update from DER arrays and optional VRI JSON.
#[cfg(feature = "pades")]
pub fn append_pdf_dss_from_parts(
    pdf_bytes: &[u8],
    certs: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsps: Vec<Vec<u8>>,
    vri_json: Option<&str>,
) -> Result<Vec<u8>, PdfError> {
    let mut vri_entries = Vec::new();
    if let Some(raw) = vri_json.filter(|s| !s.trim().is_empty()) {
        let entries: Vec<VriEntryJson> = parse_json(raw, "DSS VRI entries")?;
        for entry in entries {
            vri_entries.push(PdfVriEntry {
                signature_sha1_hex: entry.signature_sha1_hex,
                certs: decode_b64_vec(&entry.certs_base64, "VRI cert")?,
                crls: decode_b64_vec(&entry.crls_base64, "VRI CRL")?,
                ocsps: decode_b64_vec(&entry.ocsps_base64, "VRI OCSP")?,
            });
        }
    }
    let dss = PdfDssData {
        certs,
        crls,
        ocsps,
        vri_entries,
    };
    append_pdf_dss(pdf_bytes, &dss)
}

/// Prepare a two-phase `ETSI.RFC3161` Document TimeStamp (`PAdES-B-LTA`) from optional JSON options.
#[cfg(feature = "pades")]
pub fn prepare_pdf_doc_timestamp_from_json(
    pdf_bytes: &[u8],
    options_json: Option<&str>,
) -> Result<PreparedPdfDocTimestamp, PdfError> {
    let mut opts = PdfDocTimestampOptions::default();
    if let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) {
        let parsed: DocTimestampOptionsJson = parse_json(raw, "DocTimeStamp options")?;
        opts.field_name = parsed.field_name;
        if let Some(cap) = parsed.reserved_contents_bytes {
            opts.reserved_contents_bytes = cap;
        }
    }
    prepare_pdf_doc_timestamp(pdf_bytes, &opts)
}

#[cfg(feature = "pades")]
fn decode_b64_vec(items: &[String], label: &str) -> Result<Vec<Vec<u8>>, PdfError> {
    items
        .iter()
        .map(|s| {
            decode_standard_base64(s)
                .ok_or_else(|| PdfError::InvalidPdf(format!("invalid base64 in {label}")))
        })
        .collect()
}

fn parse_json<T: for<'de> Deserialize<'de>>(raw: &str, label: &str) -> Result<T, PdfError> {
    serde_json::from_str(raw)
        .map_err(|err| PdfError::InvalidPdf(format!("invalid {label} JSON: {err}")))
}

fn serialize_json<T: Serialize>(value: &T) -> Result<String, PdfError> {
    serde_json::to_string(value)
        .map_err(|err| PdfError::InvalidPdf(format!("failed to serialize JSON: {err}")))
}
