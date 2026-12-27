// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust Content Disarm and Reconstruction (CDR) for untrusted PDF documents.
//!
//! Strips active PDF attack vectors (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`,
//! `/RichMedia`, `/XFA`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, and in `Strict`
//! profile external `/URI` actions and `/EmbeddedFiles`), re-serializes the PDF via `lopdf`,
//! and emits a cryptographically bound [`DisarmReport`] with before/after SHA-256 hashes.

use lopdf::{Document, LoadOptions, Object, ObjectId};

use super::{
    DisarmAction, DisarmActionKind, DisarmOptions, DisarmProfile, DisarmReport, sha256_hex,
};
use crate::{
    error::GovXmlError,
    security_audit::{audit_pdf_security, is_pdf_bytes},
};

const MAX_PDF_DISARM_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDF_OBJECTS: usize = 65_536;

/// Output of [`disarm_pdf`] containing sanitized PDF bytes and the cryptographic CDR manifest.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedPdf {
    /// Reconstructed, disarmed PDF bytes.
    pub bytes: Vec<u8>,
    /// Cryptographic CDR manifest summarizing before/after digests and all stripped items.
    pub report: DisarmReport,
}

/// Disarm active content in a PDF document according to `options` and rebuild clean PDF bytes.
pub fn disarm_pdf(bytes: &[u8], options: &DisarmOptions) -> Result<DisarmedPdf, GovXmlError> {
    if bytes.len() > MAX_PDF_DISARM_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds CDR limit ({MAX_PDF_DISARM_BYTES} bytes)",
            bytes.len()
        )));
    }
    if !is_pdf_bytes(bytes) {
        return Err(GovXmlError::InvalidDefinition(
            "input does not carry a valid %PDF- header".into(),
        ));
    }

    let input_sha256 = sha256_hex(bytes);
    let input_audit = audit_pdf_security(bytes);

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
    let mut doc = load(true)
        .or_else(|_| load(false))
        .map_err(|e| GovXmlError::InvalidDefinition(format!("failed to parse PDF for CDR: {e}")))?;

    if doc.is_encrypted() {
        return Err(GovXmlError::Unsupported(
            "password-encrypted PDF cannot be disarmed without decrypting first".into(),
        ));
    }

    let strict = options.profile == DisarmProfile::Strict;
    let mut actions: Vec<DisarmAction> = Vec::new();
    let mut stripped_count: usize = 0;
    let mut signature_present = false;

    let obj_ids: Vec<ObjectId> = doc.objects.keys().copied().take(MAX_PDF_OBJECTS).collect();
    for id in obj_ids {
        let Some(obj) = doc.objects.get_mut(&id) else {
            continue;
        };
        let loc = format!("obj {} {} R", id.0, id.1);
        disarm_object_mut(
            obj,
            &loc,
            strict,
            0,
            &mut actions,
            &mut stripped_count,
            &mut signature_present,
        );
    }

    // Re-serialize cleanly (this also collapses any Shadow Attack incremental updates)
    let mut out_bytes = Vec::with_capacity(bytes.len());
    doc.save_to(&mut out_bytes)
        .map_err(|e| GovXmlError::InvalidDefinition(format!("failed to save disarmed PDF: {e}")))?;

    let output_sha256 = sha256_hex(&out_bytes);
    let output_audit = audit_pdf_security(&out_bytes);
    let rewritten_count = usize::from(output_sha256 != input_sha256);
    if rewritten_count > 0 && stripped_count == 0 {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Normalized,
            rule_id: "CDR-PDF-REBUILD".into(),
            location: None,
            detail: "Rebuilt PDF structure and cross-reference table cleanly".into(),
        });
    }

    let report = DisarmReport {
        profile: options.profile,
        engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        input_bytes: bytes.len(),
        output_bytes: out_bytes.len(),
        input_sha256,
        output_sha256: output_sha256.clone(),
        input_audit,
        output_safe: output_audit.safe,
        signature_present,
        signature_invalidated: signature_present && rewritten_count > 0,
        actions,
        stripped_count,
        rewritten_count,
        blocked_entries: Vec::new(),
    };

    Ok(DisarmedPdf {
        bytes: out_bytes,
        report,
    })
}

fn disarm_object_mut(
    obj: &mut Object,
    loc: &str,
    strict: bool,
    depth: usize,
    actions: &mut Vec<DisarmAction>,
    stripped_count: &mut usize,
    signature_present: &mut bool,
) {
    if depth > 16 {
        return;
    }
    let dict = match obj {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &mut s.dict,
        Object::Array(arr) => {
            for item in arr.iter_mut().take(256) {
                disarm_object_mut(
                    item,
                    loc,
                    strict,
                    depth + 1,
                    actions,
                    stripped_count,
                    signature_present,
                );
            }
            return;
        }
        _ => return,
    };

    if dict.has(b"ByteRange")
        || dict
            .get(b"FT")
            .and_then(Object::as_name)
            .is_ok_and(|n| n == b"Sig")
    {
        *signature_present = true;
    }

    // Always strip active / script / form-attack dictionary entries
    let active_keys: &[(&[u8], &str, &str)] = &[
        (b"JavaScript", "CDR-PDF-JS", "Stripped /JavaScript entry"),
        (b"JS", "CDR-PDF-JS", "Stripped /JS script entry"),
        (
            b"OpenAction",
            "CDR-PDF-ACTION",
            "Stripped /OpenAction auto-trigger",
        ),
        (
            b"AA",
            "CDR-PDF-ACTION",
            "Stripped /AA additional actions dictionary",
        ),
        (b"Launch", "CDR-PDF-ACTION", "Stripped /Launch action"),
        (
            b"RichMedia",
            "CDR-PDF-MEDIA",
            "Stripped /RichMedia embedded media",
        ),
        (b"XFA", "CDR-PDF-XFA", "Stripped dynamic /XFA XML form"),
        (
            b"SubmitForm",
            "CDR-PDF-ACTION",
            "Stripped /SubmitForm action",
        ),
        (
            b"ImportData",
            "CDR-PDF-ACTION",
            "Stripped /ImportData action",
        ),
    ];
    for &(key, rule_id, detail) in active_keys {
        if dict.remove(key).is_some() {
            *stripped_count += 1;
            actions.push(DisarmAction {
                kind: DisarmActionKind::Stripped,
                rule_id: rule_id.into(),
                location: Some(loc.to_owned()),
                detail: detail.into(),
            });
        }
    }

    // Strip dangerous action dictionaries by /S subtype (JavaScript, Launch, GoToR, GoToE, etc.)
    let dangerous_subtype = dict
        .get(b"S")
        .and_then(Object::as_name)
        .ok()
        .filter(|&name| {
            matches!(
                name,
                b"JavaScript"
                    | b"Launch"
                    | b"SubmitForm"
                    | b"ImportData"
                    | b"GoToR"
                    | b"GoToE"
                    | b"Rendition"
            ) || (strict && name == b"URI")
        })
        .map(|n| String::from_utf8_lossy(n).into_owned());

    if let Some(subtype) = dangerous_subtype {
        dict.remove(b"S");
        dict.remove(b"F");
        dict.remove(b"D");
        dict.remove(b"URI");
        dict.remove(b"Win");
        dict.remove(b"Mac");
        dict.remove(b"Unix");
        *stripped_count += 1;
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: if subtype == "JavaScript" {
                "CDR-PDF-JS".into()
            } else if subtype == "URI" {
                "CDR-PDF-URI".into()
            } else {
                "CDR-PDF-ACTION".into()
            },
            location: Some(loc.to_owned()),
            detail: format!("Neutralized /{subtype} action dictionary"),
        });
    }

    // Neutralize javascript: / file: URIs in all profiles; all external URIs in Strict
    let strip_uri = dict
        .get(b"URI")
        .and_then(Object::as_str)
        .ok()
        .is_some_and(|raw| {
            let lower = String::from_utf8_lossy(raw).trim().to_ascii_lowercase();
            strict
                || lower.starts_with("javascript:")
                || lower.starts_with("file:")
                || lower.starts_with("\\\\")
        });
    if strip_uri && dict.remove(b"URI").is_some() {
        *stripped_count += 1;
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: "CDR-PDF-URI".into(),
            location: Some(loc.to_owned()),
            detail: "Stripped external or unsafe /URI action".into(),
        });
    }

    // In Strict profile, strip embedded file references as well
    if strict {
        for &(key, detail) in &[
            (b"EmbeddedFiles".as_slice(), "Stripped /EmbeddedFiles tree"),
            (b"EF".as_slice(), "Stripped /EF embedded file stream link"),
        ] {
            if dict.remove(key).is_some() {
                *stripped_count += 1;
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-PDF-EMBEDDED".into(),
                    location: Some(loc.to_owned()),
                    detail: detail.into(),
                });
            }
        }
    }

    // Recurse into any nested inline dictionaries/arrays
    for (_, val) in dict.iter_mut() {
        disarm_object_mut(
            val,
            loc,
            strict,
            depth + 1,
            actions,
            stripped_count,
            signature_present,
        );
    }
}
