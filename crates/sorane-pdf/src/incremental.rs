// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared ISO 32000-1 incremental update reader/writer used by both PDF/A-3 attachment
//! embedding (`embed.rs`) and PAdES signing (`pades_sign.rs`).

use std::io::Write as _;

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId, StringFormat};

use crate::{audit::is_pdf_bytes, error::PdfError};

pub(crate) const MAX_UPDATE_INPUT_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_UPDATE_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Strictly parse an unencrypted PDF and return `(doc, prev_startxref_offset)`.
pub(crate) fn load_updatable_pdf(pdf_bytes: &[u8]) -> Result<(Document, usize), PdfError> {
    if pdf_bytes.len() > MAX_UPDATE_INPUT_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds update limit ({MAX_UPDATE_INPUT_BYTES} bytes)",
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
            max_decompressed_size: Some(MAX_UPDATE_STREAM_BYTES),
            ..LoadOptions::default()
        },
    )
    .map_err(|err| {
        PdfError::InvalidPdf(format!("failed to parse PDF strictly for update: {err}"))
    })?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PdfError::Unsupported(
            "encrypted PDFs are not supported for incremental updates".into(),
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

/// Append a standard incremental update revision containing `objects` to `original_pdf`.
pub(crate) fn append_plain_incremental_update(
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

pub(crate) fn write_incremental_xref_and_trailer(
    out: &mut Vec<u8>,
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    entries: &mut [(u32, u16, usize)],
) -> Result<(), PdfError> {
    entries.sort_by_key(|&(num, _, _)| num);
    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");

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

pub(crate) fn write_indirect_object(out: &mut Vec<u8>, id: ObjectId, obj: &Object) {
    let _ = writeln!(out, "{} {} obj", id.0, id.1);
    write_pdf_object(out, obj);
    out.extend_from_slice(b"\nendobj\n");
}

pub(crate) fn write_pdf_object(out: &mut Vec<u8>, obj: &Object) {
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
                for &b in bytes {
                    let _ = write!(out, "{b:02x}");
                }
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

pub(crate) fn write_pdf_dict(out: &mut Vec<u8>, dict: &Dictionary) {
    out.extend_from_slice(b"<<");
    for (k, v) in dict.iter() {
        out.push(b' ');
        write_pdf_object(out, &Object::Name(k.clone()));
        out.push(b' ');
        write_pdf_object(out, v);
    }
    out.extend_from_slice(b" >>");
}

#[cfg(feature = "pades")]
pub(crate) fn pdf_escape_literal(s: &str) -> String {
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

pub(crate) fn format_pdf_date_utc(unix_secs: u64) -> String {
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
