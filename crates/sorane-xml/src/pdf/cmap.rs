// SPDX-License-Identifier: MIT OR Apache-2.0

//! Predefined CJK CID-to-Unicode mapping (`Adobe-Japan1-UCS2`) and PDF font text decoding.
//!
//! Per ISO 32000-1 §9.10.2, when a Type0 composite font omits `/ToUnicode` and uses
//! `/Encoding /Identity-H` or `/Identity-V`, character codes in page content streams are
//! 2-byte big-endian CIDs belonging to the descendant CIDFont's `/CIDSystemInfo` collection.
//! Official Japanese Kanpo (官報) PDFs emitted by Acrobat Distiller rely heavily on
//! `Adobe-Japan1-6` CID-keyed CFF fonts without `/ToUnicode` streams.

use lopdf::{Dictionary, Document, Encoding, Object};

const AJ1_UCS2_BIN: &[u8] = include_bytes!("../../assets/cmap/adobe_japan1_ucs2.bin");
const AJ1_HEADER_LEN: usize = 16;
const AJ1_OVERFLOW_SENTINEL: u16 = 0xD800;

/// Result of decoding a single Adobe-Japan1 CID to Unicode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CidDecode<'a> {
    /// Single BMP Unicode scalar value.
    Char(char),
    /// Non-BMP scalar or multi-scalar sequence (e.g. IVS or ligature).
    Str(&'a str),
}

/// Look up an Adobe-Japan1 (up to Supplement 7, CID 0..=23059) character identifier in the
/// embedded `Adobe-Japan1-UCS2` table.
///
/// Runs in O(1) for single BMP code points and O(log N) for non-BMP / IVS / ligature entries
/// with zero heap allocation and zero external dependencies.
pub(crate) fn lookup_adobe_japan1(cid: u16) -> Option<CidDecode<'static>> {
    if AJ1_UCS2_BIN.len() < AJ1_HEADER_LEN || &AJ1_UCS2_BIN[0..4] != b"AJ1U" {
        return None;
    }
    let table_len = u16::from_le_bytes([AJ1_UCS2_BIN[4], AJ1_UCS2_BIN[5]]) as usize;
    let overflow_count = u16::from_le_bytes([AJ1_UCS2_BIN[6], AJ1_UCS2_BIN[7]]) as usize;
    let pool_len = u32::from_le_bytes([
        AJ1_UCS2_BIN[8],
        AJ1_UCS2_BIN[9],
        AJ1_UCS2_BIN[10],
        AJ1_UCS2_BIN[11],
    ]) as usize;

    let idx = usize::from(cid);
    if idx >= table_len {
        return None;
    }

    let bmp_start = AJ1_HEADER_LEN;
    let ocids_start = bmp_start + table_len * 2;
    let ooffs_start = ocids_start + overflow_count * 2;
    let pool_start = ooffs_start + (overflow_count + 1) * 2;
    if pool_start + pool_len > AJ1_UCS2_BIN.len() {
        return None;
    }

    let pos = bmp_start + idx * 2;
    let val = u16::from_le_bytes([AJ1_UCS2_BIN[pos], AJ1_UCS2_BIN[pos + 1]]);
    if val == 0 {
        return None;
    }
    if val != AJ1_OVERFLOW_SENTINEL {
        return char::from_u32(u32::from(val)).map(CidDecode::Char);
    }

    // Binary search sorted `overflow_cids`
    let mut lo = 0usize;
    let mut hi = overflow_count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let mpos = ocids_start + mid * 2;
        let mcid = u16::from_le_bytes([AJ1_UCS2_BIN[mpos], AJ1_UCS2_BIN[mpos + 1]]);
        match mcid.cmp(&cid) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let o0_pos = ooffs_start + mid * 2;
                let o1_pos = o0_pos + 2;
                let start =
                    u16::from_le_bytes([AJ1_UCS2_BIN[o0_pos], AJ1_UCS2_BIN[o0_pos + 1]]) as usize;
                let end =
                    u16::from_le_bytes([AJ1_UCS2_BIN[o1_pos], AJ1_UCS2_BIN[o1_pos + 1]]) as usize;
                if start <= end && end <= pool_len {
                    let slice = &AJ1_UCS2_BIN[pool_start + start..pool_start + end];
                    return std::str::from_utf8(slice).ok().map(CidDecode::Str);
                }
                return None;
            }
        }
    }
    None
}

/// Strategy used to convert raw PDF string operand bytes for a specific font into Unicode text.
pub(crate) enum DecodeStrategy<'a> {
    /// Explicit `/ToUnicode` CMap parsed by `lopdf`.
    ToUnicode(Encoding<'a>),
    /// 2-byte big-endian `Adobe-Japan1` CIDs (`Identity-H` / `Identity-V` without `/ToUnicode`).
    AdobeJapan1Cid,
    /// Predefined UTF-16BE / UCS-2 CMap encoding (e.g. `UniJIS-UCS2-H`, `UniJIS-UTF16-H`).
    Utf16Be,
    /// Predefined UTF-32BE CMap encoding (e.g. `UniJIS2004-UTF32-H`).
    Utf32Be,
    /// Composite Identity CID font without `/ToUnicode` and without a known standard collection
    /// (e.g. proprietary decorative borders such as `Adobe-Npb1` / `MFHSLine-W3`). Skipped rather
    /// than misdecoded through 1-byte Adobe `StandardEncoding`.
    UnmappedCid,
    /// Simple single-byte font encoding resolved via `lopdf`.
    Simple(Encoding<'a>),
}

/// Font-level text decoder honoring ISO 32000-1 §9.10.2 precedence.
pub(crate) struct FontTextDecoder<'a> {
    pub(crate) is_vertical: bool,
    is_dfhs_kanpo: bool,
    strategy: DecodeStrategy<'a>,
}

impl<'a> FontTextDecoder<'a> {
    /// Resolve a font dictionary into a bounded [`FontTextDecoder`].
    pub(crate) fn from_font_dict(
        doc: &'a Document,
        dict: &'a Dictionary,
        max_cmap_bytes: usize,
    ) -> Self {
        let base_font = dict
            .get_deref(b"BaseFont", doc)
            .and_then(Object::as_name)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_default();
        let base_lower = base_font.to_ascii_lowercase();
        let enc_name = dict
            .get_deref(b"Encoding", doc)
            .and_then(Object::as_name)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_default();
        let is_type0 = dict
            .get_deref(b"Subtype", doc)
            .and_then(Object::as_name)
            .is_ok_and(|s| s == b"Type0");
        let is_vertical = enc_name.ends_with("-V")
            || base_lower.ends_with("-v")
            || base_lower.ends_with("-identity-v");
        // DynaFont Kanpo Pro6N fonts map vertical-tate-chu-yoko digits 0..9 to PUA U+E88A..U+E893.
        let is_dfhs_kanpo = base_lower.contains("dfhs");

        // 1. Explicit `/ToUnicode` CMap has highest priority (ISO 32000-1 §9.10.2).
        if dict.has(b"ToUnicode")
            && let Ok(enc) = dict.get_font_encoding_with_limit(doc, max_cmap_bytes)
        {
            return Self {
                is_vertical,
                is_dfhs_kanpo,
                strategy: DecodeStrategy::ToUnicode(enc),
            };
        }

        // 2. Type0 composite fonts without `/ToUnicode`: resolve predefined Unicode CMaps or
        //    known Adobe CID character collections rather than letting `lopdf` fall back to
        //    1-byte `StandardEncoding`.
        if is_type0 {
            if is_utf32_cmap(&enc_name) {
                return Self {
                    is_vertical,
                    is_dfhs_kanpo,
                    strategy: DecodeStrategy::Utf32Be,
                };
            }
            if is_utf16_cmap(&enc_name) {
                return Self {
                    is_vertical,
                    is_dfhs_kanpo,
                    strategy: DecodeStrategy::Utf16Be,
                };
            }
            if enc_name == "Identity-H" || enc_name == "Identity-V" {
                let strategy = match descendant_cid_collection(doc, dict) {
                    Some((reg, ord))
                        if reg.eq_ignore_ascii_case("Adobe")
                            && ord.eq_ignore_ascii_case("Japan1") =>
                    {
                        DecodeStrategy::AdobeJapan1Cid
                    }
                    _ => DecodeStrategy::UnmappedCid,
                };
                return Self {
                    is_vertical,
                    is_dfhs_kanpo,
                    strategy,
                };
            }
        }

        // 3. Simple fonts and other named encodings via `lopdf`.
        if let Ok(enc) = dict.get_font_encoding_with_limit(doc, max_cmap_bytes) {
            return Self {
                is_vertical,
                is_dfhs_kanpo,
                strategy: DecodeStrategy::Simple(enc),
            };
        }

        Self {
            is_vertical,
            is_dfhs_kanpo,
            strategy: DecodeStrategy::UnmappedCid,
        }
    }

    /// Decode a PDF string operand into `out`, returning whether any non-empty characters were appended.
    pub(crate) fn decode_into(&self, bytes: &[u8], out: &mut String) -> bool {
        let before = out.len();
        match &self.strategy {
            DecodeStrategy::ToUnicode(enc) => {
                if let Ok(decoded) = Document::decode_text(enc, bytes) {
                    append_cleaned(out, &decoded, self.is_dfhs_kanpo);
                }
            }
            DecodeStrategy::AdobeJapan1Cid => {
                for &pair in bytes.as_chunks::<2>().0 {
                    let cid = u16::from_be_bytes(pair);
                    match lookup_adobe_japan1(cid) {
                        Some(CidDecode::Char(ch)) => push_cleaned_char(out, ch, false),
                        Some(CidDecode::Str(s)) => append_cleaned(out, s, false),
                        None => {}
                    }
                }
            }
            DecodeStrategy::Utf16Be => {
                let slice = bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes);
                let units: Vec<u16> = slice
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&p| u16::from_be_bytes(p))
                    .collect();
                for ch in char::decode_utf16(units).flatten() {
                    push_cleaned_char(out, ch, self.is_dfhs_kanpo);
                }
            }
            DecodeStrategy::Utf32Be => {
                for &quad in bytes.as_chunks::<4>().0 {
                    let cp = u32::from_be_bytes(quad);
                    if let Some(ch) = char::from_u32(cp) {
                        push_cleaned_char(out, ch, self.is_dfhs_kanpo);
                    }
                }
            }
            DecodeStrategy::UnmappedCid => {}
            DecodeStrategy::Simple(enc) => {
                if let Ok(decoded) = Document::decode_text(enc, bytes) {
                    append_cleaned(out, &decoded, false);
                }
            }
        }
        out.len() > before
    }

    /// Decode bytes to a newly allocated `String` (convenience helper for SVG fallback rendering).
    pub(crate) fn decode_to_string(&self, bytes: &[u8]) -> String {
        let mut s = String::new();
        self.decode_into(bytes, &mut s);
        s
    }
}

fn is_utf16_cmap(enc_name: &str) -> bool {
    enc_name.contains("-UCS2-") || enc_name.contains("-UTF16-")
}

fn is_utf32_cmap(enc_name: &str) -> bool {
    enc_name.contains("-UTF32-")
}

fn descendant_cid_collection(doc: &Document, font_dict: &Dictionary) -> Option<(String, String)> {
    let Object::Array(desc_arr) = font_dict.get_deref(b"DescendantFonts", doc).ok()? else {
        return None;
    };
    let first = desc_arr.first()?;
    let desc_dict = match first {
        Object::Reference(id) => doc.get_dictionary(*id).ok()?,
        Object::Dictionary(d) => d,
        _ => return None,
    };
    let csi = desc_dict
        .get_deref(b"CIDSystemInfo", doc)
        .and_then(Object::as_dict)
        .ok()?;
    let reg = csi
        .get_deref(b"Registry", doc)
        .ok()
        .and_then(|o| lopdf::decode_text_string(o).ok())?;
    let ord = csi
        .get_deref(b"Ordering", doc)
        .ok()
        .and_then(|o| lopdf::decode_text_string(o).ok())?;
    Some((reg, ord))
}

fn append_cleaned(out: &mut String, text: &str, normalize_dfhs_pua_digits: bool) {
    for ch in text.chars() {
        push_cleaned_char(out, ch, normalize_dfhs_pua_digits);
    }
}

fn push_cleaned_char(out: &mut String, ch: char, normalize_dfhs_pua_digits: bool) {
    if normalize_dfhs_pua_digits && ('\u{E88A}'..='\u{E893}').contains(&ch) {
        let digit = (ch as u32 - 0xE88A) as u8;
        out.push(char::from(b'0' + digit));
        return;
    }
    if ch == '\0' || ch == '\u{FFFD}' {
        return;
    }
    if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
        return;
    }
    out.push(ch);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adobe_japan1_lookup_decodes_kanpo_cids_and_overflow_entries() {
        // Basic Kanpo BMP CIDs
        assert_eq!(lookup_adobe_japan1(659), Some(CidDecode::Char('〇')));
        assert_eq!(lookup_adobe_japan1(674), Some(CidDecode::Char('（')));
        assert_eq!(lookup_adobe_japan1(675), Some(CidDecode::Char('）')));
        assert_eq!(lookup_adobe_japan1(3395), Some(CidDecode::Char('発')));
        assert_eq!(lookup_adobe_japan1(2022), Some(CidDecode::Char('行')));
        // Vertical punctuation maps directly to searchable standard Unicode
        assert_eq!(lookup_adobe_japan1(7887), Some(CidDecode::Char('、')));
        assert_eq!(lookup_adobe_japan1(7888), Some(CidDecode::Char('。')));
        assert_eq!(lookup_adobe_japan1(7900), Some(CidDecode::Char('）')));
        // Overflow multi-scalar / IVS / ligatures / Reiwa
        assert_eq!(
            lookup_adobe_japan1(1133),
            Some(CidDecode::Str("逢\u{E0100}"))
        );
        assert_eq!(lookup_adobe_japan1(8321), Some(CidDecode::Str("有限会社")));
        assert_eq!(lookup_adobe_japan1(23059), Some(CidDecode::Char('㋿')));
        // CID 0 (.notdef) and out-of-range return None
        assert_eq!(lookup_adobe_japan1(0), None);
        assert_eq!(lookup_adobe_japan1(30000), None);
    }
}
