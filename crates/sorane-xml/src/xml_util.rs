// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded XML decoding, DTD-safe parsing, stylesheet discovery, and XMLDSig metadata inspection.

use std::{borrow::Cow, collections::BTreeMap};

use encoding_rs::{EUC_JP, ISO_2022_JP, SHIFT_JIS, UTF_16BE, UTF_16LE};
use roxmltree::{Document, Node, ParsingOptions};

use crate::{
    error::GovXmlError,
    ir::{FieldEntry, SignatureReference, SignatureSummary, TableSection},
};

/// Default maximum XML payload size accepted by inspection and rendering (16 MiB).
pub const DEFAULT_MAX_XML_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum XML node count passed to `roxmltree`.
pub const DEFAULT_MAX_XML_NODES: u32 = 65_536;
/// Default maximum XML element nesting depth enforced after parsing.
pub const DEFAULT_MAX_XML_DEPTH: usize = 128;
/// Default maximum flattened leaf fields collected into a [`crate::GovDocument`].
pub const DEFAULT_MAX_FIELDS: usize = 500;

pub(crate) const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NS_PREFIX: &str = "http://uri.etsi.org/01903/";

#[derive(Clone, Copy)]
enum Utf16Endian {
    Le,
    Be,
}

pub(crate) fn is_utf32_bom(data: &[u8]) -> bool {
    data.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || data.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
}

pub(crate) fn has_utf7_prefix(data: &[u8]) -> bool {
    data.starts_with(b"+/v8")
        || data.starts_with(b"+/v9")
        || data.starts_with(b"+/v+")
        || data.starts_with(b"+/v/")
        || data.get(..data.len().min(64)).is_some_and(|head| {
            let trimmed = head.trim_ascii_start();
            trimmed.starts_with(b"+ADw")
                || trimmed.starts_with(b"+ADx")
                || trimmed.starts_with(b"+ADy")
                || trimmed.starts_with(b"+ADz")
        })
}

fn detect_utf16(data: &[u8]) -> Option<(Utf16Endian, &[u8])> {
    if is_utf32_bom(data) {
        return None;
    }
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        return Some((Utf16Endian::Le, rest));
    }
    if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
        return Some((Utf16Endian::Be, rest));
    }
    if data.len() >= 4 {
        if data[0] == b'<'
            && data[1] == 0
            && (data[2].is_ascii_alphabetic() || matches!(data[2], b'?' | b'!'))
            && data[3] == 0
        {
            return Some((Utf16Endian::Le, data));
        }
        if data[0] == 0
            && data[1] == b'<'
            && data[2] == 0
            && (data[3].is_ascii_alphabetic() || matches!(data[3], b'?' | b'!'))
        {
            return Some((Utf16Endian::Be, data));
        }
    }
    None
}

fn has_iso_2022_jp_escape(data: &[u8]) -> bool {
    data.windows(3)
        .any(|w| matches!(w, b"\x1b$B" | b"\x1b(B" | b"\x1b$@" | b"\x1b$("))
}

fn decode_utf8_prefix(bytes: &[u8]) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s),
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]).ok(),
        Err(_) => None,
    }
}

fn decode_with_declared_encoding(data: &[u8], declared: &str, prefix_safe: bool) -> Option<String> {
    let lower = declared.to_ascii_lowercase();
    match lower.as_str() {
        "utf-8" | "utf8" => {
            if prefix_safe {
                decode_utf8_prefix(data).map(str::to_owned)
            } else {
                std::str::from_utf8(data).ok().map(str::to_owned)
            }
        }
        "shift_jis" | "shift-jis" | "sjis" | "cp932" | "ms932" | "windows-31j" | "x-sjis"
        | "csshiftjis" => Some(SHIFT_JIS.decode(data).0.into_owned()),
        "euc-jp" | "euc_jp" | "xeucjp" | "x-euc-jp" => Some(EUC_JP.decode(data).0.into_owned()),
        "iso-2022-jp" | "csiso2022jp" => Some(ISO_2022_JP.decode(data).0.into_owned()),
        "utf-16le" => Some(UTF_16LE.decode_without_bom_handling(data).0.into_owned()),
        "utf-16be" => Some(UTF_16BE.decode_without_bom_handling(data).0.into_owned()),
        "utf-16" => Some(UTF_16LE.decode(data).0.into_owned()),
        _ => encoding_rs::Encoding::for_label(lower.as_bytes())
            .map(|enc| enc.decode(data).0.into_owned()),
    }
}

/// Decode raw XML bytes into UTF-8 text.
///
/// Honors UTF-8/UTF-16 BOMs, BOM-less UTF-16 `<?` declarations, and `<?xml ... encoding="..."?>`
/// declarations (including `Shift_JIS`, `CP932`, `MS932`, `Windows-31J`, `EUC-JP`, `ISO-2022-JP`,
/// `UTF-16LE`, `UTF-16BE`). Falls back to ISO-2022-JP escape detection, UTF-8, or Shift_JIS.
pub fn decode_xml_bytes(data: &[u8]) -> String {
    if let Some(rest) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some((endian, rest)) = detect_utf16(data) {
        return match endian {
            Utf16Endian::Le => UTF_16LE.decode_without_bom_handling(rest).0.into_owned(),
            Utf16Endian::Be => UTF_16BE.decode_without_bom_handling(rest).0.into_owned(),
        };
    }

    if let Some(declared) = sniff_xml_declared_encoding(data) {
        if let Some(decoded) = decode_with_declared_encoding(data, &declared, false) {
            return decoded;
        }
        if declared.eq_ignore_ascii_case("utf-8") || declared.eq_ignore_ascii_case("utf8") {
            return String::from_utf8_lossy(data).into_owned();
        }
    }

    if has_iso_2022_jp_escape(data) {
        return ISO_2022_JP.decode(data).0.into_owned();
    }
    if let Ok(s) = std::str::from_utf8(data) {
        return s.to_owned();
    }
    SHIFT_JIS.decode(data).0.into_owned()
}

/// Strictly decode raw XML bytes without lossy character replacement or encoding-confusion fallbacks.
///
/// Rejects conflicting BOM and `<?xml ... encoding="..."?>` declarations, malformed byte sequences,
/// and unsafe encodings such as UTF-7 or UTF-32.
pub fn decode_xml_bytes_strict(data: &[u8]) -> Result<String, GovXmlError> {
    use encoding_rs::UTF_8;

    if has_utf7_prefix(data) {
        return Err(GovXmlError::Encoding(
            "unsafe UTF-7 XML encoding rejected".into(),
        ));
    }
    if is_utf32_bom(data) {
        return Err(GovXmlError::Encoding(
            "unsupported UTF-32 XML encoding rejected".into(),
        ));
    }

    let (encoding, slice, detected) = if let Some(rest) = data.strip_prefix(b"\xEF\xBB\xBF") {
        (UTF_8, rest, true)
    } else if let Some((endian, rest)) = detect_utf16(data) {
        let enc = match endian {
            Utf16Endian::Le => UTF_16LE,
            Utf16Endian::Be => UTF_16BE,
        };
        (enc, rest, true)
    } else {
        let enc = sniff_xml_declared_encoding(data)
            .map(|label| strict_xml_encoding(&label))
            .transpose()?
            .unwrap_or(UTF_8);
        if enc == UTF_16LE || enc == UTF_16BE {
            return Err(GovXmlError::Encoding("expected UTF-16 XML bytes".into()));
        }
        (enc, data, false)
    };

    let text = encoding
        .decode_without_bom_handling_and_without_replacement(slice)
        .ok_or_else(|| GovXmlError::Encoding(format!("malformed {} XML bytes", encoding.name())))?;

    if let Some(label) = xml_declared_encoding(text.as_bytes()) {
        if label.eq_ignore_ascii_case("us-ascii") && !text.is_ascii() {
            return Err(GovXmlError::Encoding(
                "non-ASCII text in US-ASCII XML".into(),
            ));
        }
        if detected
            && !(label.eq_ignore_ascii_case("utf-16")
                && (encoding == UTF_16LE || encoding == UTF_16BE))
            && strict_xml_encoding(&label)? != encoding
        {
            return Err(GovXmlError::Encoding(
                "XML declaration conflicts with the detected BOM encoding".into(),
            ));
        }
    }
    Ok(text.into_owned())
}

fn strict_xml_encoding(label: &str) -> Result<&'static encoding_rs::Encoding, GovXmlError> {
    let lower = label.to_ascii_lowercase();
    match lower.as_str() {
        "utf-8" | "utf8" | "us-ascii" => Ok(encoding_rs::UTF_8),
        "utf-16" | "utf-16le" => Ok(UTF_16LE),
        "utf-16be" => Ok(UTF_16BE),
        "shift_jis" | "shift-jis" | "sjis" | "cp932" | "ms932" | "windows-31j" => Ok(SHIFT_JIS),
        "euc-jp" | "euc_jp" => Ok(EUC_JP),
        "iso-2022-jp" => Ok(ISO_2022_JP),
        _ => Err(GovXmlError::Encoding(format!(
            "unsupported or unsafe XML encoding '{label}'"
        ))),
    }
}

#[cfg(feature = "signature-verification")]
pub(crate) fn decode_signed_xml(data: &[u8]) -> Result<Cow<'_, str>, GovXmlError> {
    use encoding_rs::UTF_8;

    let (encoding, data, detected) = if let Some(rest) = data.strip_prefix(b"\xEF\xBB\xBF") {
        (UTF_8, rest, true)
    } else if let Some((endian, rest)) = detect_utf16(data) {
        let encoding = match endian {
            Utf16Endian::Le => UTF_16LE,
            Utf16Endian::Be => UTF_16BE,
        };
        (encoding, rest, true)
    } else {
        let encoding = xml_declared_encoding(data)
            .map(|label| signed_xml_encoding(&label))
            .transpose()?
            .unwrap_or(UTF_8);
        if encoding == UTF_16LE || encoding == UTF_16BE {
            return Err(GovXmlError::Encoding("expected UTF-16 XML bytes".into()));
        }
        (encoding, data, false)
    };
    let text = encoding
        .decode_without_bom_handling_and_without_replacement(data)
        .ok_or_else(|| GovXmlError::Encoding(format!("malformed {} XML", encoding.name())))?;
    if let Some(label) = xml_declared_encoding(text.as_bytes()) {
        if label.eq_ignore_ascii_case("us-ascii") && !text.is_ascii() {
            return Err(GovXmlError::Encoding(
                "non-ASCII text in US-ASCII XML".into(),
            ));
        }
        if detected
            && !(label.eq_ignore_ascii_case("utf-16")
                && (encoding == UTF_16LE || encoding == UTF_16BE))
            && signed_xml_encoding(&label)? != encoding
        {
            return Err(GovXmlError::Encoding(
                "XML declaration conflicts with the detected encoding".into(),
            ));
        }
    }
    Ok(text)
}

#[cfg(feature = "signature-verification")]
fn signed_xml_encoding(label: &str) -> Result<&'static encoding_rs::Encoding, GovXmlError> {
    let lower = label.to_ascii_lowercase();
    match lower.as_str() {
        "utf-8" | "utf8" | "us-ascii" => Ok(encoding_rs::UTF_8),
        "utf-16" | "utf-16le" => Ok(UTF_16LE),
        "utf-16be" => Ok(UTF_16BE),
        "shift_jis" | "shift-jis" | "sjis" | "cp932" | "ms932" | "windows-31j" => Ok(SHIFT_JIS),
        "euc-jp" | "euc_jp" => Ok(EUC_JP),
        "iso-2022-jp" => Ok(ISO_2022_JP),
        _ => Err(GovXmlError::Encoding(format!(
            "unsupported XML encoding {label}"
        ))),
    }
}
/// Decode a bounded text prefix purely for lightweight format sniffing.
///
/// Honors UTF-8/UTF-16 BOMs, BOM-less UTF-16 `<?` declarations, and `<?xml ... encoding="..."?>`
/// declarations (including `Shift_JIS`/`CP932`, `EUC-JP`, and `ISO-2022-JP`), falling back to
/// ISO-2022-JP escape detection, char-boundary-safe UTF-8 prefix decoding, and Shift_JIS.
/// For UTF-16 inputs, up to `max_bytes` UTF-16 code units (at most `max_bytes * 2` raw bytes)
/// are decoded.
pub fn sniff_head(data: &[u8], max_bytes: usize) -> String {
    if let Some((endian, rest)) = detect_utf16(data) {
        let len = rest.len().min(max_bytes.saturating_mul(2)) & !1;
        let slice = &rest[..len];
        return match endian {
            Utf16Endian::Le => UTF_16LE.decode_without_bom_handling(slice).0.into_owned(),
            Utf16Endian::Be => UTF_16BE.decode_without_bom_handling(slice).0.into_owned(),
        };
    }
    if let Some(rest) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let slice = &rest[..rest.len().min(max_bytes)];
        if let Some(s) = decode_utf8_prefix(slice) {
            return s.to_owned();
        }
        return SHIFT_JIS.decode(slice).0.into_owned();
    }

    let slice = &data[..data.len().min(max_bytes)];
    if let Some(declared) = sniff_xml_declared_encoding(slice)
        && let Some(decoded) = decode_with_declared_encoding(slice, &declared, true)
    {
        return decoded;
    }
    if has_iso_2022_jp_escape(slice) {
        return ISO_2022_JP.decode(slice).0.into_owned();
    }
    if let Some(s) = decode_utf8_prefix(slice) {
        return s.to_owned();
    }
    SHIFT_JIS.decode(slice).0.into_owned()
}

/// Extract `(local_name, root_namespace_uri)` from the opening tag of the XML root element
/// in a decoded prefix string, ignoring PIs, comments, and `<!DOCTYPE ...>` declarations.
///
/// Unused `xmlns:foo="..."` declarations on the root element are NOT returned as the root
/// element's namespace.
pub(crate) fn sniff_root_tag_and_ns(head: &str) -> Option<(String, Option<String>)> {
    let bytes = head.as_bytes();
    let mut i = 0usize;
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        i = 3;
    }
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'<' {
            return None;
        }
        if bytes[i..].starts_with(b"<?") {
            let rel = bytes[i + 2..].windows(2).position(|w| w == b"?>")?;
            i += 2 + rel + 2;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let rel = bytes[i + 4..].windows(3).position(|w| w == b"-->")?;
            i += 4 + rel + 3;
            continue;
        }
        if bytes[i..].starts_with(b"<!") {
            let mut in_subset = false;
            let mut quote: Option<u8> = None;
            let mut j = i + 2;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else {
                    match b {
                        b'"' | b'\'' => quote = Some(b),
                        b'[' => in_subset = true,
                        b']' => in_subset = false,
                        b'>' if !in_subset => {
                            j += 1;
                            break;
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
            if j <= i + 2 {
                return None;
            }
            i = j;
            continue;
        }
        // Root opening tag
        let start = i + 1;
        if start >= bytes.len() || bytes[start] == b'/' {
            return None;
        }
        let mut end = start;
        let mut quote: Option<u8> = None;
        while end < bytes.len() {
            let b = bytes[end];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else {
                match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'>' => break,
                    _ => {}
                }
            }
            end += 1;
        }
        if end >= bytes.len() {
            return None;
        }
        let tag_body = head[start..end].trim_end_matches('/').trim();
        let name_end = tag_body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(tag_body.len());
        let qname = &tag_body[..name_end];
        let (prefix, local) = match qname.split_once(':') {
            Some((p, l)) if !p.is_empty() && !l.is_empty() => (Some(p), l),
            _ => (None, qname),
        };
        if local.is_empty() {
            return None;
        }
        let target_attr = match prefix {
            Some(p) => format!("xmlns:{p}"),
            None => "xmlns".to_owned(),
        };
        let mut rest = &tag_body[name_end..];
        let mut root_ns = None;
        while !rest.is_empty() {
            rest = rest.trim_start();
            if rest.is_empty() {
                break;
            }
            let Some(eq) = rest.find('=') else {
                break;
            };
            let attr_name = rest[..eq].trim();
            rest = rest[eq + 1..].trim_start();
            let mut chars = rest.chars();
            let Some(q) = chars.next().filter(|&c| c == '"' || c == '\'') else {
                break;
            };
            let after_q = &rest[q.len_utf8()..];
            let Some(close) = after_q.find(q) else {
                break;
            };
            let attr_val = &after_q[..close];
            if attr_name == target_attr {
                root_ns = Some(attr_val.trim().to_owned());
                break;
            }
            rest = &after_q[close + q.len_utf8()..];
        }
        return Some((local.to_owned(), root_ns));
    }
    None
}

/// Return true if raw bytes begin with an optional UTF-8/UTF-16 BOM and ASCII whitespace
/// followed by `<` (including BOM-less UTF-16LE/BE `<?` declarations).
pub fn looks_like_xml(data: &[u8]) -> bool {
    if let Some((endian, rest)) = detect_utf16(data) {
        let (chunks, _) = rest.as_chunks::<2>();
        return chunks
            .iter()
            .copied()
            .find(|&unit| match endian {
                Utf16Endian::Le => !matches!(unit, [b' ' | b'\t' | b'\r' | b'\n', 0]),
                Utf16Endian::Be => !matches!(unit, [0, b' ' | b'\t' | b'\r' | b'\n']),
            })
            .is_some_and(|unit| match endian {
                Utf16Endian::Le => unit == [b'<', 0],
                Utf16Endian::Be => unit == [0, b'<'],
            });
    }
    let rest = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    rest.iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'<')
}

/// Extract the `encoding` attribute from an `<?xml ...?>` declaration in the first 256 ASCII bytes.
pub(crate) fn sniff_xml_declared_encoding(data: &[u8]) -> Option<String> {
    xml_declared_encoding(&data[..data.len().min(256)])
}

pub(crate) fn xml_declared_encoding(data: &[u8]) -> Option<String> {
    let start_pos = data.iter().position(|b| !b.is_ascii_whitespace())?;
    let rest = &data[start_pos..];
    if !rest.starts_with(b"<?xml") {
        return None;
    }
    let after_decl = rest.get(5..)?;
    if !after_decl.first().is_some_and(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let end_rel = after_decl.windows(2).position(|w| w == b"?>")?;
    let decl = std::str::from_utf8(&after_decl[..end_rel]).ok()?;
    parse_pseudo_attr(decl, "encoding")
}

/// Parse a pseudo-attribute such as `encoding="Shift_JIS"` or `href='notice.xsl'` from an XML PI,
/// properly skipping quoted attribute values so embedded `name='...'` text cannot spoof attributes.
pub(crate) fn parse_pseudo_attr(pi_body: &str, name: &str) -> Option<String> {
    let bytes = pi_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'"' | b'\'' | b'<' | b'>' | b'?')
        {
            i += 1;
        }
        if i == key_start {
            // Skip stray quoted strings or delimiters safely.
            if matches!(bytes.get(i), Some(b'"' | b'\'')) {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let key = &pi_body[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) else {
            continue;
        };
        i += 1;
        let value_start = i;
        let rel_end = bytes[value_start..].iter().position(|&b| b == quote)?;
        let value_end = value_start + rel_end;
        if key.eq_ignore_ascii_case(name) {
            return Some(pi_body[value_start..value_end].trim().to_owned());
        }
        i = value_end + 1;
    }
    None
}

/// Strip an external-only `<!DOCTYPE ...>` declaration while leaving any declaration
/// containing an internal DTD subset (`[`) or illegal control characters intact so
/// `roxmltree` rejects it.
pub fn strip_external_doctype(xml: &str) -> Cow<'_, str> {
    let Some(rel) = find_doctype_start(xml) else {
        return Cow::Borrowed(xml);
    };
    let rest = &xml[rel..];
    let mut in_quote: Option<u8> = None;
    let bytes = rest.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
            return Cow::Borrowed(xml);
        }
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' => return Cow::Borrowed(xml),
                b'>' => {
                    let end = rel + idx + 1;
                    // Never strip if a second <!DOCTYPE appears in the prolog; leave intact for rejection.
                    if find_doctype_start(&xml[end..]).is_some() {
                        return Cow::Borrowed(xml);
                    }
                    let mut out = String::with_capacity(xml.len() - (end - rel));
                    out.push_str(&xml[..rel]);
                    out.push_str(&xml[end..]);
                    return Cow::Owned(out);
                }
                _ => {}
            },
        }
    }
    Cow::Borrowed(xml)
}

fn find_doctype_start(xml: &str) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i + 9 <= bytes.len() {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end) = bytes[i + 4..].windows(3).position(|w| w == b"-->") {
                    i += 4 + end + 3;
                    continue;
                }
                return None;
            }
            if bytes[i..].starts_with(b"<!DOCTYPE")
                && bytes.get(i + 9).is_some_and(|b| b.is_ascii_whitespace())
            {
                return Some(i);
            }
            if bytes[i..].starts_with(b"<?") {
                if let Some(end) = bytes[i + 2..].windows(2).position(|w| w == b"?>") {
                    i += 2 + end + 2;
                    continue;
                }
                return None;
            }
            if !bytes[i..].starts_with(b"<!") {
                return None;
            }
        }
        i += 1;
    }
    None
}

/// Policy controlling how `<!DOCTYPE ...>` declarations are handled during XML parsing.
///
/// External DTD fetching and entity resolution (`allow_dtd = false`) are always disabled
/// in both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DoctypePolicy {
    /// Strip external-only `<!DOCTYPE ...>` declarations before parsing while rejecting
    /// declarations that contain an internal DTD subset (`[`).
    #[default]
    StripExternal,
    /// Reject any `<!DOCTYPE ...>` declaration (including external-only declarations).
    RejectAll,
}

/// Resource limits and DOCTYPE handling policy for bounded XML parsing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlParseOptions {
    /// Maximum accepted XML input size in bytes.
    pub max_bytes: usize,
    /// Maximum XML node count passed to `roxmltree`.
    pub max_nodes: u32,
    /// Maximum XML element nesting depth enforced after parsing.
    pub max_depth: usize,
    /// Handling policy for `<!DOCTYPE ...>` declarations.
    pub doctype_policy: DoctypePolicy,
    /// Reject conflicting BOM/declared encodings, UTF-7, and malformed byte sequences instead of
    /// lossy fallback decoding.
    pub strict_encoding: bool,
}

impl Default for XmlParseOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_XML_BYTES,
            max_nodes: DEFAULT_MAX_XML_NODES,
            max_depth: DEFAULT_MAX_XML_DEPTH,
            doctype_policy: DoctypePolicy::StripExternal,
            strict_encoding: false,
        }
    }
}

impl XmlParseOptions {
    /// Create parse options with caller-specified byte and node limits and the default
    /// [`DoctypePolicy::StripExternal`] policy.
    pub const fn new(max_bytes: usize, max_nodes: u32) -> Self {
        Self {
            max_bytes,
            max_nodes,
            max_depth: DEFAULT_MAX_XML_DEPTH,
            doctype_policy: DoctypePolicy::StripExternal,
            strict_encoding: false,
        }
    }

    /// Strict zero-trust parse options: [`DoctypePolicy::RejectAll`], strict encoding validation,
    /// and default byte/node/depth budgets.
    pub const fn strict() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_XML_BYTES,
            max_nodes: DEFAULT_MAX_XML_NODES,
            max_depth: DEFAULT_MAX_XML_DEPTH,
            doctype_policy: DoctypePolicy::RejectAll,
            strict_encoding: true,
        }
    }

    /// Override the maximum accepted input size in bytes.
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Override the maximum XML node count passed to `roxmltree`.
    pub const fn with_max_nodes(mut self, max_nodes: u32) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    /// Override the maximum XML element nesting depth.
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Override the `<!DOCTYPE ...>` handling policy.
    pub const fn with_doctype_policy(mut self, doctype_policy: DoctypePolicy) -> Self {
        self.doctype_policy = doctype_policy;
        self
    }

    /// Enable or disable strict encoding validation (rejecting BOM/declaration conflicts and
    /// malformed byte sequences).
    pub const fn with_strict_encoding(mut self, strict_encoding: bool) -> Self {
        self.strict_encoding = strict_encoding;
        self
    }
}

/// Parse XML safely with DTDs disabled and a hard node budget using default byte limits and
/// [`DoctypePolicy::StripExternal`].
///
/// External-only `<!DOCTYPE ... SYSTEM "...">` declarations are stripped prior to parsing,
/// while declarations containing internal subsets (`<!DOCTYPE ... [ ... ]>`) are rejected.
pub fn parse_xml_safe(xml: &str, max_nodes: u32) -> Result<Document<'_>, GovXmlError> {
    parse_xml_with_options(xml, XmlParseOptions::default().with_max_nodes(max_nodes))
}

/// Parse XML safely with DTDs disabled and caller-specified limits and [`DoctypePolicy`].
///
/// Under [`DoctypePolicy::StripExternal`], external-only `<!DOCTYPE ...>` declarations are
/// handled seamlessly when already stripped; if an unstripped external `<!DOCTYPE>` is present,
/// this returns an error instructing callers to use [`PreparedXml::from_bytes_with_options`]
/// or [`strip_external_doctype`] first. Under [`DoctypePolicy::RejectAll`], any `<!DOCTYPE>`
/// is rejected directly by `roxmltree`.
pub fn parse_xml_with_options(
    xml: &str,
    options: XmlParseOptions,
) -> Result<Document<'_>, GovXmlError> {
    if xml.len() > options.max_bytes {
        return Err(GovXmlError::SizeLimit(format!(
            "XML exceeds {} bytes",
            options.max_bytes
        )));
    }
    match options.doctype_policy {
        DoctypePolicy::RejectAll => parse_xml_stripped_with_limits(
            xml,
            options.max_bytes,
            options.max_nodes,
            options.max_depth,
        ),
        DoctypePolicy::StripExternal => match strip_external_doctype(xml) {
            Cow::Borrowed(s) => parse_xml_stripped_with_limits(
                s,
                options.max_bytes,
                options.max_nodes,
                options.max_depth,
            ),
            Cow::Owned(_) => Err(GovXmlError::XmlParse(
                "caller must call strip_external_doctype before parse_xml_safe when an external DOCTYPE is present".into(),
            )),
        },
    }
}

/// Parse XML strictly from an already-stripped `&str` with DTDs disabled and node/depth budgets.
#[cfg_attr(not(feature = "xslt"), allow(dead_code))]
pub(crate) fn parse_xml_stripped(xml: &str, max_nodes: u32) -> Result<Document<'_>, GovXmlError> {
    parse_xml_stripped_with_limits(xml, DEFAULT_MAX_XML_BYTES, max_nodes, DEFAULT_MAX_XML_DEPTH)
}

fn check_max_xml_depth(doc: &Document<'_>, max_depth: usize) -> Result<(), GovXmlError> {
    let mut stack: Vec<(Node<'_, '_>, usize)> = vec![(doc.root(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(GovXmlError::SizeLimit(format!(
                "XML nesting depth exceeds limit ({max_depth})"
            )));
        }
        let next_depth = depth + 1;
        for child in node.children() {
            if child.is_element() {
                stack.push((child, next_depth));
            }
        }
    }
    Ok(())
}

fn parse_xml_stripped_with_limits(
    xml: &str,
    max_bytes: usize,
    max_nodes: u32,
    max_depth: usize,
) -> Result<Document<'_>, GovXmlError> {
    if xml.len() > max_bytes {
        return Err(GovXmlError::SizeLimit(format!(
            "XML exceeds {max_bytes} bytes"
        )));
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: max_nodes,
            ..ParsingOptions::default()
        },
    )
    .map_err(|e| GovXmlError::XmlParse(e.to_string()))?;
    check_max_xml_depth(&doc, max_depth)?;
    Ok(doc)
}

/// Extract the `href` target of the first non-alternate XSL `<?xml-stylesheet ...?>`
/// processing instruction in the XML prolog.
///
/// Scanning stops at the first element start tag so body content, CDATA, and comments are
/// ignored. Fragment references (`#...`), protocol-relative URLs (`//...`), and external URI
/// schemes (e.g., `http:`, `https:`, `file:`, `javascript:`) are rejected.
pub fn extract_stylesheet_href(xml: &str) -> Option<String> {
    let xml = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    let bytes = xml.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'<' {
            return None;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = bytes[i + 4..].windows(3).position(|w| w == b"-->")?;
            i += 4 + end + 3;
            continue;
        }
        if bytes[i..].starts_with(b"<!DOCTYPE")
            && bytes.get(i + 9).is_some_and(|b| b.is_ascii_whitespace())
        {
            let mut j = i + 9;
            let mut quote: Option<u8> = None;
            let mut bracket_depth = 0usize;
            while j < bytes.len() {
                let b = bytes[j];
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None => match b {
                        b'"' | b'\'' => quote = Some(b),
                        b'[' => bracket_depth += 1,
                        b']' => bracket_depth = bracket_depth.saturating_sub(1),
                        b'>' if bracket_depth == 0 => {
                            j += 1;
                            break;
                        }
                        _ => {}
                    },
                }
                j += 1;
            }
            if j == bytes.len() && bytes.last() != Some(&b'>') {
                return None;
            }
            i = j;
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            let end_rel = bytes[i + 2..].windows(2).position(|w| w == b"?>")?;
            let pi_content = &xml[i + 2..i + 2 + end_rel];
            if let Some(after) = pi_content.strip_prefix("xml-stylesheet")
                && after
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                let is_alternate = parse_pseudo_attr(after, "alternate")
                    .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
                let is_xsl = match parse_pseudo_attr(after, "type") {
                    Some(t) => {
                        let l = t.to_ascii_lowercase();
                        l.contains("xsl") || l.contains("xslt")
                    }
                    None => true,
                };
                if !is_alternate
                    && is_xsl
                    && let Some(raw_href) = parse_pseudo_attr(after, "href")
                {
                    let decoded_href = decode_xml_char_refs(&raw_href);
                    if is_safe_relative_stylesheet_href(&decoded_href) {
                        return Some(decoded_href);
                    }
                }
            }
            i += 2 + end_rel + 2;
            continue;
        }
        // Any other `<` starts the root element or unexpected markup; stop scanning prolog.
        return None;
    }
    None
}

/// Decode XML 1.0 predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and numeric
/// character references (`&#x...;`, `&#...;`) in linear time with a bounded entity scan.
pub(crate) fn decode_xml_char_refs(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.as_bytes().iter().take(12).position(|&b| b == b';') {
            let ent = &after[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Decode percent-encoded ASCII bytes (`%00`..`%7F`) for URI security inspection while preserving
/// non-ASCII percent-encoded UTF-8 sequences (such as Japanese filenames).
pub(crate) fn decode_percent_ascii_for_check(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let val = (hi << 4) | lo;
            if val <= 0x7F {
                out.push(char::from(val));
                i += 3;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_relative_stylesheet_href(href: &str) -> bool {
    let pct_decoded = decode_percent_ascii_for_check(href);
    is_safe_relative_href_single(href) && is_safe_relative_href_single(&pct_decoded)
}

fn is_safe_relative_href_single(href: &str) -> bool {
    let trimmed = href.trim();
    if trimmed.is_empty()
        || href.chars().any(|c| c.is_control())
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let normalized = trimmed
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/");
    if normalized.is_empty() {
        return false;
    }
    for candidate in [trimmed, normalized.as_str()] {
        let bytes = candidate.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
        if let Some((scheme, _)) = candidate.split_once(':')
            && let Some(&first) = scheme.as_bytes().first()
            && first.is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return false;
        }
    }
    true
}

/// Inspect `<Signature>` elements for XMLDSig / XAdES metadata without cryptographic verification.
pub fn inspect_signature_summaries(doc: &Document<'_>) -> Vec<SignatureSummary> {
    let mut out = Vec::new();
    for sig in doc.descendants().filter(|n| is_signature_element(*n)) {
        let inherited_ns = sig.tag_name().namespace().filter(|ns| *ns != XMLDSIG_NS);
        let id = sig.attribute("Id").map(str::to_owned);
        let c14n_method = first_desc_attr(sig, "CanonicalizationMethod", "Algorithm", inherited_ns);
        let signature_method = first_desc_attr(sig, "SignatureMethod", "Algorithm", inherited_ns);
        let x509_subject_name = first_desc_text(sig, "X509SubjectName", inherited_ns);
        let x509_cert_b64 = first_desc_text(sig, "X509Certificate", inherited_ns);
        let has_x509_certificate = x509_cert_b64.is_some()
            || sig
                .descendants()
                .any(|n| is_xmldsig_or_ns(n, "X509Certificate", inherited_ns));
        let x509_cert = x509_cert_b64
            .as_deref()
            .and_then(crate::x509::parse_x509_base64);

        let references = sig
            .descendants()
            .filter(|n| is_xmldsig_or_ns(*n, "Reference", inherited_ns))
            .map(|r| SignatureReference {
                uri: r.attribute("URI").map(str::to_owned),
                digest_method: first_desc_attr(r, "DigestMethod", "Algorithm", inherited_ns),
                transforms: r
                    .descendants()
                    .filter(|n| is_xmldsig_or_ns(*n, "Transform", inherited_ns))
                    .filter_map(|n| n.attribute("Algorithm").map(str::to_owned))
                    .collect(),
            })
            .collect();

        let xades_node = sig.descendants().find(|n| {
            n.is_element()
                && n.tag_name()
                    .namespace()
                    .is_some_and(|ns| ns.starts_with(XADES_NS_PREFIX))
        });
        let has_xades = xades_node.is_some();
        let xades_signing_time = sig
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "SigningTime")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let xades_has_signing_certificate = sig.descendants().any(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "SigningCertificate" | "SigningCertificateV2"
                )
        });
        let xades_has_timestamp = sig.descendants().any(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "SignatureTimeStamp" | "EncapsulatedTimeStamp"
                )
        });

        out.push(SignatureSummary {
            id,
            c14n_method,
            signature_method,
            references,
            x509_subject_name,
            has_x509_certificate,
            x509_cert,
            has_xades,
            xades_signing_time,
            xades_has_signing_certificate,
            xades_has_timestamp,
            verified: false,
            verification: None,
        });
    }
    out
}

fn is_signature_element(node: Node<'_, '_>) -> bool {
    if !node.is_element() || node.tag_name().name() != "Signature" {
        return false;
    }
    if node
        .tag_name()
        .namespace()
        .is_none_or(|ns| ns == XMLDSIG_NS)
    {
        return true;
    }
    node.children().any(|child| {
        child.is_element()
            && matches!(
                child.tag_name().name(),
                "SignedInfo" | "SignatureValue" | "KeyInfo"
            )
    })
}

fn is_xmldsig_or_ns(node: Node<'_, '_>, local: &str, allowed_ns: Option<&str>) -> bool {
    node.is_element()
        && node.tag_name().name() == local
        && node
            .tag_name()
            .namespace()
            .is_none_or(|ns| ns == XMLDSIG_NS || allowed_ns.is_some_and(|a| ns == a))
}

fn first_desc_attr(
    node: Node<'_, '_>,
    local: &str,
    attr: &str,
    allowed_ns: Option<&str>,
) -> Option<String> {
    node.descendants()
        .find(|n| is_xmldsig_or_ns(*n, local, allowed_ns))
        .and_then(|n| n.attribute(attr))
        .map(str::to_owned)
}

fn first_desc_text(node: Node<'_, '_>, local: &str, allowed_ns: Option<&str>) -> Option<String> {
    node.descendants()
        .find(|n| is_xmldsig_or_ns(*n, local, allowed_ns))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Escape text or attribute values for XML / SVG output, dropping illegal XML 1.0 control chars.
pub fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape text or attribute values for HTML output.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Escape text for safe inclusion inside a Markdown table cell.
pub fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Return a direct child element by local name.
pub(crate) fn child_by_local<'a, 'i>(node: Node<'a, 'i>, local: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == local)
}

/// Return trimmed text of the first direct child matching `local`.
pub(crate) fn child_text<'a>(node: Node<'a, '_>, local: &str) -> Option<&'a str> {
    child_by_local(node, local)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Return trimmed text of the first descendant element matching any local name in `names`.
pub(crate) fn first_descendant_text(node: Node<'_, '_>, names: &[&str]) -> Option<String> {
    node.descendants()
        .find(|n| n.is_element() && names.contains(&n.tag_name().name()))
        .map(collect_text)
        .filter(|s| !s.is_empty())
}

/// Collect and trim all descendant text inside an element.
pub(crate) fn collect_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for d in node.descendants() {
        if d.is_text()
            && let Some(t) = d.text()
        {
            push_collapsed_ws(&mut out, &mut pending_space, t);
        }
    }
    out
}

/// Format a short algorithm label from a URI (e.g., `...#rsa-sha256` -> `rsa-sha256`).
pub fn short_algorithm_name(uri: &str) -> &str {
    uri.rsplit(['#', '/']).next().unwrap_or(uri)
}

/// Truncate a string cleanly at `max_chars` Unicode scalar values.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// Owned, decoded, DTD-stripped XML buffer prepared for single-pass parsing across handlers.
#[derive(Debug, Clone)]
pub struct PreparedXml {
    /// Decoded UTF-8 XML text.
    pub text: String,
    /// XML text with any external-only `<!DOCTYPE ...>` declaration stripped.
    pub clean: String,
    /// Declared prolog `<?xml-stylesheet href="..."?>` relative reference, if valid.
    pub stylesheet_href: Option<String>,
    /// Bounded UTF-8 prefix (up to 4096 bytes on a char boundary) for fast matching.
    pub head: String,
}

impl PreparedXml {
    /// Decode raw XML bytes, enforce default size limits, extract stylesheet href, and strip
    /// external-only `<!DOCTYPE ...>` declarations.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GovXmlError> {
        Self::from_bytes_with_options(bytes, XmlParseOptions::default())
    }

    /// Decode raw XML bytes with caller-specified size limits and [`DoctypePolicy`].
    pub fn from_bytes_with_options(
        bytes: &[u8],
        options: XmlParseOptions,
    ) -> Result<Self, GovXmlError> {
        if bytes.is_empty() {
            return Err(GovXmlError::XmlParse("empty input".into()));
        }
        if bytes.len() > options.max_bytes {
            return Err(GovXmlError::SizeLimit(format!(
                "XML exceeds {} bytes",
                options.max_bytes
            )));
        }
        let text = if options.strict_encoding {
            decode_xml_bytes_strict(bytes)?
        } else {
            decode_xml_bytes(bytes)
        };
        let stylesheet_href = extract_stylesheet_href(&text);
        let clean = match options.doctype_policy {
            DoctypePolicy::StripExternal => strip_external_doctype(&text).into_owned(),
            DoctypePolicy::RejectAll => text.clone(),
        };
        let head = take_utf8_prefix(&text, 4096).to_owned();
        Ok(Self {
            text,
            clean,
            stylesheet_href,
            head,
        })
    }

    /// Parse the prepared XML into a borrowed [`ParsedXml`] DOM context using default limits
    /// and [`DoctypePolicy::StripExternal`].
    pub fn parse<'a>(&'a self, bytes: &'a [u8]) -> Result<ParsedXml<'a>, GovXmlError> {
        self.parse_with_options(bytes, XmlParseOptions::default())
    }

    /// Parse the prepared XML into a borrowed [`ParsedXml`] DOM context using caller-specified
    /// byte/node/depth limits and [`DoctypePolicy`].
    ///
    /// When [`DoctypePolicy::RejectAll`] is selected, parsing runs against [`Self::text`] so
    /// any `<!DOCTYPE ...>` declaration (even if previously stripped from [`Self::clean`]) is
    /// rejected with `allow_dtd = false`.
    pub fn parse_with_options<'a>(
        &'a self,
        bytes: &'a [u8],
        options: XmlParseOptions,
    ) -> Result<ParsedXml<'a>, GovXmlError> {
        let src = match options.doctype_policy {
            DoctypePolicy::StripExternal => &self.clean,
            DoctypePolicy::RejectAll => &self.text,
        };
        let doc = parse_xml_stripped_with_limits(
            src,
            options.max_bytes,
            options.max_nodes,
            options.max_depth,
        )?;
        Ok(ParsedXml {
            bytes,
            text: &self.text,
            head: &self.head,
            stylesheet_href: self.stylesheet_href.as_deref(),
            doc,
        })
    }
}

/// Borrowed single-pass XML inspection context shared across [`crate::XmlFormatHandler`] implementations.
pub struct ParsedXml<'a> {
    /// Original raw input bytes.
    pub bytes: &'a [u8],
    /// Decoded UTF-8 XML text.
    pub text: &'a str,
    /// Bounded UTF-8 prefix (up to 4096 bytes).
    pub head: &'a str,
    /// Declared prolog `<?xml-stylesheet href="..."?>` reference, if any.
    pub stylesheet_href: Option<&'a str>,
    /// Parsed `roxmltree` document.
    pub doc: Document<'a>,
}

impl ParsedXml<'_> {
    /// Return the document root element.
    pub fn root(&self) -> Node<'_, '_> {
        self.doc.root_element()
    }

    /// Inspect XMLDSig / XAdES signature metadata (including embedded X.509 certificate metadata).
    pub fn signatures(&self) -> Vec<SignatureSummary> {
        inspect_signature_summaries(&self.doc)
    }
}

fn take_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Format an e-Tax / Japanese government structured date element (`<yyyy>/<mm>/<dd>` or `<era>/<yy>/<mm>/<dd>`).
pub fn format_jp_date_node(node: Node<'_, '_>) -> Option<String> {
    let mut yyyy = None;
    let mut era = None;
    let mut yy = None;
    let mut mm = None;
    let mut dd = None;
    let mut has_child = false;

    for child in node.children().filter(Node::is_element) {
        has_child = true;
        let val = child.text().map(str::trim).unwrap_or("");
        match child.tag_name().name() {
            "yyyy" => yyyy = Some(val),
            "era" => era = Some(val),
            "yy" => yy = Some(val),
            "mm" => mm = Some(val),
            "dd" => dd = Some(val),
            _ => return None,
        }
    }
    if !has_child {
        return None;
    }
    if let Some(y) = yyyy {
        return Some(match (mm, dd) {
            (Some(m), Some(d)) => format!("{y}-{m:0>2}-{d:0>2}"),
            (Some(m), None) => format!("{y}-{m:0>2}"),
            _ => y.to_owned(),
        });
    }
    if let (Some(e), Some(y)) = (era, yy) {
        let era_name = match e {
            "1" => "明治",
            "2" => "大正",
            "3" => "昭和",
            "4" => "平成",
            "5" => "令和",
            _ => "元号",
        };
        return Some(match (mm, dd) {
            (Some(m), Some(d)) => format!("{era_name}{y}年{m}月{d}日"),
            (Some(m), None) => format!("{era_name}{y}年{m}月"),
            _ => format!("{era_name}{y}年"),
        });
    }
    None
}

/// Format a valid compact 8-digit date (`YYYYMMDD`) as ISO `YYYY-MM-DD`.
pub fn format_compact_date(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let month: u32 = s[4..6].parse().ok()?;
    let day: u32 = s[6..8].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8]))
}

/// Insert ASCII thousands separators into an optional-sign (`+` or `-`) integer string
/// of arbitrary length.
pub fn group_integer_digits(raw: &str) -> String {
    let trimmed = raw.trim();
    let (sign, digits) = if let Some(rest) = trimmed.strip_prefix('-') {
        ("-", rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        ("+", rest)
    } else {
        ("", trimmed)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(sign.len() + digits.len() + digits.len() / 3);
    out.push_str(sign);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format an integer string as comma-grouped Japanese yen (`120,000円`).
///
/// Leaves strings already ending in `円` or non-integer strings unchanged.
pub fn format_yen_if_integer(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.ends_with('円') {
        return trimmed.to_owned();
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if !digits.is_empty() && digits.len() <= 15 && digits.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}円", group_integer_digits(trimmed))
    } else {
        trimmed.to_owned()
    }
}

/// Compute a canonical source element path distinguishing XML namespace URI and 1-based
/// sibling index among element siblings sharing the same expanded `(namespace, local_name)`.
///
/// Examples:
/// - `/Root[1]/Item[2]`
/// - `/{urn:example:a}Root[1]/{urn:example:b}Item[1]`
pub fn canonical_element_path(node: Node<'_, '_>) -> String {
    let mut chain: Vec<Node<'_, '_>> = node.ancestors().filter(Node::is_element).collect();
    chain.reverse();

    let mut out = String::new();
    for el in chain {
        let tag = el.tag_name();
        let ns = tag.namespace().filter(|u| !u.is_empty());
        let local = tag.name();
        let mut pos = 1usize;
        if let Some(parent) = el.parent() {
            for sibling in parent.children().filter(Node::is_element) {
                if sibling.id() == el.id() {
                    break;
                }
                let stag = sibling.tag_name();
                if stag.name() == local && stag.namespace().filter(|u| !u.is_empty()) == ns {
                    pos += 1;
                }
            }
        }
        out.push('/');
        if let Some(uri) = ns {
            out.push('{');
            out.push_str(uri);
            out.push('}');
        }
        out.push_str(local);
        out.push('[');
        out.push_str(&pos.to_string());
        out.push(']');
    }
    out
}

/// Collect bounded flattened leaf fields below `root`, skipping `<Signature>` subtrees.
pub fn collect_leaf_fields(
    root: Node<'_, '_>,
    max_fields: usize,
    format_dates: bool,
) -> Vec<FieldEntry> {
    collect_leaf_fields_impl(root, max_fields, format_dates, false)
}

pub(crate) fn collect_leaf_fields_with_source_paths(
    root: Node<'_, '_>,
    max_fields: usize,
    format_dates: bool,
) -> Vec<FieldEntry> {
    collect_leaf_fields_impl(root, max_fields, format_dates, true)
}

fn collect_leaf_fields_impl(
    root: Node<'_, '_>,
    max_fields: usize,
    format_dates: bool,
    include_source_path: bool,
) -> Vec<FieldEntry> {
    let mut out = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_leaf_fields_inner(
            child,
            "",
            max_fields,
            format_dates,
            include_source_path,
            0,
            &mut out,
        );
        if out.len() >= max_fields {
            break;
        }
    }
    out
}

fn collect_leaf_fields_inner(
    node: Node<'_, '_>,
    prefix: &str,
    max_fields: usize,
    format_dates: bool,
    include_source_path: bool,
    depth: usize,
    out: &mut Vec<FieldEntry>,
) {
    if out.len() >= max_fields || depth > DEFAULT_MAX_XML_DEPTH {
        return;
    }
    let name = node.tag_name().name();
    if name == "Signature" {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    if format_dates && let Some(date) = format_jp_date_node(node) {
        let source_path = include_source_path.then(|| canonical_element_path(node));
        out.push(FieldEntry {
            path,
            value: date,
            source_path,
        });
        return;
    }
    let mut has_child = false;
    for child in node.children().filter(Node::is_element) {
        has_child = true;
        collect_leaf_fields_inner(
            child,
            &path,
            max_fields,
            format_dates,
            include_source_path,
            depth + 1,
            out,
        );
        if out.len() >= max_fields {
            return;
        }
    }
    if !has_child && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        let source_path = include_source_path.then(|| canonical_element_path(node));
        out.push(FieldEntry {
            path,
            value: val.to_owned(),
            source_path,
        });
    }
}

/// Automatically extract the largest repeating structured sibling group below `root` into a [`TableSection`].
pub fn extract_repeating_table(
    root: Node<'_, '_>,
    title: &str,
    max_rows: usize,
    max_cols: usize,
) -> Option<TableSection> {
    let mut best_group: Option<Vec<Node<'_, '_>>> = None;

    for parent in root.descendants().filter(Node::is_element) {
        if parent.tag_name().name() == "Signature"
            || parent
                .ancestors()
                .any(|a| a.is_element() && a.tag_name().name() == "Signature")
        {
            continue;
        }
        let mut by_tag: BTreeMap<&str, Vec<Node<'_, '_>>> = BTreeMap::new();
        for child in parent.children().filter(Node::is_element) {
            let tag = child.tag_name().name();
            if tag == "Signature" {
                continue;
            }
            if child.children().any(|n| n.is_element()) && format_jp_date_node(child).is_none() {
                by_tag.entry(tag).or_default().push(child);
            }
        }
        for nodes in by_tag.into_values() {
            if nodes.len() < 2 {
                continue;
            }
            let current_best = best_group.as_ref().map_or(0, Vec::len);
            if nodes.len() > current_best {
                best_group = Some(nodes);
            }
        }
    }

    let nodes = best_group?;
    let mut headers: Vec<String> = Vec::new();
    let mut parsed_rows: Vec<BTreeMap<String, String>> = Vec::new();

    for node in nodes.into_iter().take(max_rows) {
        let mut row_map = BTreeMap::new();
        collect_row_kv(node, "", 0, &mut row_map);
        if row_map.is_empty() {
            continue;
        }
        for k in row_map.keys() {
            if headers.len() < max_cols && !headers.contains(k) {
                headers.push(k.clone());
            }
        }
        parsed_rows.push(row_map);
    }

    if headers.is_empty() || parsed_rows.is_empty() {
        return None;
    }

    let rows = parsed_rows
        .into_iter()
        .map(|map| {
            headers
                .iter()
                .map(|h| map.get(h).cloned().unwrap_or_else(|| "-".into()))
                .collect()
        })
        .collect();

    Some(TableSection {
        title: title.to_owned(),
        headers,
        rows,
    })
}

fn collect_row_kv(
    node: Node<'_, '_>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, String>,
) {
    if depth > DEFAULT_MAX_XML_DEPTH {
        return;
    }
    for child in node.children().filter(Node::is_element) {
        let name = child.tag_name().name();
        if name == "Signature" {
            continue;
        }
        let key = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if let Some(date) = format_jp_date_node(child) {
            out.entry(key).or_insert(date);
            continue;
        }
        if child.children().any(|n| n.is_element()) {
            collect_row_kv(child, &key, depth + 1, out);
        } else if let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
            out.entry(key).or_insert_with(|| val.to_owned());
        }
    }
}

/// Return true if `tag` appears in `haystack` immediately followed by an XML tag delimiter.
pub(crate) fn contains_tag_at_boundary(haystack: &str, tag: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(tag) {
        let end = start + rel + tag.len();
        if matches!(
            haystack.as_bytes().get(end),
            Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
        ) {
            return true;
        }
        start = end;
    }
    false
}

/// Append a trimmed, non-empty key-value entry to `out`.
pub(crate) fn push_kv(out: &mut Vec<crate::ir::KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        out.push(crate::ir::KeyValue {
            label: label.into(),
            value: v,
        });
    }
}

fn push_collapsed_ws(out: &mut String, pending_space: &mut bool, s: &str) {
    let mut chars = s.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                *pending_space = true;
            }
            while chars.peek().is_some_and(|(_, c)| c.is_whitespace()) {
                chars.next();
            }
        } else {
            let mut end = start + ch.len_utf8();
            while let Some(&(next_idx, next_ch)) = chars.peek() {
                if next_ch.is_whitespace() {
                    break;
                }
                end = next_idx + next_ch.len_utf8();
                chars.next();
            }
            if *pending_space {
                out.push(' ');
                *pending_space = false;
            }
            out.push_str(&s[start..end]);
        }
    }
}

/// Collapse runs of Unicode whitespace into single ASCII spaces.
pub(crate) fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_space = false;
    push_collapsed_ws(&mut out, &mut pending_space, s);
    out
}

#[cfg(feature = "zip")]
const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
};

/// Compute IEEE 802.3 CRC-32 over a prefix followed by a payload slice.
#[cfg(feature = "zip")]
pub(crate) fn crc32_ieee_chunks(prefix: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in prefix.iter().chain(data.iter()) {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

/// Compute IEEE 802.3 CRC-32 over a single byte slice.
#[cfg(feature = "zip")]
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_chunks(&[], data)
}
