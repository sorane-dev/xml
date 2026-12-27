// SPDX-License-Identifier: MIT OR Apache-2.0

//! Administrative Standard Character (行政事務標準文字 / MJ+) & Unicode Ideographic
//! Variation Sequence (IVS) analysis plus full-document font coverage extraction
//! (`DocumentFontCoverage`) for unified Bunsen Mincho (文選明朝) rendering via static WOFF2
//! chunks or dynamic `sorane-font` subsetting without mixed-glyph mismatches.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    xml_util::{PreparedXml, XmlParseOptions},
};

/// Classification of a variation sequence or extended ideograph requiring MJ+ / IVS font support.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialCharKind {
    /// Ideographic Variation Sequence (`<base> + U+E0100..=U+E01EF`, e.g., MJ+ / Adobe-Japan1).
    IdeographicVariationSequence,
    /// Standardized Variation Sequence (`<base> + U+FE00..=U+FE0F`).
    StandardizedVariationSequence,
    /// Supplementary Ideographic Plane CJK Extension B–I (`U+20000..=U+3FFFF`).
    CjkExtension,
    /// CJK Compatibility Ideograph (`U+F900..=U+FAFF` or `U+2F800..=U+2FA1F`).
    CjkCompatibilityIdeograph,
}

/// Summary of one distinct IVS or extended-ideograph occurrence in a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IvsSequenceEntry {
    /// Rendered UTF-8 sequence (base character plus optional variation selector).
    pub text: String,
    /// Stable uppercase hex codepoint identifier (e.g. `"8FBA-E0101"` or `"20BB7"`).
    pub code_id: String,
    /// Uppercase hex codepoint of the base character.
    pub base_hex: String,
    /// Uppercase hex codepoint of the variation selector, when present.
    pub selector_hex: Option<String>,
    /// Classification of the sequence.
    pub kind: SpecialCharKind,
    /// Number of occurrences in the analyzed document.
    pub count: usize,
}

/// Aggregated IVS / MJ+ diagnostic report for a document or HTML fragment.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IvsAnalysis {
    /// Total occurrences across all special sequences.
    pub total_occurrences: usize,
    /// Sorted list of distinct sequences encountered.
    pub sequences: Vec<IvsSequenceEntry>,
    /// Sorted list of distinct base character hex codes for special sequences.
    pub unique_base_hex: Vec<String>,
    /// Sorted list of distinct `code_id` strings for special sequences.
    pub unique_sequence_ids: Vec<String>,
}

impl IvsAnalysis {
    /// Return `true` when at least one IVS or extended CJK ideograph was detected.
    pub fn has_special_chars(&self) -> bool {
        self.total_occurrences > 0
    }
}

/// Complete character + variation-sequence coverage of a rendered document, designed to feed
/// full-document Bunsen Mincho (文選明朝) static WOFF2 chunk selection or dynamic `sorane-font`
/// subsetting so every character in the document shares a single coherent typeface.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentFontCoverage {
    /// Total visible character/sequence count scanned.
    pub total_chars: usize,
    /// Sorted list of all unique Unicode scalar codepoints in uppercase hex (e.g. `"3042"`, `"8FBA"`),
    /// excluding control characters and whitespace.
    pub unique_codepoints_hex: Vec<String>,
    /// Sorted list of all unique variation sequences (`"<base_hex>-<selector_hex>"`, e.g. `"8FBA-E0101"`).
    pub unique_variation_sequences: Vec<String>,
    /// Concise UTF-8 string containing every unique visible character and variation sequence once
    /// (can be passed directly to `sorane_font::Coverage::add_text`).
    pub unique_text: String,
    /// Diagnostic IVS / extended CJK analysis extracted during the same pass.
    pub ivs_analysis: IvsAnalysis,
}

#[inline]
fn is_ivs_selector(ch: char) -> bool {
    matches!(ch as u32, 0xE0100..=0xE01EF)
}

#[inline]
fn is_svs_selector(ch: char) -> bool {
    matches!(ch as u32, 0xFE00..=0xFE0F)
}

#[inline]
fn is_cjk_extension(ch: char) -> bool {
    matches!(ch as u32, 0x20000..=0x3FFFF)
}

#[inline]
fn is_cjk_compatibility(ch: char) -> bool {
    matches!(ch as u32, 0xF900..=0xFAFF | 0x2F800..=0x2FA1F)
}

#[derive(Default)]
struct CoverageAccumulator {
    total_chars: usize,
    codepoints: BTreeSet<u32>,
    variation_sequences: BTreeSet<(u32, u32)>,
    ivs_total: usize,
    ivs_counts: BTreeMap<String, (String, String, Option<String>, SpecialCharKind, usize)>,
    ivs_bases: BTreeSet<String>,
}

impl CoverageAccumulator {
    fn record_ivs(&mut self, base: char, selector: Option<char>, kind: SpecialCharKind) {
        let base_hex = format!("{:04X}", base as u32);
        let (code_id, selector_hex, text) = match selector {
            Some(sel) => {
                let sel_hex = format!("{:04X}", sel as u32);
                let mut s = String::with_capacity(base.len_utf8() + sel.len_utf8());
                s.push(base);
                s.push(sel);
                (format!("{base_hex}-{sel_hex}"), Some(sel_hex), s)
            }
            None => (base_hex.clone(), None, base.to_string()),
        };
        self.ivs_total += 1;
        self.ivs_bases.insert(base_hex.clone());
        let entry = self
            .ivs_counts
            .entry(code_id)
            .or_insert_with(|| (text, base_hex, selector_hex, kind, 0));
        entry.4 += 1;
    }

    fn scan_text(&mut self, text: &str) {
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if let Some(&next) = chars.peek() {
                if is_ivs_selector(next) {
                    chars.next();
                    self.total_chars += 1;
                    self.codepoints.insert(ch as u32);
                    self.variation_sequences.insert((ch as u32, next as u32));
                    self.record_ivs(
                        ch,
                        Some(next),
                        SpecialCharKind::IdeographicVariationSequence,
                    );
                    continue;
                }
                if is_svs_selector(next) {
                    chars.next();
                    self.total_chars += 1;
                    self.codepoints.insert(ch as u32);
                    self.variation_sequences.insert((ch as u32, next as u32));
                    self.record_ivs(
                        ch,
                        Some(next),
                        SpecialCharKind::StandardizedVariationSequence,
                    );
                    continue;
                }
            }
            if !ch.is_control() && !ch.is_whitespace() {
                self.total_chars += 1;
                self.codepoints.insert(ch as u32);
            }
            if is_cjk_extension(ch) {
                self.record_ivs(ch, None, SpecialCharKind::CjkExtension);
            } else if is_cjk_compatibility(ch) {
                self.record_ivs(ch, None, SpecialCharKind::CjkCompatibilityIdeograph);
            }
        }
    }

    fn finish_ivs(self) -> IvsAnalysis {
        let mut unique_sequence_ids = Vec::with_capacity(self.ivs_counts.len());
        let mut sequences = Vec::with_capacity(self.ivs_counts.len());
        for (code_id, (text, base_hex, selector_hex, kind, count)) in self.ivs_counts {
            unique_sequence_ids.push(code_id.clone());
            sequences.push(IvsSequenceEntry {
                text,
                code_id,
                base_hex,
                selector_hex,
                kind,
                count,
            });
        }
        IvsAnalysis {
            total_occurrences: self.ivs_total,
            sequences,
            unique_base_hex: self.ivs_bases.into_iter().collect(),
            unique_sequence_ids,
        }
    }

    fn finish_coverage(self) -> DocumentFontCoverage {
        let total_chars = self.total_chars;
        let mut unique_text =
            String::with_capacity(self.codepoints.len() * 3 + self.variation_sequences.len() * 6);
        let unique_codepoints_hex: Vec<String> = self
            .codepoints
            .iter()
            .map(|&cp| {
                if let Some(ch) = char::from_u32(cp) {
                    unique_text.push(ch);
                }
                format!("{cp:04X}")
            })
            .collect();
        let unique_variation_sequences: Vec<String> = self
            .variation_sequences
            .iter()
            .map(|&(base, sel)| {
                if let (Some(b), Some(s)) = (char::from_u32(base), char::from_u32(sel)) {
                    unique_text.push(b);
                    unique_text.push(s);
                }
                format!("{base:04X}-{sel:04X}")
            })
            .collect();
        let ivs_analysis = self.finish_ivs();
        DocumentFontCoverage {
            total_chars,
            unique_codepoints_hex,
            unique_variation_sequences,
            unique_text,
            ivs_analysis,
        }
    }
}

/// Analyze plain text for IVS, SVS, CJK Extension B–I, and CJK Compatibility ideographs.
pub fn analyze_ivs_text(text: &str) -> IvsAnalysis {
    let mut acc = CoverageAccumulator::default();
    acc.scan_text(text);
    acc.finish_ivs()
}

/// Extract full-document character and IVS coverage from plain text.
pub fn extract_font_coverage_text(text: &str) -> DocumentFontCoverage {
    let mut acc = CoverageAccumulator::default();
    acc.scan_text(text);
    acc.finish_coverage()
}

/// Analyze raw XML bytes (decoding BOM / declared encoding safely) for IVS / MJ+ characters.
pub fn analyze_ivs_xml(xml_bytes: &[u8]) -> Result<IvsAnalysis, GovXmlError> {
    Ok(extract_font_coverage_xml(xml_bytes)?.ivs_analysis)
}

/// Extract full-document character and IVS coverage from raw XML bytes.
pub fn extract_font_coverage_xml(xml_bytes: &[u8]) -> Result<DocumentFontCoverage, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(xml_bytes, XmlParseOptions::default())?;
    let parsed = prepared.parse_with_options(xml_bytes, XmlParseOptions::default())?;
    let mut acc = CoverageAccumulator::default();
    for node in parsed.doc.descendants() {
        if node.is_text()
            && let Some(text) = node.text()
        {
            acc.scan_text(text);
        }
        if node.is_element() {
            for attr in node.attributes() {
                acc.scan_text(attr.value());
            }
        }
    }
    Ok(acc.finish_coverage())
}

/// Extract full-document character and IVS coverage from rendered HTML (skipping tags,
/// comments, `<style>`, and `<script>` blocks, and decoding numeric/named HTML character
/// references such as `&#x8FBA;&#xE0101;`).
pub fn extract_font_coverage_html(html: &str) -> DocumentFontCoverage {
    let mut acc = CoverageAccumulator::default();
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut raw_tag: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(end_tag) = raw_tag {
            if let Some(rel) = find_ascii_case_insensitive(&html[i..], end_tag) {
                i = i + rel + end_tag.len();
                raw_tag = None;
            } else {
                break;
            }
            continue;
        }
        if bytes[i] == b'<' {
            let end = if html[i..].starts_with("<!--") {
                html[i + 4..]
                    .find("-->")
                    .map(|p| i + 4 + p + 3)
                    .unwrap_or(bytes.len())
            } else {
                html[i..]
                    .find('>')
                    .map(|p| i + p + 1)
                    .unwrap_or(bytes.len())
            };
            let tag_slice = &html[i..end];
            let lower_prefix: String = tag_slice
                .chars()
                .take(10)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if lower_prefix.starts_with("<style")
                && matches!(
                    tag_slice.as_bytes().get(6),
                    Some(b' ' | b'\t' | b'\r' | b'\n' | b'>')
                )
            {
                raw_tag = Some("</style>");
            } else if lower_prefix.starts_with("<script")
                && matches!(
                    tag_slice.as_bytes().get(7),
                    Some(b' ' | b'\t' | b'\r' | b'\n' | b'>')
                )
            {
                raw_tag = Some("</script>");
            }
            i = end;
        } else {
            let next_lt = html[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            let decoded = decode_basic_html_entities(&html[i..next_lt]);
            acc.scan_text(&decoded);
            i = next_lt;
        }
    }

    acc.finish_coverage()
}

fn decode_basic_html_entities(segment: &str) -> String {
    if !segment.contains('&') {
        return segment.to_owned();
    }
    let mut out = String::with_capacity(segment.len());
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = segment[i + 1..].find(';')
            && semi_rel > 0
            && semi_rel <= 12
        {
            let entity = &segment[i + 1..i + 1 + semi_rel];
            let decoded = if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            } else if let Some(dec) = entity.strip_prefix('#') {
                dec.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{00A0}'),
                    _ => None,
                }
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi_rel + 2;
                continue;
            }
        }
        let Some(ch) = segment[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let n = needle.as_bytes();
    let h = haystack.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    for idx in 0..=h.len() - n.len() {
        if h[idx..idx + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(idx);
        }
    }
    None
}
