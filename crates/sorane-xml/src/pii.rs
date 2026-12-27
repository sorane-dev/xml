// SPDX-License-Identifier: MIT OR Apache-2.0

//! Client-side Personally Identifiable Information (PII) detection, redaction (墨塗り),
//! and deterministic pseudonymization for Japanese official XML documents.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ir::GovDocument;

/// Category of detected PII / sensitive identifier.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    /// 12-digit Japanese Individual Number (マイナンバー / 個人番号) verified by Ministry of Internal Affairs check digit.
    MyNumber,
    /// 10-digit Basic Pension Number (`XXXX-XXXXXX` / 基礎年金番号).
    BasicPensionNumber,
    /// Email address.
    Email,
    /// Japanese phone number (`0X0-XXXX-XXXX`, `0X-XXXX-XXXX`, etc.).
    PhoneNumber,
    /// Sensitive field value inferred from official document label / element name (氏名, 住所, 生年月日, 口座番号, etc.).
    LabeledPersonalField,
}

impl PiiKind {
    /// Stable uppercase token prefix for deterministic pseudonymization.
    pub const fn token_prefix(self) -> &'static str {
        match self {
            Self::MyNumber => "MYNUMBER",
            Self::BasicPensionNumber => "PENSION_NO",
            Self::Email => "EMAIL",
            Self::PhoneNumber => "PHONE",
            Self::LabeledPersonalField => "PII",
        }
    }
}

/// Redaction strategy applied to detected PII.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    /// Visual black-bar masking (`████████`) for safe viewing and printing.
    #[default]
    Mask,
    /// Deterministic placeholder replacement (`[MYNUMBER_1]`, `[PII_2]`) for AI / WebMCP / server export.
    Pseudonymize,
}

/// Single detected PII finding (never exposes the raw value unless caller already has it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiFinding {
    /// Category of the finding.
    pub kind: PiiKind,
    /// Document field label or XML path where the finding was detected.
    pub location: String,
    /// Replacement token or masked preview.
    pub replacement: String,
}

/// Summary report of PII detection / redaction.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiReport {
    /// Total findings detected.
    pub total_findings: usize,
    /// Counts grouped by [`PiiKind`].
    pub counts_by_kind: BTreeMap<PiiKind, usize>,
    /// Detailed findings list.
    pub findings: Vec<PiiFinding>,
}

/// Verify the official Japanese My Number (個人番号) 12-digit check digit (平成26年総務省令第85号).
pub fn is_valid_my_number(digits_only: &str) -> bool {
    let bytes = digits_only.as_bytes();
    if bytes.len() != 12 || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    // Reject trivial repeated digits like 000000000000
    if bytes.iter().all(|&b| b == bytes[0]) {
        return false;
    }
    let mut sum: u32 = 0;
    for n in 1..=11 {
        let p = (bytes[11 - n] - b'0') as u32;
        let q = if n <= 6 { n as u32 + 1 } else { n as u32 - 5 };
        sum += p * q;
    }
    let rem = sum % 11;
    let check = if rem <= 1 { 0 } else { 11 - rem };
    check == (bytes[11] - b'0') as u32
}

/// Verify the NTA 13-digit Japanese Corporate Number (法人番号) check digit.
pub fn is_valid_corporate_number(digits_only: &str) -> bool {
    let bytes = digits_only.as_bytes();
    if bytes.len() != 13 || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut sum: u32 = 0;
    for i in 1..=12 {
        let p = (bytes[13 - i] - b'0') as u32;
        let q = if i % 2 == 1 { 1 } else { 2 };
        sum += p * q;
    }
    let check = 9 - (sum % 9);
    check == (bytes[0] - b'0') as u32
}

const SENSITIVE_LABEL_HINTS: &[&str] = &[
    "個人番号",
    "マイナンバー",
    "基礎年金番号",
    "被保険者番号",
    "患者氏名",
    "被保険者氏名",
    "納税者氏名",
    "口座番号",
    "生年月日",
    "住所",
    "所有者住所",
    "使用者住所",
    "電話番号",
];

fn is_sensitive_label(label: &str) -> bool {
    SENSITIVE_LABEL_HINTS
        .iter()
        .any(|hint| label.contains(hint))
}

#[derive(Default)]
struct RedactorState {
    mode: RedactionMode,
    counters: BTreeMap<PiiKind, usize>,
    token_map: BTreeMap<(PiiKind, String), String>,
    report: PiiReport,
}

impl RedactorState {
    fn new(mode: RedactionMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    fn redact_value(&mut self, kind: PiiKind, raw: &str, location: &str) -> String {
        let replacement = match self.mode {
            RedactionMode::Mask => match kind {
                PiiKind::MyNumber => "████████████".to_owned(),
                PiiKind::BasicPensionNumber => "████-██████".to_owned(),
                PiiKind::Email => "[REDACTED_EMAIL]".to_owned(),
                PiiKind::PhoneNumber => "███-████-████".to_owned(),
                PiiKind::LabeledPersonalField => "██████".to_owned(),
            },
            RedactionMode::Pseudonymize => {
                let key = (kind, raw.to_owned());
                if let Some(existing) = self.token_map.get(&key) {
                    existing.clone()
                } else {
                    let count = self.counters.entry(kind).or_insert(0);
                    *count += 1;
                    let tok = format!("[{}_{}]", kind.token_prefix(), *count);
                    self.token_map.insert(key, tok.clone());
                    tok
                }
            }
        };
        self.report.total_findings += 1;
        *self.report.counts_by_kind.entry(kind).or_insert(0) += 1;
        self.report.findings.push(PiiFinding {
            kind,
            location: location.to_owned(),
            replacement: replacement.clone(),
        });
        replacement
    }

    fn redact_text_segment(&mut self, text: &str, location: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            // 1. Check email pattern starting at an ASCII email char
            if is_email_local(bytes[i])
                && (i == 0 || !is_email_local(bytes[i - 1]))
                && let Some(end) = match_email(text, i)
            {
                let rep = self.redact_value(PiiKind::Email, &text[i..end], location);
                out.push_str(&rep);
                i = end;
                continue;
            }

            // 2. Check digit sequences (My Number, Basic Pension Number, JP Phone Number)
            if bytes[i].is_ascii_digit()
                && (i == 0 || !bytes[i - 1].is_ascii_digit())
                && let Some((end, kind)) = match_digit_pii(text, i)
            {
                let rep = self.redact_value(kind, &text[i..end], location);
                out.push_str(&rep);
                i = end;
                continue;
            }

            let Some(ch) = text[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn match_email(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut j = start;
    while j < bytes.len() && is_email_local(bytes[j]) {
        j += 1;
    }
    if j == start || j >= bytes.len() || bytes[j] != b'@' {
        return None;
    }
    let domain_start = j + 1;
    j = domain_start;
    let mut saw_dot = false;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'.')) {
        if bytes[j] == b'.' {
            saw_dot = true;
        }
        j += 1;
    }
    if saw_dot && j > domain_start + 2 && bytes[j - 1].is_ascii_alphabetic() {
        Some(j)
    } else {
        None
    }
}

fn match_digit_pii(text: &str, start: usize) -> Option<(usize, PiiKind)> {
    let bytes = text.as_bytes();
    let mut end = start;
    let mut digits = String::new();
    let mut hyphen_positions = Vec::new();
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'-') {
        if bytes[end] == b'-' {
            if hyphen_positions.last() == Some(&digits.len()) || digits.is_empty() {
                break;
            }
            hyphen_positions.push(digits.len());
        } else {
            digits.push(bytes[end] as char);
        }
        end += 1;
        if digits.len() > 13 {
            break;
        }
    }
    while end > start && bytes[end - 1] == b'-' {
        end -= 1;
        hyphen_positions.pop();
    }
    // Must not be part of a longer number
    if end < bytes.len() && bytes[end].is_ascii_digit() {
        return None;
    }

    // 1. Japanese phone numbers (`0X0-XXXX-XXXX`, `0X-XXXX-XXXX`, etc.)
    if digits.starts_with('0') && matches!(digits.len(), 10 | 11) && hyphen_positions.len() == 2 {
        return Some((end, PiiKind::PhoneNumber));
    }

    // 2. Basic Pension Number (`XXXX-XXXXXX`, 10 digits with single hyphen after 4th digit)
    if digits.len() == 10 && hyphen_positions == [4] {
        return Some((end, PiiKind::BasicPensionNumber));
    }

    // 3. My Number (12 digits, optional 4-4-4 hyphens, verified by check digit)
    if digits.len() == 12
        && (hyphen_positions.is_empty() || hyphen_positions == [4, 8])
        && is_valid_my_number(&digits)
    {
        return Some((end, PiiKind::MyNumber));
    }

    None
}

/// Detect and redact PII in plain text.
pub fn redact_text(text: &str, mode: RedactionMode) -> (String, PiiReport) {
    let mut state = RedactorState::new(mode);
    let redacted = state.redact_text_segment(text, "text");
    (redacted, state.report)
}

/// Detect PII in a structured [`GovDocument`] without modifying it.
pub fn detect_pii_in_document(doc: &GovDocument) -> PiiReport {
    let (_, report) = redact_document(doc, RedactionMode::Mask);
    report
}

/// Return a redacted or pseudonymized copy of a [`GovDocument`] alongside its [`PiiReport`].
pub fn redact_document(doc: &GovDocument, mode: RedactionMode) -> (GovDocument, PiiReport) {
    let mut state = RedactorState::new(mode);
    let mut out = doc.clone();

    for kv in &mut out.metadata {
        let loc = format!("metadata:{}", kv.label);
        if is_sensitive_label(&kv.label) && !kv.value.trim().is_empty() {
            kv.value = state.redact_value(PiiKind::LabeledPersonalField, &kv.value, &loc);
        } else {
            kv.value = state.redact_text_segment(&kv.value, &loc);
        }
    }

    for section in &mut out.sections {
        let sensitive_cols: Vec<bool> = section
            .headers
            .iter()
            .map(|h| is_sensitive_label(h))
            .collect();
        for (row_idx, row) in section.rows.iter_mut().enumerate() {
            for (col_idx, cell) in row.iter_mut().enumerate() {
                let loc = format!("section:{}:r{}:c{}", section.title, row_idx, col_idx);
                if sensitive_cols.get(col_idx).copied().unwrap_or(false) && !cell.trim().is_empty()
                {
                    *cell = state.redact_value(PiiKind::LabeledPersonalField, cell, &loc);
                } else {
                    *cell = state.redact_text_segment(cell, &loc);
                }
            }
        }
    }

    for field in &mut out.fields {
        let loc = field
            .source_path
            .as_deref()
            .unwrap_or(field.path.as_str())
            .to_owned();
        if is_sensitive_label(&field.path) && !field.value.trim().is_empty() {
            field.value = state.redact_value(PiiKind::LabeledPersonalField, &field.value, &loc);
        } else {
            field.value = state.redact_text_segment(&field.value, &loc);
        }
    }

    (out, state.report)
}

/// Redact PII inside HTML text nodes while leaving tags, attributes, comments, `<style>`,
/// and `<script>` blocks untouched.
pub fn redact_html(html: &str, mode: RedactionMode) -> (String, PiiReport) {
    let mut state = RedactorState::new(mode);
    let mut out = String::with_capacity(html.len());
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut raw_tag: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(end_tag) = raw_tag {
            if let Some(rel) = find_ascii_ci(&html[i..], end_tag) {
                let stop = i + rel + end_tag.len();
                out.push_str(&html[i..stop]);
                i = stop;
                raw_tag = None;
            } else {
                out.push_str(&html[i..]);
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
            out.push_str(tag_slice);
            let lower: String = tag_slice
                .chars()
                .take(10)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if lower.starts_with("<style") {
                raw_tag = Some("</style>");
            } else if lower.starts_with("<script") {
                raw_tag = Some("</script>");
            }
            i = end;
        } else {
            let next_lt = html[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            let redacted = state.redact_text_segment(&html[i..next_lt], "html");
            out.push_str(&redacted);
            i = next_lt;
        }
    }

    (out, state.report)
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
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
