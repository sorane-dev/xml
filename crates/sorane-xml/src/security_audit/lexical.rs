// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw-byte and lexical XML security scanning (DOCTYPE, DTD entities, XSLT PIs, Billion Laughs).

use super::{
    SecurityFinding, SecurityFindingCode, dom::is_external_or_traversal_uri, finding,
    truncated_snippet,
};

pub(super) fn lexical_scan(xml: &str, findings: &mut Vec<SecurityFinding>) {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut entity_count = 0usize;
    let mut entity_refs_other = false;
    let mut line = 1usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            let end = find_bytes(bytes, i + 9, b"]]>").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<?xml-stylesheet") {
            let end = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            let pi = &xml[i..end];
            if let Some(raw_href) = extract_attr_value(pi, "href") {
                let decoded_href = crate::xml_util::decode_xml_char_refs(&raw_href);
                if decoded_href.chars().any(char::is_control)
                    || is_external_or_traversal_uri(&decoded_href)
                {
                    findings.push(finding(
                        SecurityFindingCode::ExternalStylesheetPi,
                        format!(
                            "xml-stylesheet PI references external or traversal URI '{decoded_href}'"
                        ),
                        Some(format!("line {line}")),
                        Some(truncated_snippet(pi, 160)),
                    ));
                }
            }
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!doctype") {
            let decl_start = i;
            let decl_line = line;
            let (end, has_internal_subset) = scan_doctype(bytes, i);
            let decl = &xml[decl_start..end];
            let has_external = has_keyword_outside_quotes(decl, "SYSTEM")
                || has_keyword_outside_quotes(decl, "PUBLIC");
            if has_external {
                findings.push(finding(
                    SecurityFindingCode::DoctypeExternalSystem,
                    "DOCTYPE declaration references an external SYSTEM or PUBLIC DTD".into(),
                    Some(format!("line {decl_line}")),
                    Some(truncated_snippet(decl, 180)),
                ));
            }
            if has_internal_subset {
                findings.push(finding(
                    SecurityFindingCode::DoctypeInternalSubset,
                    "DOCTYPE declaration contains an internal DTD subset [...]".into(),
                    Some(format!("line {decl_line}")),
                    Some(truncated_snippet(decl, 180)),
                ));
                // Also scan entity declarations inside the internal subset.
                scan_entities_in_slice(
                    &xml[decl_start..end],
                    decl_line,
                    &mut entity_count,
                    &mut entity_refs_other,
                    findings,
                );
            }
            line += bytes[decl_start..end]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!entity") {
            let end = scan_markup_decl_end(bytes, i + 8);
            let decl = &xml[i..end];
            record_entity_decl(
                decl,
                line,
                &mut entity_count,
                &mut entity_refs_other,
                findings,
            );
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        i += 1;
    }

    if (entity_count >= 2 && entity_refs_other) || entity_count >= 4 {
        findings.push(finding(
            SecurityFindingCode::EntityExpansionRisk,
            format!(
                "detected {entity_count} entity declarations with potential nested expansion (Billion Laughs / blowup DoS risk)"
            ),
            Some("dtd".into()),
            None,
        ));
    } else if entity_count >= 1 {
        let ref_count = count_non_predefined_entity_refs(xml);
        if ref_count >= 10 {
            findings.push(finding(
                SecurityFindingCode::EntityExpansionRisk,
                format!(
                    "detected {entity_count} entity declaration(s) referenced {ref_count} times (quadratic blowup DoS risk)"
                ),
                Some("dtd".into()),
                None,
            ));
        }
    }
}

fn count_non_predefined_entity_refs(s: &str) -> usize {
    let mut count = 0usize;
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        let after = &rest[pos + 1..];
        let Some(semi) = after.find(';') else {
            break;
        };
        let name = &after[..semi];
        if !name.is_empty()
            && !name.starts_with('#')
            && !matches!(name, "amp" | "lt" | "gt" | "quot" | "apos")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            count += 1;
        }
        rest = &after[semi + 1..];
    }
    count
}

fn scan_entities_in_slice(
    slice: &str,
    base_line: usize,
    entity_count: &mut usize,
    entity_refs_other: &mut bool,
    findings: &mut Vec<SecurityFinding>,
) {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    let mut line = base_line;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            let end = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!entity") {
            let end = scan_markup_decl_end(bytes, i + 8);
            record_entity_decl(
                &slice[i..end],
                line,
                entity_count,
                entity_refs_other,
                findings,
            );
            line += bytes[i..end].iter().filter(|&&b| b == b'\n').count();
            i = end;
            continue;
        }
        i += 1;
    }
}

fn record_entity_decl(
    decl: &str,
    line: usize,
    entity_count: &mut usize,
    entity_refs_other: &mut bool,
    findings: &mut Vec<SecurityFinding>,
) {
    *entity_count += 1;
    let after_kw = decl.get(8..).unwrap_or("").trim_start();
    let is_param = after_kw.starts_with('%')
        && after_kw
            .as_bytes()
            .get(1)
            .is_some_and(u8::is_ascii_whitespace);
    if is_param {
        findings.push(finding(
            SecurityFindingCode::ParameterEntityDeclaration,
            "parameter entity declaration (<!ENTITY % ...>) is a blind/OOB XXE vector".into(),
            Some(format!("line {line}")),
            Some(truncated_snippet(decl, 160)),
        ));
    }
    if has_keyword_outside_quotes(decl, "SYSTEM") || has_keyword_outside_quotes(decl, "PUBLIC") {
        findings.push(finding(
            SecurityFindingCode::ExternalEntityDeclaration,
            "external entity declaration references an external SYSTEM or PUBLIC resource".into(),
            Some(format!("line {line}")),
            Some(truncated_snippet(decl, 160)),
        ));
    }
    if quoted_values_reference_named_entity(decl) {
        *entity_refs_other = true;
    }
}

fn quoted_values_reference_named_entity(decl: &str) -> bool {
    let bytes = decl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let val = &decl[start..i];
            if contains_non_predefined_entity_ref(val) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_non_predefined_entity_ref(s: &str) -> bool {
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        let after = &rest[pos + 1..];
        let Some(semi) = after.find(';') else {
            break;
        };
        let name = &after[..semi];
        if !name.is_empty()
            && !name.starts_with('#')
            && !matches!(name, "amp" | "lt" | "gt" | "quot" | "apos")
        {
            return true;
        }
        rest = &after[semi + 1..];
    }
    // Parameter entity references inside entity values (e.g., %pe;)
    let mut rest = s;
    while let Some(pos) = rest.find('%') {
        let after = &rest[pos + 1..];
        if let Some(semi) = after.find(';')
            && semi > 0
            && after[..semi]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return true;
        }
        rest = after;
    }
    false
}

pub(super) fn extract_attr_value(tag_or_pi: &str, name: &str) -> Option<String> {
    let bytes = tag_or_pi.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let key = &tag_or_pi[start..i];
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
        let Some(&q @ (b'"' | b'\'')) = bytes.get(i) else {
            continue;
        };
        i += 1;
        let vstart = i;
        while i < bytes.len() && bytes[i] != q {
            i += 1;
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(tag_or_pi[vstart..i].to_owned());
        }
        if i < bytes.len() {
            i += 1;
        }
    }
    None
}

fn scan_doctype(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut i = start + 9;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut has_subset = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            i = find_bytes(bytes, i + 4, b"-->").map_or(bytes.len(), |p| p + 3);
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            i = find_bytes(bytes, i + 2, b"?>").map_or(bytes.len(), |p| p + 2);
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => {
                bracket_depth += 1;
                has_subset = true;
            }
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if bracket_depth == 0 => return (i + 1, has_subset),
            _ => {}
        }
        i += 1;
    }
    (bytes.len(), has_subset)
}

fn scan_markup_decl_end(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn has_keyword_outside_quotes(decl: &str, keyword: &str) -> bool {
    let bytes = decl.as_bytes();
    let kw = keyword.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            _ if bracket_depth == 0
                && i + kw.len() <= bytes.len()
                && bytes[i..i + kw.len()].eq_ignore_ascii_case(kw) =>
            {
                let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let next = i + kw.len();
                let next_ok = next == bytes.len()
                    || bytes[next].is_ascii_whitespace()
                    || matches!(bytes[next], b'>' | b'[');
                if prev_ok && next_ok {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_bytes(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}
