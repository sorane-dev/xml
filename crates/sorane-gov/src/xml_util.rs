// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal XML escaping and bounded parsing helpers.

use roxmltree::{Document, Node, ParsingOptions};

use crate::error::FilingError;

/// Maximum XML input byte size accepted by bounded parsers (16 MiB).
pub(crate) const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
/// Maximum XML node count accepted by bounded parsers.
pub(crate) const MAX_XML_NODES: u32 = 65_536;
/// Maximum XML element nesting depth accepted by bounded parsers.
pub(crate) const MAX_XML_DEPTH: usize = 128;

/// Parse an XML string with DTDs disabled and bounded byte size, node count, and nesting depth.
pub(crate) fn parse_xml_bounded<'a>(
    xml: &'a str,
    context: &str,
) -> Result<Document<'a>, FilingError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(FilingError::LimitExceeded(format!(
            "{context} exceeds {MAX_XML_BYTES} bytes"
        )));
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
            ..ParsingOptions::default()
        },
    )
    .map_err(|e| FilingError::Xml(format!("failed to parse {context}: {e}")))?;

    let mut stack: Vec<(Node<'_, '_>, usize)> = vec![(doc.root(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return Err(FilingError::LimitExceeded(format!(
                "{context} nesting depth exceeds limit ({MAX_XML_DEPTH})"
            )));
        }
        let next_depth = depth + 1;
        for child in node.children() {
            if child.is_element() {
                stack.push((child, next_depth));
            }
        }
    }
    Ok(doc)
}

/// Escape XML text and double-quoted attribute special characters (`&`, `<`, `>`, `"`, `'`),
/// stripping illegal XML 1.0 control characters.
pub(crate) fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            _ => out.push(ch),
        }
    }
    out
}
