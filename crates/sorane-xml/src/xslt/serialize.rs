// SPDX-License-Identifier: MIT OR Apache-2.0

//! Result-tree serializer for HTML (non-void empty elements explicitly closed), XML, and Text.

use crate::{error::GovXmlError, xml_util::escape_xml, xslt::OutputMethod};

/// Result-tree node produced by the XSLT 1.0 evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutNode {
    /// Output element with ordered attributes and child nodes.
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
        children: Vec<OutNode>,
    },
    /// Output text node with optional `disable-output-escaping`.
    Text {
        text: String,
        disable_escaping: bool,
    },
    /// Output XML/HTML comment.
    Comment(String),
    /// Output XML/HTML processing instruction (`<?target data?>`).
    ProcessingInstruction { target: String, data: String },
}

const HTML_VOID_ELEMENTS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

const HTML_RAW_TEXT_ELEMENTS: &[&str] = &["style", "script"];

/// Determine the effective output method when `xsl:output` omits `method`.
pub fn detect_output_method(explicit: Option<OutputMethod>, nodes: &[OutNode]) -> OutputMethod {
    if let Some(m) = explicit {
        return m;
    }
    for node in nodes {
        match node {
            OutNode::Element { tag, .. } => {
                return if tag.eq_ignore_ascii_case("html") {
                    OutputMethod::Html
                } else {
                    OutputMethod::Xml
                };
            }
            OutNode::Text { text, .. } if text.trim().is_empty() => continue,
            OutNode::Comment(_) | OutNode::ProcessingInstruction { .. } => continue,
            OutNode::Text { .. } => return OutputMethod::Xml,
        }
    }
    OutputMethod::Xml
}

/// Serialize a result tree according to `method`, enforcing `max_output_bytes`.
pub fn serialize_nodes(
    nodes: &[OutNode],
    method: OutputMethod,
    max_output_bytes: usize,
) -> Result<String, GovXmlError> {
    serialize_nodes_with_doctype(nodes, method, None, None, max_output_bytes)
}

fn is_valid_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_alphabetic()
        || first == '_'
        || (!first.is_ascii() && !first.is_control() && !first.is_whitespace());
    if !first_ok {
        return false;
    }
    chars.all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | ':')
            || (!c.is_ascii() && !c.is_control() && !c.is_whitespace())
    })
}

const ALLOWED_HTML_DOCTYPE_SYSTEM_URIS: &[&str] = &[
    "http://www.w3.org/tr/html4/strict.dtd",
    "http://www.w3.org/tr/html4/loose.dtd",
    "http://www.w3.org/tr/html4/frameset.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-strict.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-transitional.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-frameset.dtd",
    "http://www.w3.org/tr/xhtml11/dtd/xhtml11.dtd",
];

fn is_safe_doctype_literal(s: &str) -> bool {
    !s.chars()
        .any(|c| matches!(c, '"' | '\'' | '<' | '>' | '[' | ']') || c.is_control())
}

const MAX_SERIALIZE_DEPTH: usize = 128;

fn is_allowed_doctype_system(method: OutputMethod, sys_id: &str) -> bool {
    let trimmed = sys_id.trim();
    if trimmed.is_empty() {
        return true;
    }
    if method == OutputMethod::Html
        && ALLOWED_HTML_DOCTYPE_SYSTEM_URIS.contains(&trimmed.to_ascii_lowercase().as_str())
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%3a")
    {
        return false;
    }
    let pct1 = crate::xml_util::decode_percent_ascii_for_check(trimmed);
    let pct2 = crate::xml_util::decode_percent_ascii_for_check(&pct1);
    for candidate in [trimmed, pct1.as_str(), pct2.as_str()] {
        if candidate.chars().any(char::is_control)
            || candidate.starts_with("//")
            || candidate.starts_with('/')
            || candidate.starts_with('\\')
            || candidate.split(['/', '\\']).any(|seg| seg == "..")
        {
            return false;
        }
        let slash_norm = candidate.replace('\\', "/");
        let mut norm_parts: Vec<&str> = Vec::new();
        for seg in slash_norm.split('/') {
            if !seg.is_empty() && seg != "." {
                norm_parts.push(seg);
            }
        }
        let joined = norm_parts.join("/");
        for check in [candidate, joined.as_str()] {
            let b = check.as_bytes();
            if b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'/' | b'\\')
            {
                return false;
            }
            let compact: String = check
                .chars()
                .filter(|c| !c.is_whitespace() && !c.is_control())
                .collect();
            if let Some((scheme, _)) = compact.split_once(':') {
                let sb = scheme.as_bytes();
                if !sb.is_empty()
                    && sb[0].is_ascii_alphabetic()
                    && sb[1..]
                        .iter()
                        .all(|&ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-' | b'.'))
                {
                    return false;
                }
            }
        }
    }
    true
}

fn sanitize_comment_body(body: &str) -> String {
    let mut s = body.to_owned();
    while s.contains("--") {
        s = s.replace("--", "- -");
    }
    if s.starts_with('>') || s.starts_with('-') {
        s.insert(0, ' ');
    }
    if s.ends_with('-') {
        s.push(' ');
    }
    s
}

fn sanitize_html_raw_text(text: &str, raw_tag: &str) -> String {
    // Neutralize `</` so raw text cannot prematurely close `<style>` / `<script>` elements.
    let mut out = text.replace("</", "<\\/");
    if raw_tag == "script" {
        // Also neutralize HTML5 script-data escaped comment openers inside `<script>`.
        out = out.replace("<!--", "<\\!--");
    }
    out
}

/// Serialize a result tree with an optional explicit `<!DOCTYPE ...>` declaration from `xsl:output`.
///
/// When both `doctype_public` and `doctype_system` are `None`, no DOCTYPE is emitted so legacy
/// HTML forms preserve Quirks Mode.
pub fn serialize_nodes_with_doctype(
    nodes: &[OutNode],
    method: OutputMethod,
    doctype_public: Option<&str>,
    doctype_system: Option<&str>,
    max_output_bytes: usize,
) -> Result<String, GovXmlError> {
    let mut out = String::new();
    if matches!(method, OutputMethod::Html | OutputMethod::Xml)
        && (doctype_public.is_some() || doctype_system.is_some())
        && let Some(root_tag) = nodes.iter().find_map(|n| match n {
            OutNode::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        })
    {
        if !is_valid_xml_name(root_tag) {
            return Err(GovXmlError::Xslt(format!(
                "invalid XML element name in DOCTYPE: '{root_tag}'"
            )));
        }
        if let Some(pub_id) = doctype_public
            && !is_safe_doctype_literal(pub_id)
        {
            return Err(GovXmlError::Xslt(
                "invalid characters in xsl:output doctype-public".into(),
            ));
        }
        if let Some(sys_id) = doctype_system {
            if !is_safe_doctype_literal(sys_id) {
                return Err(GovXmlError::Xslt(
                    "invalid characters in xsl:output doctype-system".into(),
                ));
            }
            if !is_allowed_doctype_system(method, sys_id) {
                return Err(GovXmlError::Xslt(
                    "disallowed external or traversal URI in xsl:output doctype-system".into(),
                ));
            }
        }
        let decl = match (doctype_public, doctype_system) {
            (Some(pub_id), Some(sys_id)) => {
                format!("<!DOCTYPE {root_tag} PUBLIC \"{pub_id}\" \"{sys_id}\">\n")
            }
            (Some(pub_id), None) => format!("<!DOCTYPE {root_tag} PUBLIC \"{pub_id}\">\n"),
            (None, Some(sys_id)) => format!("<!DOCTYPE {root_tag} SYSTEM \"{sys_id}\">\n"),
            (None, None) => String::new(),
        };
        push_checked(&mut out, &decl, max_output_bytes)?;
    }
    match method {
        OutputMethod::Text => {
            for node in nodes {
                write_text_only(node, &mut out, max_output_bytes, 0)?;
            }
        }
        OutputMethod::Html => {
            for node in nodes {
                write_html(node, &mut out, None, max_output_bytes, 0)?;
            }
        }
        OutputMethod::Xml => {
            for node in nodes {
                write_xml(node, &mut out, max_output_bytes, 0)?;
            }
        }
    }
    Ok(out)
}

fn push_checked(out: &mut String, s: &str, limit: usize) -> Result<(), GovXmlError> {
    if out.len().saturating_add(s.len()) > limit {
        return Err(GovXmlError::SizeLimit(format!(
            "XSLT output exceeds {limit} bytes"
        )));
    }
    out.push_str(s);
    Ok(())
}

fn is_valid_pi_target(target: &str) -> bool {
    is_valid_xml_name(target) && !target.contains(':') && !target.eq_ignore_ascii_case("xml")
}

fn sanitize_pi_data(data: &str) -> String {
    data.replace("?>", "? >")
}

fn write_text_only(
    node: &OutNode,
    out: &mut String,
    limit: usize,
    depth: usize,
) -> Result<(), GovXmlError> {
    if depth > MAX_SERIALIZE_DEPTH {
        return Err(GovXmlError::Xslt(format!(
            "XSLT output nesting depth exceeded ({MAX_SERIALIZE_DEPTH})"
        )));
    }
    match node {
        OutNode::Text { text, .. } => push_checked(out, text, limit)?,
        OutNode::Element { children, .. } => {
            for child in children {
                write_text_only(child, out, limit, depth + 1)?;
            }
        }
        OutNode::Comment(_) | OutNode::ProcessingInstruction { .. } => {}
    }
    Ok(())
}

fn write_html(
    node: &OutNode,
    out: &mut String,
    raw_text_tag: Option<&str>,
    limit: usize,
    depth: usize,
) -> Result<(), GovXmlError> {
    if depth > MAX_SERIALIZE_DEPTH {
        return Err(GovXmlError::Xslt(format!(
            "XSLT output nesting depth exceeded ({MAX_SERIALIZE_DEPTH})"
        )));
    }
    match node {
        OutNode::Text {
            text,
            disable_escaping,
        } => {
            if let Some(raw_tag) = raw_text_tag {
                push_checked(out, &sanitize_html_raw_text(text, raw_tag), limit)?;
            } else if *disable_escaping {
                push_checked(out, text, limit)?;
            } else {
                push_checked(out, &escape_html_text(text), limit)?;
            }
        }
        OutNode::Comment(body) => {
            push_checked(out, "<!--", limit)?;
            push_checked(out, &sanitize_comment_body(body), limit)?;
            push_checked(out, "-->", limit)?;
        }
        OutNode::ProcessingInstruction { target, data } => {
            if !is_valid_pi_target(target) {
                return Err(GovXmlError::Xslt(format!(
                    "invalid XSLT processing-instruction target: '{target}'"
                )));
            }
            push_checked(out, "<?", limit)?;
            push_checked(out, target, limit)?;
            if !data.is_empty() {
                push_checked(out, " ", limit)?;
                push_checked(out, &data.replace('>', " "), limit)?;
            }
            push_checked(out, ">", limit)?;
        }
        OutNode::Element {
            tag,
            attrs,
            children,
        } => {
            if !is_valid_xml_name(tag) {
                return Err(GovXmlError::Xslt(format!(
                    "invalid XSLT output element name: '{tag}'"
                )));
            }
            let lower = tag.to_ascii_lowercase();
            push_checked(out, "<", limit)?;
            push_checked(out, tag, limit)?;
            for (k, v) in attrs {
                if !is_valid_xml_name(k) {
                    return Err(GovXmlError::Xslt(format!(
                        "invalid XSLT output attribute name: '{k}'"
                    )));
                }
                push_checked(out, " ", limit)?;
                push_checked(out, k, limit)?;
                push_checked(out, "=\"", limit)?;
                push_checked(out, &escape_html_attr(v), limit)?;
                push_checked(out, "\"", limit)?;
            }
            push_checked(out, ">", limit)?;
            if HTML_VOID_ELEMENTS.contains(&lower.as_str()) {
                return Ok(());
            }
            let raw_child = HTML_RAW_TEXT_ELEMENTS
                .contains(&lower.as_str())
                .then_some(lower.as_str());
            for child in children {
                write_html(child, out, raw_child, limit, depth + 1)?;
            }
            // Non-void empty elements (e.g. <span>, <td>, <div>) always emit explicit closing tags.
            push_checked(out, "</", limit)?;
            push_checked(out, tag, limit)?;
            push_checked(out, ">", limit)?;
        }
    }
    Ok(())
}

fn write_xml(
    node: &OutNode,
    out: &mut String,
    limit: usize,
    depth: usize,
) -> Result<(), GovXmlError> {
    if depth > MAX_SERIALIZE_DEPTH {
        return Err(GovXmlError::Xslt(format!(
            "XSLT output nesting depth exceeded ({MAX_SERIALIZE_DEPTH})"
        )));
    }
    match node {
        OutNode::Text {
            text,
            disable_escaping,
        } => {
            if *disable_escaping {
                push_checked(out, text, limit)?;
            } else {
                push_checked(out, &escape_xml_text(text), limit)?;
            }
        }
        OutNode::Comment(body) => {
            push_checked(out, "<!--", limit)?;
            push_checked(out, &sanitize_comment_body(body), limit)?;
            push_checked(out, "-->", limit)?;
        }
        OutNode::ProcessingInstruction { target, data } => {
            if !is_valid_pi_target(target) {
                return Err(GovXmlError::Xslt(format!(
                    "invalid XSLT processing-instruction target: '{target}'"
                )));
            }
            push_checked(out, "<?", limit)?;
            push_checked(out, target, limit)?;
            if !data.is_empty() {
                push_checked(out, " ", limit)?;
                push_checked(out, &sanitize_pi_data(data), limit)?;
            }
            push_checked(out, "?>", limit)?;
        }
        OutNode::Element {
            tag,
            attrs,
            children,
        } => {
            if !is_valid_xml_name(tag) {
                return Err(GovXmlError::Xslt(format!(
                    "invalid XSLT output element name: '{tag}'"
                )));
            }
            push_checked(out, "<", limit)?;
            push_checked(out, tag, limit)?;
            for (k, v) in attrs {
                if !is_valid_xml_name(k) {
                    return Err(GovXmlError::Xslt(format!(
                        "invalid XSLT output attribute name: '{k}'"
                    )));
                }
                push_checked(out, " ", limit)?;
                push_checked(out, k, limit)?;
                push_checked(out, "=\"", limit)?;
                push_checked(out, &escape_xml(v), limit)?;
                push_checked(out, "\"", limit)?;
            }
            if children.is_empty() {
                push_checked(out, "/>", limit)?;
            } else {
                push_checked(out, ">", limit)?;
                for child in children {
                    write_xml(child, out, limit, depth + 1)?;
                }
                push_checked(out, "</", limit)?;
                push_checked(out, tag, limit)?;
                push_checked(out, ">", limit)?;
            }
        }
    }
    Ok(())
}

fn escape_html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn escape_html_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Concatenate the plain-text content of a result-tree node list (skipping comments and PIs).
pub(crate) fn nodes_plain_text(nodes: &[OutNode]) -> String {
    let mut out = String::new();
    let mut stack: Vec<&OutNode> = nodes.iter().rev().collect();
    while let Some(node) = stack.pop() {
        match node {
            OutNode::Text { text, .. } => out.push_str(text),
            OutNode::Element { children, .. } => {
                for child in children.iter().rev() {
                    stack.push(child);
                }
            }
            OutNode::Comment(_) | OutNode::ProcessingInstruction { .. } => {}
        }
    }
    out
}
