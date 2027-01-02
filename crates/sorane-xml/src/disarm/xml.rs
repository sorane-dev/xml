// SPDX-License-Identifier: MIT OR Apache-2.0

//! XML Content Disarm and Reconstruction (CDR) serializer and active-content stripper.

use std::fmt::Write as _;

use roxmltree::{Node, NodeType};

use super::{
    DisarmAction, DisarmActionKind, DisarmOptions, DisarmReport, DisarmedXml, SVG_NS, XLINK_NS,
    XML_NS, sha256_hex,
    svg::{reconstruct_svg_node, sanitize_svg_css},
};
use crate::{
    error::GovXmlError,
    security_audit::{
        SecurityFindingCode, XmlSecurityAuditOptions, audit_xml_security_with_options,
    },
    xml_util::{
        PreparedXml, XMLDSIG_NS, escape_xml, extract_stylesheet_href, strip_external_doctype,
    },
};

const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
const XINCLUDE_2003_NS: &str = "http://www.w3.org/2003/XInclude";
const XHTML_NS: &str = "http://www.w3.org/1999/xhtml";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const XMLDSIG_XSLT_ALG: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";

const DANGEROUS_XSLT_NS_PREFIXES: &[&str] = &[
    "urn:schemas-microsoft-com:xslt",
    "http://xml.apache.org/xalan",
    "http://xml.apache.org/xslt/java",
    "http://saxon.sf.net",
    "https://saxon.sf.net",
    "http://icl.com/saxon",
    "http://php.net/xsl",
    "https://php.net/xsl",
    "http://exslt.org/common",
    "http://exslt.org/dynamic",
    "http://exslt.org/functions",
    "http://xmlsoft.org/xslt",
    "http://www.jclark.com/xt",
    "http://www.oracle.com/xsl/transform/java",
    "http://www.ibm.com/xmlns/prod/xltxe-j/ext",
    "java:",
];

const ALLOWED_HTML_DOCTYPE_SYSTEM_URIS: &[&str] = &[
    "http://www.w3.org/tr/html4/strict.dtd",
    "http://www.w3.org/tr/html4/loose.dtd",
    "http://www.w3.org/tr/html4/frameset.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-strict.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-transitional.dtd",
    "http://www.w3.org/tr/xhtml1/dtd/xhtml1-frameset.dtd",
    "http://www.w3.org/tr/xhtml11/dtd/xhtml11.dtd",
];

fn is_allowed_html_doctype_system(sys_id: &str) -> bool {
    let lower = sys_id.trim().to_ascii_lowercase();
    ALLOWED_HTML_DOCTYPE_SYSTEM_URIS.contains(&lower.as_str())
}

/// Disarm and reconstruct an untrusted XML (or SVG) payload into clean UTF-8 XML.
///
/// Rejects inputs with internal DTD subsets / entity declarations (`allow_dtd = false`) or
/// unsafe encodings such as UTF-7, strips external-only `<!DOCTYPE ...>` declarations, XInclude,
/// dangerous XSLT extensions, external schema locations, external `xml:base`, disallowed PIs,
/// and (when root is `<svg>`) applies strict SVG element/attribute/URI allowlisting.
pub fn disarm_xml(data: &[u8], options: &DisarmOptions) -> Result<DisarmedXml, GovXmlError> {
    disarm_xml_inner(data, options, false)
}

/// Disarm and reconstruct an untrusted SVG document using strict SVG element/attribute/URI
/// allowlisting.
pub fn disarm_svg(data: &[u8], options: &DisarmOptions) -> Result<DisarmedXml, GovXmlError> {
    disarm_xml_inner(data, options, true)
}

fn disarm_xml_inner(
    data: &[u8],
    options: &DisarmOptions,
    force_svg: bool,
) -> Result<DisarmedXml, GovXmlError> {
    let input_sha256 = sha256_hex(data);
    let audit_opts = XmlSecurityAuditOptions {
        max_bytes: options.xml_options.max_bytes,
        max_nodes: options.xml_options.max_nodes,
        ..XmlSecurityAuditOptions::default()
    };
    let input_audit = audit_xml_security_with_options(data, &audit_opts);

    // Hard-block obfuscated UTF-7 or encoding-mismatch payloads before decoding/parsing.
    if input_audit
        .findings
        .iter()
        .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
    {
        return Err(GovXmlError::Encoding(
            "blocked unsafe XML encoding during CDR disarm".into(),
        ));
    }

    // Respect caller's XmlParseOptions (defaults to StripExternal for e-Gov compatibility;
    // internal DTD subsets / entities are always rejected by `roxmltree` with `allow_dtd = false`).
    let parse_opts = options.xml_options;
    let prepared = PreparedXml::from_bytes_with_options(data, parse_opts)?;
    let parsed = prepared.parse_with_options(data, parse_opts)?;

    let mut actions = Vec::new();
    if matches!(
        strip_external_doctype(&prepared.text),
        std::borrow::Cow::Owned(_)
    ) {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: "CDR-XML-DOCTYPE".into(),
            location: Some("prolog".into()),
            detail: "stripped external <!DOCTYPE> declaration".into(),
        });
    }

    let root = parsed.root();
    let is_svg = force_svg
        || root.tag_name().name().eq_ignore_ascii_case("svg")
        || root.tag_name().namespace() == Some(SVG_NS);
    let is_xslt = root.tag_name().namespace() == Some(XSLT_NS)
        || (matches!(root.tag_name().name(), "stylesheet" | "transform")
            && root.namespaces().any(|ns| ns.uri() == XSLT_NS))
        || parsed.doc.descendants().any(|n| {
            n.is_element()
                && (n.tag_name().namespace() == Some(XSLT_NS)
                    || n.attributes().any(|a| a.namespace() == Some(XSLT_NS)))
        });
    if force_svg && !root.tag_name().name().eq_ignore_ascii_case("svg") {
        return Err(GovXmlError::XmlParse(
            "expected <svg> root element for disarm_svg".into(),
        ));
    }

    let signature_present = parsed.doc.descendants().any(|n| {
        n.is_element()
            && n.tag_name().name() == "Signature"
            && n.tag_name().namespace().is_none_or(|ns| ns == XMLDSIG_NS)
    });

    let mut out = String::with_capacity(prepared.clean.len() + 64);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

    // Preserve a verified safe local relative xml-stylesheet PI if permitted by policy.
    if !is_svg
        && options.allow_safe_local_stylesheet_pi
        && let Some(href) = extract_stylesheet_href(&prepared.text)
    {
        let _ = writeln!(
            out,
            r#"<?xml-stylesheet type="text/xsl" href="{}"?>"#,
            escape_xml(&href)
        );
    } else if !is_svg
        && prepared.text.contains("<?xml-stylesheet")
        && (options.strip_processing_instructions || !options.allow_safe_local_stylesheet_pi)
    {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Stripped,
            rule_id: "CDR-XML-STYLESHEET-PI".into(),
            location: Some("prolog".into()),
            detail: "stripped <?xml-stylesheet?> processing instruction".into(),
        });
    }

    // Check top-level non-root children (comments / PIs).
    for child in parsed.doc.root().children() {
        match child.node_type() {
            NodeType::Element => {
                if is_svg {
                    reconstruct_svg_node(child, &mut out, options, &mut actions, 0);
                } else {
                    reconstruct_xml_node(child, &mut out, options, &mut actions, is_xslt, 0);
                }
            }
            NodeType::Comment => {
                if options.strip_comments {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-COMMENT".into(),
                        location: Some("prolog".into()),
                        detail: "stripped top-level XML comment".into(),
                    });
                } else if let Some(text) = child.text() {
                    let _ = writeln!(out, "<!--{}-->", sanitize_xml_comment(text));
                }
            }
            NodeType::PI => {
                if let Some(pi) = child.pi()
                    && pi.target != "xml-stylesheet"
                    && options.strip_processing_instructions
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-PI".into(),
                        location: Some("prolog".into()),
                        detail: format!("stripped processing instruction <?{}?>", pi.target),
                    });
                }
            }
            _ => {}
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }

    // Record encoding normalization if original bytes were not plain UTF-8 without BOM.
    if data.starts_with(b"\xEF\xBB\xBF")
        || data.starts_with(b"\xFF\xFE")
        || data.starts_with(b"\xFE\xFF")
        || std::str::from_utf8(data).is_err()
    {
        actions.push(DisarmAction {
            kind: DisarmActionKind::Normalized,
            rule_id: "CDR-XML-UTF8".into(),
            location: None,
            detail: "normalized input encoding to BOM-less UTF-8".into(),
        });
    }

    let output_sha256 = sha256_hex(out.as_bytes());
    let output_audit = audit_xml_security_with_options(out.as_bytes(), &audit_opts);
    let stripped_count = actions
        .iter()
        .filter(|a| a.kind == DisarmActionKind::Stripped)
        .count();
    let rewritten_count = actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                DisarmActionKind::Rewritten | DisarmActionKind::Normalized
            )
        })
        .count();
    let signature_invalidated = signature_present && output_sha256 != input_sha256;

    Ok(DisarmedXml {
        xml: out.clone(),
        is_svg,
        report: DisarmReport {
            profile: options.profile,
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            input_bytes: data.len(),
            output_bytes: out.len(),
            input_sha256,
            output_sha256,
            input_audit,
            output_safe: output_audit.safe,
            signature_present,
            signature_invalidated,
            actions,
            stripped_count,
            rewritten_count,
            blocked_entries: Vec::new(),
        },
    })
}

pub(super) fn sanitize_xml_comment(text: &str) -> String {
    let mut s = text.to_owned();
    while s.contains("--") {
        s = s.replace("--", "- -");
    }
    if s.ends_with('-') {
        s.push(' ');
    }
    s
}

fn is_dangerous_xslt_ns(ns: &str) -> bool {
    let lower = ns.trim().to_ascii_lowercase();
    DANGEROUS_XSLT_NS_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub(super) fn format_qname(node: Node<'_, '_>) -> String {
    let local = node.tag_name().name();
    if let Some(ns) = node.tag_name().namespace()
        && let Some(prefix) = node.lookup_prefix(ns)
    {
        return format!("{prefix}:{local}");
    }
    local.to_owned()
}

pub(super) fn format_attr_qname(node: Node<'_, '_>, attr: roxmltree::Attribute<'_, '_>) -> String {
    let local = attr.name();
    if let Some(ns) = attr.namespace() {
        if ns == XML_NS {
            return format!("xml:{local}");
        }
        if let Some(prefix) = node.lookup_prefix(ns) {
            return format!("{prefix}:{local}");
        }
    }
    local.to_owned()
}

fn is_xinclude_ns(ns: &str) -> bool {
    ns == XINCLUDE_NS || ns == XINCLUDE_2003_NS
}

fn is_stripped_namespace(ns: &str, options: &DisarmOptions) -> bool {
    (options.strip_xinclude && is_xinclude_ns(ns)) || is_dangerous_xslt_ns(ns)
}

pub(super) fn write_declared_namespaces(
    node: Node<'_, '_>,
    out: &mut String,
    options: &DisarmOptions,
    actions: &mut Vec<DisarmAction>,
) {
    // Only emit namespace declarations introduced (or overridden) on this element compared to parent.
    let parent_ns: Vec<(Option<&str>, &str)> = node
        .parent_element()
        .map(|p| p.namespaces().map(|ns| (ns.name(), ns.uri())).collect())
        .unwrap_or_default();

    for ns in node.namespaces() {
        let pair = (ns.name(), ns.uri());
        if parent_ns.contains(&pair) {
            continue;
        }
        if is_stripped_namespace(ns.uri(), options) {
            actions.push(DisarmAction {
                kind: DisarmActionKind::Stripped,
                rule_id: "CDR-XML-UNSAFE-NS".into(),
                location: Some(node.tag_name().name().to_owned()),
                detail: format!("stripped unsafe namespace binding {}", ns.uri()),
            });
            continue;
        }
        match ns.name() {
            Some(prefix) => {
                let _ = write!(out, r#" xmlns:{prefix}="{}""#, escape_xml(ns.uri()));
            }
            None => {
                let _ = write!(out, r#" xmlns="{}""#, escape_xml(ns.uri()));
            }
        }
    }
}

fn has_windows_drive_path(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

fn has_any_uri_scheme(value: &str) -> bool {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if let Some((scheme, _)) = compact.split_once(':') {
        let sb = scheme.as_bytes();
        if !sb.is_empty()
            && sb[0].is_ascii_alphabetic()
            && sb[1..]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return true;
        }
    }
    false
}

fn is_unsafe_resource_uri_single(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    value.chars().any(char::is_control)
        || has_any_uri_scheme(trimmed)
        || has_windows_drive_path(trimmed)
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_unsafe_resource_uri(value: &str) -> bool {
    let pct = crate::xml_util::decode_percent_ascii_for_check(value);
    is_unsafe_resource_uri_single(value) || is_unsafe_resource_uri_single(&pct)
}

fn is_dangerous_xlink_scheme(value: &str) -> bool {
    let pct = crate::xml_util::decode_percent_ascii_for_check(value);
    [value, pct.as_str()].into_iter().any(|candidate| {
        let compact: String = candidate
            .to_ascii_lowercase()
            .chars()
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .collect();
        compact.starts_with("javascript:")
            || compact.starts_with("vbscript:")
            || compact.starts_with("file:")
            || compact.starts_with("data:")
            || compact.starts_with("blob:")
            || compact.starts_with("gopher:")
            || compact.starts_with("php:")
            || compact.starts_with("expect:")
            || compact.starts_with("jar:")
            || compact.starts_with("netdoc:")
            || compact.starts_with("ldap:")
            || compact.starts_with("ldaps:")
            || compact.starts_with("dict:")
            || compact.starts_with("smb:")
    })
}

pub(super) fn contains_external_uri(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("file:")
        || lower.contains("ftp://")
        || lower.contains("ftps://")
        || lower.contains("sftp://")
        || lower.contains("tftp://")
        || lower.contains("gopher:")
        || lower.contains("php:")
        || lower.contains("jar:")
        || lower.contains("expect:")
        || lower.contains("netdoc:")
        || lower.contains("ldap:")
        || lower.contains("ldaps:")
        || lower.contains("dict:")
        || lower.contains("smb:")
        || lower.contains("ws://")
        || lower.contains("wss://")
        || lower.contains("data:")
        || lower.contains("javascript:")
        || lower.contains("vbscript:")
        || lower.trim_start().starts_with("//")
    {
        return true;
    }
    value
        .split_whitespace()
        .any(|tok| tok.starts_with("//") || has_windows_drive_path(tok))
}

fn has_unsafe_schema_location(attr_name: &str, value: &str) -> bool {
    let tokens: Vec<&str> = value.split_whitespace().collect();
    let locations: Vec<&str> = if attr_name == "schemaLocation" && tokens.len() >= 2 {
        tokens.iter().skip(1).step_by(2).copied().collect()
    } else {
        tokens
    };
    locations
        .into_iter()
        .any(|tok| contains_external_uri(tok) || is_unsafe_resource_uri(tok))
}

fn strip_xpath_comments(expr: &str) -> String {
    if !expr.contains("(:") {
        return expr.to_owned();
    }
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'(' && bytes[i + 1] == b':' {
                depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b')' {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    out.push(' ');
                }
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            let Some(ch) = expr[i..].chars().next() else {
                break;
            };
            out.push(ch);
            if bytes[i] == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'(' && bytes[i + 1] == b':' {
            depth = 1;
            i += 2;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let Some(ch) = expr[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_unsafe_xslt_element(node: Node<'_, '_>) -> bool {
    let ns = node.tag_name().namespace().unwrap_or("");
    let local = node.tag_name().name();
    if is_dangerous_xslt_ns(ns) {
        return true;
    }
    if (ns == XMLDSIG_NS || ns.is_empty())
        && local == "Transform"
        && node
            .attribute("Algorithm")
            .is_some_and(|alg| alg.trim() == XMLDSIG_XSLT_ALG)
    {
        return true;
    }
    if ns == XSLT_NS
        && matches!(
            local,
            "script" | "result-document" | "evaluate" | "use-package" | "merge-source"
        )
    {
        return true;
    }
    if ns == XSLT_NS
        && matches!(local, "include" | "import")
        && node.attribute("href").is_some_and(is_unsafe_resource_uri)
    {
        return true;
    }
    false
}

fn has_unsafe_xslt_document_call(value: &str) -> bool {
    const FUNCS: &[&str] = &[
        "document",
        "doc",
        "doc-available",
        "unparsed-text",
        "unparsed-text-available",
        "unparsed-text-lines",
        "collection",
        "uri-collection",
        "json-doc",
        "load-xquery-module",
        "transform",
    ];
    let stripped = strip_xpath_comments(value);
    let lower = stripped.to_ascii_lowercase();
    for &func in FUNCS {
        let mut rest = stripped.as_str();
        let mut lower_rest = lower.as_str();
        while let Some(pos) = lower_rest.find(func) {
            let prev_ok = pos == 0
                || !matches!(
                    lower_rest.as_bytes()[pos - 1],
                    b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'
                );
            let after = &rest[pos + func.len()..];
            let trimmed = after.trim_start();
            if prev_ok && let Some(inner) = trimmed.strip_prefix('(') {
                let arg = inner.trim_start();
                if let Some(q @ ('\'' | '"')) = arg.chars().next() {
                    let val_start = &arg[1..];
                    if let Some(end_q) = val_start.find(q) {
                        let uri = val_start[..end_q].trim();
                        let after_lit = val_start[end_q + 1..].trim_start();
                        if is_unsafe_resource_uri(uri) || !after_lit.starts_with(')') {
                            return true;
                        }
                    } else {
                        return true;
                    }
                } else if !arg.starts_with(')') {
                    // Dynamic/non-literal argument (e.g. variable or concat(...)).
                    return true;
                }
            }
            rest = after;
            lower_rest = &lower_rest[pos + func.len()..];
        }
    }
    false
}

fn is_disallowed_xhtml_element(local_lower: &str) -> bool {
    matches!(
        local_lower,
        "script"
            | "iframe"
            | "object"
            | "applet"
            | "embed"
            | "base"
            | "frame"
            | "frameset"
            | "portal"
            | "handler"
            | "listener"
            | "foreignobject"
            | "meta"
            | "link"
    )
}

fn is_unsafe_xhtml_uri(val: &str) -> bool {
    let compact: String = val
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    compact.starts_with("javascript:")
        || compact.starts_with("vbscript:")
        || compact.starts_with("data:")
        || compact.starts_with("blob:")
        || contains_external_uri(&compact)
}

fn reconstruct_xml_node(
    node: Node<'_, '_>,
    out: &mut String,
    options: &DisarmOptions,
    actions: &mut Vec<DisarmAction>,
    is_xslt: bool,
    depth: usize,
) {
    if depth > options.xml_options.max_depth {
        return;
    }
    match node.node_type() {
        NodeType::Element => {
            let ns = node.tag_name().namespace().unwrap_or("");
            let local = node.tag_name().name();

            if options.strip_xinclude && is_xinclude_ns(ns) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XML-XINCLUDE".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped XInclude element <{local}>"),
                });
                return;
            }
            if is_unsafe_xslt_element(node) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XSLT-UNSAFE-ELEMENT".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped unsafe XSLT element <{local}>"),
                });
                return;
            }
            if ns == SVG_NS {
                reconstruct_svg_node(node, out, options, actions, depth);
                return;
            }
            let local_lower = local.to_ascii_lowercase();
            if ns == XHTML_NS && is_disallowed_xhtml_element(&local_lower) {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XHTML-ELEMENT".into(),
                    location: Some(local.to_owned()),
                    detail: format!("stripped active XHTML element <{local}>"),
                });
                return;
            }

            let qname = format_qname(node);
            out.push('<');
            out.push_str(&qname);
            write_declared_namespaces(node, out, options, actions);

            let xlink_auto_active = node
                .attribute((XLINK_NS, "actuate"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("onload"))
                || node
                    .attribute((XLINK_NS, "show"))
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("embed"));
            let xlink_href_unsafe = node.attribute((XLINK_NS, "href")).is_some_and(|href| {
                is_dangerous_xlink_scheme(href)
                    || (xlink_auto_active && is_unsafe_resource_uri(href))
            });

            for attr in node.attributes() {
                let attr_ns = attr.namespace().unwrap_or("");
                let attr_name = attr.name();
                let attr_val = attr.value();

                if !attr_ns.is_empty() && is_stripped_namespace(attr_ns, options) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-UNSAFE-NS-ATTR".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped attribute @{attr_name} from stripped namespace"),
                    });
                    continue;
                }

                if options.strip_external_schema_locations
                    && (attr_ns == XSI_NS || attr_name.ends_with("schemaLocation"))
                    && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
                    && has_unsafe_schema_location(attr_name, attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-SCHEMA-LOC".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped external or traversal {attr_name}"),
                    });
                    continue;
                }
                if ns == XSLT_NS
                    && local == "output"
                    && attr_name == "doctype-system"
                    && is_unsafe_resource_uri(attr_val)
                {
                    let is_html = node
                        .attribute("method")
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("html"));
                    if !(is_html && is_allowed_html_doctype_system(attr_val)) {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-XSLT-DOCTYPE-SYSTEM".into(),
                            location: Some(qname.clone()),
                            detail: "stripped unsafe external xsl:output @doctype-system".into(),
                        });
                        continue;
                    }
                }
                if options.strip_external_xml_base
                    && attr_ns == XML_NS
                    && attr_name == "base"
                    && is_unsafe_resource_uri(attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-BASE".into(),
                        location: Some(qname.clone()),
                        detail: "stripped external xml:base attribute".into(),
                    });
                    continue;
                }
                if attr_ns == XLINK_NS
                    && xlink_href_unsafe
                    && ((attr_name == "href")
                        || (attr_name == "actuate"
                            && attr_val.trim().eq_ignore_ascii_case("onload"))
                        || (attr_name == "show" && attr_val.trim().eq_ignore_ascii_case("embed")))
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-XLINK".into(),
                        location: Some(qname.clone()),
                        detail: format!(
                            "stripped active or dangerous XLink attribute @{attr_name}"
                        ),
                    });
                    continue;
                }
                let check_doc_call = if ns == XSLT_NS {
                    true
                } else {
                    is_xslt && attr_val.contains('{')
                };
                if check_doc_call && has_unsafe_xslt_document_call(attr_val) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XSLT-DOCUMENT-CALL".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped unsafe external document() call in @{attr_name}"),
                    });
                    continue;
                }
                if is_dangerous_xslt_ns(attr_ns) {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XSLT-EXTENSION-ATTR".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped unsafe extension attribute @{attr_name}"),
                    });
                    continue;
                }
                if ns == XHTML_NS {
                    let alower = attr_name.to_ascii_lowercase();
                    if alower.starts_with("on") || matches!(alower.as_str(), "srcdoc" | "ping") {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-XHTML-ATTR".into(),
                            location: Some(qname.clone()),
                            detail: format!("stripped active XHTML attribute @{attr_name}"),
                        });
                        continue;
                    }
                    if matches!(
                        alower.as_str(),
                        "href"
                            | "src"
                            | "action"
                            | "formaction"
                            | "data"
                            | "poster"
                            | "cite"
                            | "background"
                    ) && is_unsafe_xhtml_uri(attr_val)
                    {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-XHTML-URI".into(),
                            location: Some(qname.clone()),
                            detail: format!("stripped unsafe XHTML URI attribute @{attr_name}"),
                        });
                        continue;
                    }
                    if alower == "srcset"
                        && attr_val.split(',').any(|candidate| {
                            let url = candidate.split_whitespace().next().unwrap_or("");
                            is_unsafe_xhtml_uri(url)
                        })
                    {
                        actions.push(DisarmAction {
                            kind: DisarmActionKind::Stripped,
                            rule_id: "CDR-XHTML-URI".into(),
                            location: Some(qname.clone()),
                            detail: "stripped unsafe XHTML srcset attribute".into(),
                        });
                        continue;
                    }
                    if alower == "style" {
                        let safe = sanitize_svg_css(attr_val);
                        if safe.is_empty() && !attr_val.trim().is_empty() {
                            actions.push(DisarmAction {
                                kind: DisarmActionKind::Stripped,
                                rule_id: "CDR-XHTML-CSS".into(),
                                location: Some(qname.clone()),
                                detail: "stripped unsafe inline XHTML style".into(),
                            });
                            continue;
                        }
                        let aqname = format_attr_qname(node, attr);
                        let _ = write!(out, r#" {aqname}="{}""#, escape_xml(&safe));
                        continue;
                    }
                }

                let aqname = format_attr_qname(node, attr);
                let _ = write!(out, r#" {aqname}="{}""#, escape_xml(attr_val));
            }

            if ns == XHTML_NS && local_lower == "style" {
                let text: String = node.children().filter_map(|c| c.text()).collect();
                let safe = sanitize_svg_css(&text);
                if safe.is_empty() && !text.trim().is_empty() {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XHTML-CSS".into(),
                        location: Some(qname.clone()),
                        detail: "stripped unsafe XHTML <style> block".into(),
                    });
                }
                let _ = write!(out, ">{}</{qname}>", escape_xml(&safe));
                return;
            }

            if !node.has_children() {
                out.push_str("/>");
                return;
            }
            out.push('>');
            for child in node.children() {
                reconstruct_xml_node(child, out, options, actions, is_xslt, depth + 1);
            }
            let _ = write!(out, "</{qname}>");
        }
        NodeType::Text => {
            if let Some(t) = node.text() {
                out.push_str(&escape_xml(t));
            }
        }
        NodeType::Comment => {
            if options.strip_comments {
                actions.push(DisarmAction {
                    kind: DisarmActionKind::Stripped,
                    rule_id: "CDR-XML-COMMENT".into(),
                    location: node
                        .parent_element()
                        .map(|p| p.tag_name().name().to_owned()),
                    detail: "stripped XML comment".into(),
                });
            } else if let Some(text) = node.text() {
                let _ = write!(out, "<!--{}-->", sanitize_xml_comment(text));
            }
        }
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                if options.strip_processing_instructions {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-PI".into(),
                        location: node
                            .parent_element()
                            .map(|p| p.tag_name().name().to_owned()),
                        detail: format!("stripped processing instruction <?{}?>", pi.target),
                    });
                } else {
                    match pi.value {
                        Some(v) => {
                            let _ = write!(out, "<?{} {}?>", pi.target, v.replace("?>", "? >"));
                        }
                        None => {
                            let _ = write!(out, "<?{}?>", pi.target);
                        }
                    }
                }
            }
        }
        NodeType::Root => {}
    }
}
