// SPDX-License-Identifier: MIT OR Apache-2.0

//! XML Content Disarm and Reconstruction (CDR) serializer and active-content stripper.

use std::fmt::Write as _;

use roxmltree::{Node, NodeType};

use super::{
    DisarmAction, DisarmActionKind, DisarmOptions, DisarmReport, DisarmedXml, SVG_NS, XML_NS,
    sha256_hex, svg::reconstruct_svg_node,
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
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";

const DANGEROUS_XSLT_NS_PREFIXES: &[&str] = &[
    "urn:schemas-microsoft-com:xslt",
    "http://xml.apache.org/xalan/java",
    "http://xml.apache.org/xalan/redirect",
    "http://saxon.sf.net",
    "http://icl.com/saxon",
    "http://php.net/xsl",
    "http://exslt.org/common",
    "http://exslt.org/dynamic",
    "http://exslt.org/functions",
    "http://xmlsoft.org/xslt",
    "http://www.jclark.com/xt",
    "java:",
];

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

    // Hard-block obfuscated UTF-7 payloads before decoding/parsing.
    if input_audit
        .findings
        .iter()
        .any(|f| f.code == SecurityFindingCode::UnsafeXmlEncoding)
    {
        return Err(GovXmlError::Encoding(
            "blocked unsafe XML encoding (UTF-7) during CDR disarm".into(),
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
            && root.namespaces().any(|ns| ns.uri() == XSLT_NS));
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

pub(super) fn write_declared_namespaces(
    node: Node<'_, '_>,
    out: &mut String,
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
        if ns.uri() == XINCLUDE_NS || is_dangerous_xslt_ns(ns.uri()) {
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

pub(super) fn contains_external_uri(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("file://")
        || lower.contains("ftp://")
        || lower.contains("gopher:")
        || lower.contains("php:")
        || lower.contains("jar:")
        || lower.contains("expect:")
        || lower.trim_start().starts_with("//")
}

fn is_unsafe_xslt_element(node: Node<'_, '_>) -> bool {
    let ns = node.tag_name().namespace().unwrap_or("");
    let local = node.tag_name().name();
    if is_dangerous_xslt_ns(ns) {
        return true;
    }
    if ns == XSLT_NS && matches!(local, "script" | "result-document" | "evaluate") {
        return true;
    }
    if ns == XSLT_NS
        && matches!(local, "include" | "import")
        && node.attribute("href").is_some_and(|href| {
            let trimmed = href.trim();
            contains_external_uri(trimmed)
                || trimmed.starts_with('/')
                || trimmed.starts_with('\\')
                || trimmed.split(['/', '\\']).any(|seg| seg == "..")
        })
    {
        return true;
    }
    false
}

fn has_unsafe_xslt_document_call(value: &str) -> bool {
    const FUNCS: &[&str] = &["document", "doc", "unparsed-text", "collection"];
    let lower = value.to_ascii_lowercase();
    for &func in FUNCS {
        let mut rest = value;
        let mut lower_rest = lower.as_str();
        while let Some(pos) = lower_rest.find(func) {
            let prev_ok = pos == 0
                || !matches!(
                    lower_rest.as_bytes()[pos - 1],
                    b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b':'
                );
            let after = &rest[pos + func.len()..];
            let trimmed = after.trim_start();
            if prev_ok && let Some(inner) = trimmed.strip_prefix('(') {
                let arg = inner.trim_start();
                if let Some(q @ ('\'' | '"')) = arg.chars().next() {
                    let val_start = &arg[1..];
                    if let Some(end_q) = val_start.find(q) {
                        let uri = val_start[..end_q].trim();
                        if contains_external_uri(uri)
                            || uri.starts_with('/')
                            || uri.starts_with('\\')
                            || uri.to_ascii_lowercase().starts_with("data:")
                            || uri.to_ascii_lowercase().starts_with("javascript:")
                            || uri.split(['/', '\\']).any(|seg| seg == "..")
                        {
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

            if options.strip_xinclude && ns == XINCLUDE_NS {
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

            let qname = format_qname(node);
            out.push('<');
            out.push_str(&qname);
            write_declared_namespaces(node, out, actions);

            for attr in node.attributes() {
                let attr_ns = attr.namespace().unwrap_or("");
                let attr_name = attr.name();
                let attr_val = attr.value();

                if options.strip_external_schema_locations
                    && (attr_ns == XSI_NS || attr_name.ends_with("schemaLocation"))
                    && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
                    && contains_external_uri(attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-SCHEMA-LOC".into(),
                        location: Some(qname.clone()),
                        detail: format!("stripped external {attr_name}"),
                    });
                    continue;
                }
                if options.strip_external_xml_base
                    && attr_ns == XML_NS
                    && attr_name == "base"
                    && contains_external_uri(attr_val)
                {
                    actions.push(DisarmAction {
                        kind: DisarmActionKind::Stripped,
                        rule_id: "CDR-XML-BASE".into(),
                        location: Some(qname.clone()),
                        detail: "stripped external xml:base attribute".into(),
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

                let aqname = format_attr_qname(node, attr);
                let _ = write!(out, r#" {aqname}="{}""#, escape_xml(attr_val));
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
