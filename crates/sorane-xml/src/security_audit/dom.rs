// SPDX-License-Identifier: MIT OR Apache-2.0

//! DOM-level XML security scanning (XInclude, XSLT extensions, external URIs, SAML/XMLDSig XSW).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    SecurityFinding, SecurityFindingCode, XmlSecurityAuditOptions, finding, truncated_snippet,
};
use crate::xml_util::XMLDSIG_NS;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
const XINCLUDE_2003_NS: &str = "http://www.w3.org/2003/XInclude";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const XMLDSIG_XSLT_ALG: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const MSXSL_NS: &str = "urn:schemas-microsoft-com:xslt";
const EXSL_COMMON_NS: &str = "http://exslt.org/common";
const XALAN_REDIRECT_NS: &str = "http://xml.apache.org/xalan/redirect";
const SAML2_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAML1_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:1.0:assertion";
const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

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

fn is_dangerous_xslt_ns(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    DANGEROUS_XSLT_NS_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_xinclude_ns(ns: Option<&str>) -> bool {
    matches!(ns, Some(XINCLUDE_NS | XINCLUDE_2003_NS))
}

pub(super) fn dom_scan(
    doc: &roxmltree::Document<'_>,
    options: &XmlSecurityAuditOptions,
    findings: &mut Vec<SecurityFinding>,
) {
    let root = doc.root_element();
    let is_xslt = root.tag_name().namespace() == Some(XSLT_NS)
        || (matches!(root.tag_name().name(), "stylesheet" | "transform")
            && root.namespaces().any(|ns| ns.uri() == XSLT_NS))
        || doc.descendants().any(|n| {
            n.is_element()
                && (n.tag_name().namespace() == Some(XSLT_NS)
                    || n.attributes().any(|a| a.namespace() == Some(XSLT_NS)))
        });
    let mut has_signature = false;
    let mut saml_assertions = 0usize;
    let mut issued_bodies = 0usize;
    let is_issued_doc = root.tag_name().namespace().is_none() && root.has_tag_name("DOC");

    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut reported_dup_ids: BTreeSet<String> = BTreeSet::new();
    let mut reported_ext_ns: BTreeSet<String> = BTreeSet::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name();
        let ns = tag.namespace();
        let local = tag.name();

        if local == "Signature" && (ns == Some(XMLDSIG_NS) || ns.is_none()) {
            has_signature = true;
        }
        if (ns == Some(XMLDSIG_NS) || ns.is_none())
            && local == "Transform"
            && node
                .attribute("Algorithm")
                .is_some_and(|alg| alg.trim() == XMLDSIG_XSLT_ALG)
        {
            findings.push(finding(
                SecurityFindingCode::XsltScriptExtension,
                format!("XMLDSig <Transform> invokes embedded XSLT transformation (Algorithm='{XMLDSIG_XSLT_ALG}')"),
                Some("<Transform>".into()),
                None,
            ));
        }
        if matches!(ns, Some(SAML2_ASSERTION_NS | SAML1_ASSERTION_NS)) && local == "Assertion" {
            saml_assertions += 1;
        }
        if is_issued_doc
            && node.parent_element().map(|p| p.id()) == Some(root.id())
            && local == "BODY"
        {
            issued_bodies += 1;
        }

        // XInclude directive check (2001 and legacy 2003 namespaces).
        if (is_xinclude_ns(ns) && local == "include")
            || (local == "include" && ns.is_none() && has_xi_prefix_in_scope(node))
        {
            let href = node.attribute("href").unwrap_or("");
            findings.push(finding(
                SecurityFindingCode::XIncludeDirective,
                format!("XInclude directive detected (href='{href}')"),
                Some(format!("<{local}>")),
                None,
            ));
        }

        // Duplicate ID attribute check (ID, Id, id, xml:id, wsu:Id).
        for attr in node.attributes() {
            let attr_name = attr.name();
            let attr_ns = attr.namespace();
            if matches!(attr_name, "ID" | "Id" | "id")
                && (attr_ns.is_none()
                    || attr_ns == Some("http://www.w3.org/XML/1998/namespace")
                    || attr_ns == Some(WSU_NS))
                && !attr.value().is_empty()
            {
                let count = ids.entry(attr.value().to_owned()).or_insert(0);
                *count += 1;
                if *count == 2 && reported_dup_ids.insert(attr.value().to_owned()) {
                    findings.push(finding(
                        SecurityFindingCode::DuplicateIdAttribute,
                        format!(
                            "duplicate ID attribute value '{}' across multiple elements",
                            attr.value()
                        ),
                        Some(format!("<{local}>")),
                        None,
                    ));
                }
            }

            // External or traversal xsi:schemaLocation / xsi:noNamespaceSchemaLocation.
            if options.check_external_schema_location
                && (attr_ns == Some(XSI_NS)
                    || attr_name == "schemaLocation"
                    || attr_name == "noNamespaceSchemaLocation")
                && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
            {
                let tokens: Vec<&str> = attr.value().split_whitespace().collect();
                let locations: Vec<&str> = if attr_name == "schemaLocation" && tokens.len() >= 2 {
                    tokens.iter().skip(1).step_by(2).copied().collect()
                } else {
                    tokens
                };
                for token in locations {
                    if is_external_schema_uri(token) || is_external_or_traversal_uri(token) {
                        findings.push(finding(
                            SecurityFindingCode::ExternalSchemaLocation,
                            format!("external or traversal schema location URI '{token}'"),
                            Some(format!("<{local} {attr_name}>")),
                            None,
                        ));
                    }
                }
            }

            // External or traversal xml:base attribute (redirects relative URIs in downstream processors).
            if attr_ns == Some(XML_NS)
                && attr_name == "base"
                && is_external_or_traversal_uri(attr.value())
            {
                findings.push(finding(
                    SecurityFindingCode::ExternalXmlBase,
                    format!(
                        "xml:base references external or traversal URI '{}'",
                        truncated_snippet(attr.value(), 120)
                    ),
                    Some(format!("<{local} xml:base>")),
                    None,
                ));
            }
        }

        // Active auto-loading/embedding XLink or dangerous-scheme xlink:href.
        if let Some(xlink_href) = node.attribute((XLINK_NS, "href")) {
            let actuate_onload = node
                .attribute((XLINK_NS, "actuate"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("onload"));
            let show_embed = node
                .attribute((XLINK_NS, "show"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("embed"));
            if is_dangerous_xlink_scheme(xlink_href)
                || ((actuate_onload || show_embed) && is_external_or_traversal_uri(xlink_href))
            {
                findings.push(finding(
                    SecurityFindingCode::ExternalXlinkReference,
                    format!(
                        "active or dangerous XLink reference detected (xlink:href='{}')",
                        truncated_snippet(xlink_href, 120)
                    ),
                    Some(format!("<{local} xlink:href>")),
                    None,
                ));
            }
        }

        // XSLT-specific dangerous constructs.
        if is_xslt {
            if ns == Some(XSLT_NS)
                && matches!(local, "include" | "import")
                && let Some(href) = node.attribute("href")
                && is_external_or_traversal_uri(href)
            {
                findings.push(finding(
                    SecurityFindingCode::XsltExternalDocument,
                    format!("XSLT <xsl:{local}> references external or traversal URI '{href}'"),
                    Some(format!("<xsl:{local}>")),
                    None,
                ));
            }
            if ns == Some(XSLT_NS) && matches!(local, "use-package" | "merge-source") {
                findings.push(finding(
                    SecurityFindingCode::XsltExternalDocument,
                    format!("XSLT 3.0 external resource element <xsl:{local}> detected"),
                    Some(format!("<xsl:{local}>")),
                    None,
                ));
            }
            if ns == Some(XSLT_NS)
                && local == "output"
                && let Some(sys_id) = node.attribute("doctype-system")
                && is_external_or_traversal_uri(sys_id)
            {
                let is_html = node
                    .attribute("method")
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("html"));
                if !(is_html && is_allowed_html_doctype_system(sys_id)) {
                    findings.push(finding(
                        SecurityFindingCode::XsltExternalDocument,
                        format!(
                            "XSLT <xsl:output doctype-system='{sys_id}'> emits an external or traversal DTD reference (second-order XXE risk)"
                        ),
                        Some("<xsl:output @doctype-system>".into()),
                        None,
                    ));
                }
            }

            if ns == Some(MSXSL_NS) && local == "script" {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    "XSLT contains <msxsl:script> embedded code extension".into(),
                    Some("<msxsl:script>".into()),
                    None,
                ));
            }
            if (ns == Some(EXSL_COMMON_NS) && local == "document")
                || (ns == Some(XALAN_REDIRECT_NS) && local == "write")
                || (ns == Some(XSLT_NS) && matches!(local, "result-document" | "evaluate"))
            {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    format!("XSLT contains dangerous extension or I/O element <{local}>"),
                    Some(format!("<{local}>")),
                    None,
                ));
            }
            if let Some(uri) = ns
                && is_dangerous_xslt_ns(uri)
                && reported_ext_ns.insert(uri.to_owned())
            {
                findings.push(finding(
                    SecurityFindingCode::XsltScriptExtension,
                    format!("XSLT invokes dangerous extension namespace '{uri}'"),
                    Some(format!("<{local}>")),
                    None,
                ));
            }
            for declared_ns in node.namespaces() {
                let uri = declared_ns.uri();
                if is_dangerous_xslt_ns(uri) && reported_ext_ns.insert(uri.to_owned()) {
                    findings.push(finding(
                        SecurityFindingCode::XsltScriptExtension,
                        format!("XSLT declares dangerous extension namespace '{uri}'"),
                        Some(format!("xmlns:{}", declared_ns.name().unwrap_or(""))),
                        None,
                    ));
                }
            }

            // Inspect all attributes on XSLT elements (including value/select/test/match/use)
            // as well as AVTs `{...}` on literal result elements.
            for attr in node.attributes() {
                let check_val = if ns == Some(XSLT_NS) {
                    true
                } else {
                    attr.value().contains('{')
                };
                if check_val && let Some(uri) = find_external_document_call(attr.value()) {
                    findings.push(finding(
                        SecurityFindingCode::XsltExternalDocument,
                        format!(
                            "XSLT external resource function call references unsafe URI or dynamic target '{uri}'"
                        ),
                        Some(format!("<{local} @{}>", attr.name())),
                        Some(truncated_snippet(attr.value(), 160)),
                    ));
                }
            }
        }
    }

    // XML Signature Wrapping (XSW) risk indicators.
    if has_signature {
        if !reported_dup_ids.is_empty() {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                "XMLDSig <Signature> coexists with duplicate ID attributes (XSW risk)".into(),
                Some("Signature".into()),
                None,
            ));
        }
        if saml_assertions > 1 {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                format!(
                    "XMLDSig <Signature> coexists with {saml_assertions} SAML <Assertion> elements (XSW risk)"
                ),
                Some("Assertion".into()),
                None,
            ));
        }
        if issued_bodies > 1 {
            findings.push(finding(
                SecurityFindingCode::SignatureWrappingRisk,
                format!(
                    "XMLDSig <Signature> coexists with {issued_bodies} <BODY> elements inside <DOC> (XSW risk)"
                ),
                Some("BODY".into()),
                None,
            ));
        }
    }
}

fn has_xi_prefix_in_scope(node: roxmltree::Node<'_, '_>) -> bool {
    node.namespaces().any(|ns| {
        ns.name() == Some("xi")
            && (ns.uri().eq_ignore_ascii_case(XINCLUDE_NS)
                || ns.uri().eq_ignore_ascii_case(XINCLUDE_2003_NS))
    })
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

fn find_external_document_call(expr: &str) -> Option<String> {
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
    let stripped = strip_xpath_comments(expr);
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
                        let uri = &val_start[..end_q];
                        let after_lit = val_start[end_q + 1..].trim_start();
                        if is_external_or_traversal_uri(uri) || !after_lit.starts_with(')') {
                            return Some(if is_external_or_traversal_uri(uri) {
                                uri.to_owned()
                            } else {
                                truncated_snippet(arg, 60)
                            });
                        }
                    } else {
                        return Some(format!("{func}(...)"));
                    }
                } else if !arg.starts_with(')') {
                    // Dynamic/non-literal argument (e.g. variable or concat(...)).
                    return Some(truncated_snippet(arg, 60));
                }
            }
            rest = after;
            lower_rest = &lower_rest[pos + func.len()..];
        }
    }
    None
}

fn has_windows_drive_path(uri: &str) -> bool {
    let b = uri.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

fn has_any_uri_scheme(uri: &str) -> bool {
    let compact: String = uri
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

fn is_external_or_traversal_uri_single(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return false;
    }
    uri.chars().any(char::is_control)
        || has_any_uri_scheme(trimmed)
        || has_windows_drive_path(trimmed)
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

pub(super) fn is_external_or_traversal_uri(uri: &str) -> bool {
    let pct = crate::xml_util::decode_percent_ascii_for_check(uri);
    is_external_or_traversal_uri_single(uri) || is_external_or_traversal_uri_single(&pct)
}

fn is_dangerous_xlink_scheme(uri: &str) -> bool {
    let pct = crate::xml_util::decode_percent_ascii_for_check(uri);
    [uri, pct.as_str()].into_iter().any(|candidate| {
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

pub(super) fn is_external_schema_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file:")
        || lower.starts_with("ftp://")
        || lower.starts_with("ftps://")
        || lower.starts_with("sftp://")
        || lower.starts_with("tftp://")
        || lower.starts_with("jar:")
        || lower.starts_with("gopher:")
        || lower.starts_with("php:")
        || lower.starts_with("expect:")
        || lower.starts_with("netdoc:")
        || lower.starts_with("ldap:")
        || lower.starts_with("ldaps:")
        || lower.starts_with("dict:")
        || lower.starts_with("smb:")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("//")
        || has_windows_drive_path(trimmed)
}
