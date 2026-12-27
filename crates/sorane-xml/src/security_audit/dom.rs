// SPDX-License-Identifier: MIT OR Apache-2.0

//! DOM-level XML security scanning (XInclude, XSLT extensions, external URIs, SAML/XMLDSig XSW).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    SecurityFinding, SecurityFindingCode, XmlSecurityAuditOptions, finding, truncated_snippet,
};
use crate::xml_util::XMLDSIG_NS;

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

            // External xsi:schemaLocation / xsi:noNamespaceSchemaLocation.
            if options.check_external_schema_location
                && (attr_ns == Some(XSI_NS)
                    || attr_name == "schemaLocation"
                    || attr_name == "noNamespaceSchemaLocation")
                && matches!(attr_name, "schemaLocation" | "noNamespaceSchemaLocation")
            {
                for token in attr.value().split_whitespace() {
                    if is_external_schema_uri(token) {
                        findings.push(finding(
                            SecurityFindingCode::ExternalSchemaLocation,
                            format!("external schema location URI '{token}'"),
                            Some(format!("<{local} {attr_name}>")),
                            None,
                        ));
                    }
                }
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

fn find_external_document_call(expr: &str) -> Option<String> {
    const FUNCS: &[&str] = &["document", "doc", "unparsed-text", "collection"];
    let lower = expr.to_ascii_lowercase();
    for &func in FUNCS {
        let mut rest = expr;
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
                        if is_external_or_traversal_uri(uri) {
                            return Some(uri.to_owned());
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
    if let Some((scheme, _)) = uri.split_once(':') {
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

pub(super) fn is_external_or_traversal_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return false;
    }
    has_any_uri_scheme(trimmed)
        || has_windows_drive_path(trimmed)
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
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
