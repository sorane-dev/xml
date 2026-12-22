// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for NTA e-Tax (`.xtx` / XML) and local tax eLTAX XML filings.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, format_jp_date_node, looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent an NTA e-Tax XML document.
pub fn is_etax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("xml.e-tax.nta.go.jp/")
}

/// Return true if bytes represent a local tax eLTAX XML document.
pub fn is_eltax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains("www.eltax.jp/") || head.contains("://eltax.jp/")
}

/// Inspect an e-Tax or eLTAX XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed e-Tax or eLTAX XML document without re-decoding or re-parsing.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let ns = root.default_namespace().unwrap_or("");
    let kind = if ns.contains("eltax.jp") {
        DocKind::Eltax
    } else {
        DocKind::Etax
    };

    let mut metadata = Vec::new();
    for (attr, label) in [
        ("VR", "様式バージョン (VR)"),
        ("softNM", "作成ソフト"),
        ("sakuseiNM", "作成者"),
        ("sakuseiDay", "作成日"),
    ] {
        if let Some(val) = root
            .attribute(attr)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            metadata.push(KeyValue {
                label: label.into(),
                value: val.to_owned(),
            });
        }
    }

    let mut form_rows = Vec::new();
    for child in root.children().filter(Node::is_element) {
        let tag = child.tag_name().name();
        if tag == "Signature" {
            continue;
        }
        if let Some(vr) = child.attribute("VR") {
            form_rows.push(vec![tag.to_owned(), vr.to_owned()]);
        } else if tag == "IT" {
            form_rows.push(vec!["IT (基本情報)".into(), "-".into()]);
        }
    }

    let mut sections = Vec::new();
    if !form_rows.is_empty() {
        sections.push(TableSection {
            title: "収録帳票一覧".into(),
            headers: vec!["帳票コード".into(), "VR".into()],
            rows: form_rows,
        });
    }

    let mut fields = Vec::new();
    for child in root.children().filter(Node::is_element) {
        collect_fields(child, "", &mut fields);
    }

    let signatures = parsed.signatures();
    let title = if kind == DocKind::Eltax {
        format!("eLTAX 申告データ ({})", root.tag_name().name())
    } else {
        format!("e-Tax 申告データ ({})", root.tag_name().name())
    };

    let format_id = Some(kind.as_str().to_owned());

    Ok(GovDocument {
        kind,
        format_id,
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: (!ns.is_empty()).then(|| ns.to_owned()),
        stylesheet_href: None,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn collect_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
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
    if let Some(date) = format_jp_date_node(node) {
        out.push(FieldEntry::new(path, date));
        return;
    }
    let mut has_child = false;
    for child in node.children().filter(Node::is_element) {
        has_child = true;
        collect_fields(child, &path, out);
    }
    if !has_child && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, val));
    }
}
