// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for NTA e-Tax (`.xtx` / XML) and local tax eLTAX XML filings.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, format_jp_date_node, looks_like_xml,
        sniff_head, sniff_root_tag_and_ns,
    },
};

/// Return true if bytes represent an NTA e-Tax XML document (strict root-namespace check).
pub fn is_etax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    matches!(
        sniff_root_tag_and_ns(&head),
        Some((_, Some(ref ns))) if ns.contains("xml.e-tax.nta.go.jp/")
    )
}

/// Return true if bytes represent a local tax eLTAX XML document (strict root-namespace check).
pub fn is_eltax_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 8192);
    matches!(
        sniff_root_tag_and_ns(&head),
        Some((_, Some(ref ns))) if ns.contains("www.eltax.jp/") || ns.contains("://eltax.jp/")
    )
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
    let ns = root
        .tag_name()
        .namespace()
        .or_else(|| root.default_namespace())
        .unwrap_or("");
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
            let label = etax_form_label(tag).unwrap_or("-");
            form_rows.push(vec![tag.to_owned(), label.to_owned(), vr.to_owned()]);
        } else if tag == "IT" {
            form_rows.push(vec!["IT".into(), "基本情報".into(), "-".into()]);
        }
    }

    let mut sections = Vec::new();
    if !form_rows.is_empty() {
        sections.push(TableSection {
            title: "収録帳票一覧".into(),
            headers: vec!["帳票コード".into(), "帳票名".into(), "VR".into()],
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

fn etax_form_label(code: &str) -> Option<&'static str> {
    Some(match code {
        "IT" => "基本情報",
        "KOA010" => "所得税及び復興特別所得税の確定申告書（第一表）",
        "KOA020" => "所得税及び復興特別所得税の確定申告書（第二表）",
        "KOB010" => "所得税の確定申告書（第三表・分離課税用）",
        "KOC010" => "所得税青色申告決算書（一般用）",
        "KOD010" => "収支内訳書（一般用）",
        "HOF010" | "HOA110" => "法人税申告書（別表一）",
        "SHB010" | "SHB020" => "消費税及び地方消費税の申告書",
        "ZOA010" => "贈与税の申告書",
        "SYA010" => "相続税の申告書",
        "R0102AA010" => "法人都道府県民税・事業税申告書",
        "R0504AA010" => "法人市町村民税申告書",
        "R0513AA010" => "給与支払報告書（総括表）",
        "R0514AA010" => "給与支払報告書（個人別明細書）",
        "R0521AA010" => "償却資産申告書",
        _ => return None,
    })
}
