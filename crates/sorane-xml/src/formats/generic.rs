// SPDX-License-Identifier: MIT OR Apache-2.0

//! Smart fallback inspector for arbitrary well-formed XML documents.
//!
//! Automatically infers common Japanese/English document titles, key metadata pairs,
//! structured Japanese era / compact dates, and the largest repeating sibling group
//! as a readable [`crate::TableSection`].

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, extract_repeating_table,
        format_compact_date,
    },
};

const TITLE_KEYS: &[&str] = &[
    "件名",
    "表題",
    "文書名称",
    "通知書名称",
    "タイトル",
    "title",
    "Title",
    "Subject",
];

const METADATA_KEYS: &[&str] = &[
    "発行機関",
    "作成機関",
    "提出先",
    "発行日",
    "作成日",
    "発行年月日",
    "作成年月日",
    "通知番号",
    "文書番号",
    "受付番号",
    "氏名",
    "名称",
    "宛名",
    "合計金額",
    "金額",
    "IssueDate",
    "DocumentID",
];

const MAX_AUTO_METADATA: usize = 8;
const MAX_AUTO_TABLE_ROWS: usize = 128;
const MAX_AUTO_TABLE_COLS: usize = 10;

/// Inspect an arbitrary well-formed XML document from raw bytes.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect an arbitrary well-formed XML document from a pre-parsed [`ParsedXml`] context.
pub fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();
    let mut fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, true);
    if root.tag_name().name() != "Signature"
        && !root.children().any(|node| node.is_element())
        && let Some(value) = root.text().map(str::trim).filter(|value| !value.is_empty())
    {
        fields.push(FieldEntry::new(root.tag_name().name(), value));
    }

    let is_issued_doc = root.tag_name().namespace().is_none()
        && root.has_tag_name("DOC")
        && root
            .children()
            .any(|c| c.is_element() && c.tag_name().name() == "BODY");

    let find_preferred = |key: &str| -> Option<&FieldEntry> {
        let matches_key = |f: &&FieldEntry| leaf_name(&f.path) == key && !f.value.is_empty();
        if is_issued_doc {
            fields
                .iter()
                .find(|f| {
                    (f.path.starts_with("BODY/") || f.path.starts_with("DOC/BODY/"))
                        && matches_key(f)
                })
                .or_else(|| fields.iter().find(matches_key))
        } else {
            fields.iter().find(matches_key)
        }
    };

    let title = TITLE_KEYS
        .iter()
        .find_map(|key| find_preferred(key).map(|f| f.value.clone()))
        .unwrap_or_else(|| format!("XML 文書 (<{}>)", root.tag_name().name()));

    let mut metadata = Vec::new();
    for &key in METADATA_KEYS {
        if metadata.len() >= MAX_AUTO_METADATA {
            break;
        }
        if let Some(found) = find_preferred(key) {
            let value = if is_date_key(key) {
                format_compact_date(&found.value).unwrap_or_else(|| found.value.clone())
            } else {
                found.value.clone()
            };
            metadata.push(KeyValue {
                label: key.to_owned(),
                value,
            });
        }
    }

    let mut sections = Vec::new();
    if let Some(table) =
        extract_repeating_table(root, "明細一覧", MAX_AUTO_TABLE_ROWS, MAX_AUTO_TABLE_COLS)
    {
        sections.push(table);
    }

    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let mut diagnostics = Vec::new();
    if let Some(href) = stylesheet_href.as_deref() {
        diagnostics.push(format!(
            "参照スタイルシート `{href}` が指定されています（XSL本体を同梱して `layout=form` で再現できます）。"
        ));
    }

    Ok(GovDocument {
        kind: DocKind::GenericXml,
        format_id: Some("generic-xml".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root
            .tag_name()
            .namespace()
            .or_else(|| root.default_namespace())
            .map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics,
    })
}

fn leaf_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_date_key(key: &str) -> bool {
    key.contains("日") || key.to_ascii_lowercase().contains("date")
}
