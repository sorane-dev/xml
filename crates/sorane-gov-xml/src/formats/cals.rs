// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT/MAFF/municipal CALS/EC electronic delivery XML files.

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, looks_like_xml, sniff_head},
};

const CALS_MARKERS: &[&str] = &[
    "<基礎情報",
    "<業務管理項目",
    "<工事管理項目",
    "<図面情報",
    "<写真情報",
    "<報告書ファイル情報",
    "<reportdata",
    "<photodata",
    "<drawdata",
    "<index_d",
    "<index_c",
    "<drawing",
    "<photo",
];

const CALS_DTD_MARKERS: &[&str] = &[
    "index_d.dtd",
    "index_c.dtd",
    "drawing.dtd",
    "photo.dtd",
    "report.dtd",
    "drawings.dtd",
    "photos.dtd",
];

/// Return true if bytes appear to be a CALS/EC electronic delivery XML document.
pub fn is_cals_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 2048);
    if CALS_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    let lower = head.to_ascii_lowercase();
    CALS_DTD_MARKERS.iter().any(|m| lower.contains(m))
        || lower.contains("<reportdata")
        || lower.contains("<photodata")
        || lower.contains("<drawdata")
        || lower.contains("<index_d")
        || lower.contains("<index_c")
}

type RecordPairs = Vec<(String, String)>;
type RecordGroup = (String, Vec<RecordPairs>);

/// Inspect a CALS/EC XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed CALS/EC XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();

    let mut metadata = Vec::new();
    let mut groups: Vec<RecordGroup> = Vec::new();

    for child in root.children().filter(Node::is_element) {
        let tag = child.tag_name().name();
        let sub_elems: Vec<_> = child.children().filter(Node::is_element).collect();
        if sub_elems.is_empty() {
            if let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
                metadata.push(KeyValue {
                    label: tag.to_owned(),
                    value: val.to_owned(),
                });
            }
            continue;
        }
        let has_nested = sub_elems
            .iter()
            .any(|el| el.children().any(|c| c.is_element()));
        if has_nested {
            for rec in sub_elems {
                let rec_tag = rec.tag_name().name().to_owned();
                let mut pairs = Vec::new();
                collect_leaf_pairs(rec, "", &mut pairs);
                if !pairs.is_empty() {
                    push_group(&mut groups, rec_tag, pairs);
                }
            }
        } else {
            let mut pairs = Vec::new();
            collect_leaf_pairs(child, "", &mut pairs);
            if !pairs.is_empty() {
                push_group(&mut groups, tag.to_owned(), pairs);
            }
        }
    }

    let mut sections = Vec::new();
    for (group_name, records) in groups {
        let mut headers = Vec::new();
        for rec in &records {
            for (k, _) in rec {
                if !headers.contains(k) {
                    headers.push(k.clone());
                }
            }
        }
        let rows = records
            .into_iter()
            .take(DEFAULT_MAX_FIELDS)
            .map(|rec| {
                headers
                    .iter()
                    .map(|h| {
                        rec.iter()
                            .find(|(k, _)| k == h)
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .collect();
        sections.push(TableSection {
            title: group_name,
            headers,
            rows,
        });
    }

    let title = format!("CALS/EC 電子納品 XML ({})", root.tag_name().name());

    Ok(GovDocument {
        kind: DocKind::CalsEc,
        format_id: Some("cals-ec".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href: None,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn push_group(groups: &mut Vec<RecordGroup>, name: String, pairs: RecordPairs) {
    if let Some((_, list)) = groups.iter_mut().find(|(g, _)| g == &name) {
        list.push(pairs);
    } else {
        groups.push((name, vec![pairs]));
    }
}

fn collect_leaf_pairs(node: Node<'_, '_>, prefix: &str, out: &mut Vec<(String, String)>) {
    let mut has_child = false;
    for child in node.children().filter(Node::is_element) {
        has_child = true;
        let path = if prefix.is_empty() {
            child.tag_name().name().to_owned()
        } else {
            format!("{prefix}/{}", child.tag_name().name())
        };
        collect_leaf_pairs(child, &path, out);
    }
    if !has_child
        && !prefix.is_empty()
        && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty())
    {
        out.push((prefix.to_owned(), val.to_owned()));
    }
}
