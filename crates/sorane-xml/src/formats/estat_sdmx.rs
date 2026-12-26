// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MIC Statistics Bureau e-Stat API XML and SDMX-ML 2.1 / 3.0 statistical datasets.

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const SDMX_NS_MARKER: &str = "sdmx.org/resources/sdmxml/schemas/";
const ESTAT_MARKERS: &[&str] = &[
    "<GET_STATS_DATA",
    "<GET_META_INFO",
    "<GET_STATS_LIST",
    "<STATISTICAL_DATA",
    "e-stat.go.jp",
];

/// Return true if bytes represent an e-Stat XML response or SDMX-ML 2.1 / 3.0 dataset.
pub fn is_estat_sdmx_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(SDMX_NS_MARKER)
        || ESTAT_MARKERS.iter().any(|m| head.contains(m))
        || (head.contains("<StructureSpecificData") && head.contains("<DataSet"))
        || (head.contains("<GenericData") && head.contains("<DataSet"))
}

/// Inspect an e-Stat or SDMX-ML XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed e-Stat or SDMX-ML XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let is_sdmx = root
        .tag_name()
        .namespace()
        .is_some_and(|ns| ns.contains("sdmx.org"))
        || matches!(
            root.tag_name().name(),
            "StructureSpecificData" | "GenericData" | "Structure"
        );

    if is_sdmx {
        Ok(inspect_sdmx(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_estat(root, stylesheet_href, signatures))
    }
}

fn inspect_estat(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let stat_name = first_descendant_text(root, &["STAT_NAME", "TITLE"]);
    let title = stat_name
        .clone()
        .unwrap_or_else(|| "e-Stat 政府統計データ XML".into());

    let mut metadata = Vec::new();
    for (tags, label) in [
        (&["STAT_NAME"][..], "政府統計名"),
        (&["GOV_ORG"][..], "作成機関"),
        (&["STATISTICS_NAME"][..], "調査名"),
        (&["TITLE"][..], "統計表題"),
        (&["CYCLE"][..], "調査周期"),
        (&["SURVEY_DATE"][..], "調査年月"),
        (&["UPDATED_DATE"][..], "更新日"),
        (&["TOTAL_NUMBER"][..], "データ総件数"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }

    // Build code lookup map from CLASS_INF -> CLASS_OBJ -> CLASS
    let mut class_labels: BTreeMap<(String, String), String> = BTreeMap::new();
    for obj in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "CLASS_OBJ")
    {
        if let Some(obj_id) = obj.attribute("id") {
            for cls in obj
                .children()
                .filter(|c| c.is_element() && c.tag_name().name() == "CLASS")
            {
                if let (Some(code), Some(name)) = (cls.attribute("code"), cls.attribute("name")) {
                    class_labels.insert((obj_id.to_owned(), code.to_owned()), name.to_owned());
                }
            }
        }
    }

    let mut value_rows = Vec::new();
    for val_node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "VALUE")
    {
        if value_rows.len() >= 256 {
            break;
        }
        let time = val_node
            .attribute("time")
            .map(|c| {
                class_labels
                    .get(&("time".to_owned(), c.to_owned()))
                    .cloned()
                    .unwrap_or_else(|| c.to_owned())
            })
            .unwrap_or_default();
        let area = val_node
            .attribute("area")
            .map(|c| {
                class_labels
                    .get(&("area".to_owned(), c.to_owned()))
                    .cloned()
                    .unwrap_or_else(|| c.to_owned())
            })
            .unwrap_or_default();
        let cat = val_node
            .attribute("cat01")
            .or_else(|| val_node.attribute("tab"))
            .map(|c| {
                class_labels
                    .get(&("cat01".to_owned(), c.to_owned()))
                    .or_else(|| class_labels.get(&("tab".to_owned(), c.to_owned())))
                    .cloned()
                    .unwrap_or_else(|| c.to_owned())
            })
            .unwrap_or_default();
        let unit = val_node.attribute("unit").unwrap_or("").to_owned();
        let val = collect_text(val_node).trim().to_owned();
        value_rows.push(vec![time, area, cat, val, unit]);
    }

    let mut sections = Vec::new();
    if !value_rows.is_empty() {
        sections.push(TableSection {
            title: "統計データ明細 (VALUE)".into(),
            headers: vec![
                "時間軸".into(),
                "地域".into(),
                "分類・表章項目".into(),
                "値".into(),
                "単位".into(),
            ],
            rows: value_rows,
        });
    }

    GovDocument {
        kind: DocKind::EstatSdmx,
        format_id: Some("estat-sdmx".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields: collect_leaf_fields(root, DEFAULT_MAX_FIELDS),
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn inspect_sdmx(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let header_id = first_descendant_text(root, &["ID"]);
    let title = first_descendant_text(root, &["Name"])
        .or_else(|| {
            header_id
                .clone()
                .map(|id| format!("SDMX-ML 統計データセット ({id})"))
        })
        .unwrap_or_else(|| "SDMX-ML 統計データセット".into());

    let mut metadata = Vec::new();
    if let Some(id) = header_id {
        metadata.push(KeyValue {
            label: "メッセージ ID".into(),
            value: id,
        });
    }
    if let Some(prepared) = first_descendant_text(root, &["Prepared"]) {
        metadata.push(KeyValue {
            label: "作成日時".into(),
            value: prepared,
        });
    }
    if let Some(sender) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Sender")
    {
        let label = child_text(sender, "Name")
            .or_else(|| sender.attribute("id"))
            .unwrap_or("");
        if !label.is_empty() {
            metadata.push(KeyValue {
                label: "送信機関 (Sender)".into(),
                value: label.to_owned(),
            });
        }
    }

    let mut obs_rows = Vec::new();
    for series in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Series")
    {
        if obs_rows.len() >= 256 {
            break;
        }
        let series_key: String = series
            .attributes()
            .filter(|a| !a.name().starts_with("xmlns"))
            .map(|a| format!("{}={}", a.name(), a.value()))
            .collect::<Vec<_>>()
            .join(", ");

        for obs in series
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Obs")
        {
            if obs_rows.len() >= 256 {
                break;
            }
            let time = obs
                .attribute("TIME_PERIOD")
                .or_else(|| {
                    obs.children()
                        .find(|c| c.is_element() && c.tag_name().name() == "ObsDimension")
                        .and_then(|c| c.attribute("value"))
                })
                .unwrap_or("")
                .to_owned();
            let value = obs
                .attribute("OBS_VALUE")
                .or_else(|| {
                    obs.children()
                        .find(|c| c.is_element() && c.tag_name().name() == "ObsValue")
                        .and_then(|c| c.attribute("value"))
                })
                .unwrap_or("")
                .to_owned();
            let status = obs.attribute("OBS_STATUS").unwrap_or("").to_owned();
            obs_rows.push(vec![series_key.clone(), time, value, status]);
        }
    }

    let mut sections = Vec::new();
    if !obs_rows.is_empty() {
        sections.push(TableSection {
            title: "観測値明細 (SDMX Obs)".into(),
            headers: vec![
                "系列キー (Series)".into(),
                "時点 (TIME_PERIOD)".into(),
                "観測値 (OBS_VALUE)".into(),
                "ステータス".into(),
            ],
            rows: obs_rows,
        });
    }

    GovDocument {
        kind: DocKind::EstatSdmx,
        format_id: Some("estat-sdmx".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields: collect_leaf_fields(root, DEFAULT_MAX_FIELDS),
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    }
}

fn collect_leaf_fields(root: Node<'_, '_>, max_fields: usize) -> Vec<FieldEntry> {
    let mut fields = Vec::new();
    let mut stack: Vec<(Node<'_, '_>, String)> = vec![(root, String::new())];
    while let Some((node, prefix)) = stack.pop() {
        if fields.len() >= max_fields {
            break;
        }
        let mut children: Vec<Node<'_, '_>> = node.children().filter(|c| c.is_element()).collect();
        children.reverse();
        for child in children {
            let name = child.tag_name().name();
            if name == "Signature" {
                continue;
            }
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let has_elem_child = child.children().any(|c| c.is_element());
            if has_elem_child {
                stack.push((child, path));
            } else if let Some(text) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
                fields.push(FieldEntry {
                    path,
                    source_path: None,
                    value: text.to_owned(),
                });
                if fields.len() >= max_fields {
                    break;
                }
            }
        }
    }
    fields
}
