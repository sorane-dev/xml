// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for PMDA / ICH eCTD (Electronic Common Technical Document) Backbone XML:
//! - ICH eCTD v3.2.2 (`index.xml` `<ectd:ectd>` & JP regional `jp-regional.xml` `<jp:jp-ectd>`)
//! - ICH eCTD v4.0 RPS (`<PORP_IN000001UV>` / `<submissionUnit>`)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

const ECTD_MARKERS: &[&str] = &[
    "<ectd:ectd",
    "<jp:jp-ectd",
    "<jp-ectd",
    "ich-ectd",
    "jp-regional",
    "m1-administrative-information-and-prescribing-information",
    "<PORP_IN000001UV",
];

/// Return true if bytes represent a PMDA / ICH eCTD v3.2.2 or v4.0 backbone XML.
pub fn is_pmda_ectd_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if ECTD_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    head.contains("<submissionUnit")
        && (head.contains("urn:hl7-org:v3") || head.contains("contextOfUse"))
}

/// Inspect a PMDA / ICH eCTD backbone XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed PMDA / ICH eCTD backbone XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let root_name = root.tag_name().name();
    let is_v4 = root_name == "PORP_IN000001UV"
        || root
            .descendants()
            .any(|n| n.is_element() && n.tag_name().name() == "submissionUnit");
    let is_jp_regional = root_name == "jp-ectd"
        || root
            .descendants()
            .any(|n| n.is_element() && n.tag_name().name() == "jp-envelope");

    let spec_label = if is_v4 {
        "ICH eCTD v4.0 (RPS) 提出バックボーン"
    } else if is_jp_regional {
        "PMDA eCTD v3.2.2 JP Regional (jp-regional.xml)"
    } else {
        "ICH eCTD v3.2.2 バックボーン (index.xml)"
    };

    let dtd_version = root.attribute("dtd-version").map(str::to_owned);
    let applicant = first_descendant_text(root, &["applicant", "applicant-name", "sponsor"]);
    let brand_name = first_descendant_text(
        root,
        &[
            "brand-name",
            "product-name",
            "generic-name",
            "active-ingredient",
        ],
    );
    let app_number = first_descendant_text(
        root,
        &[
            "application-number",
            "ectd-id",
            "submission-id",
            "reception-number",
        ],
    );
    let seq_number = first_descendant_text(
        root,
        &[
            "submission-sequence",
            "sequence-number",
            "related-sequence-number",
        ],
    );
    let sub_type = first_descendant_text(root, &["submission-type", "application-type"]);
    let sub_date = first_descendant_text(root, &["submission-date", "date-of-submission"]);

    // Collect leaves (v3.2.2 <leaf>) or documents (v4.0 <document>)
    let mut leaf_rows = Vec::new();
    let mut op_new = 0usize;
    let mut op_replace = 0usize;
    let mut op_delete = 0usize;
    let mut op_append = 0usize;

    for node in root.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "leaf" => {
                let id = node
                    .attribute("ID")
                    .or_else(|| node.attribute("id"))
                    .unwrap_or("");
                let op = node.attribute("operation").unwrap_or("new");
                match op {
                    "new" => op_new += 1,
                    "replace" => op_replace += 1,
                    "delete" => op_delete += 1,
                    "append" => op_append += 1,
                    _ => {}
                }
                let href = node
                    .attributes()
                    .find(|a| a.name() == "href")
                    .map(|a| a.value())
                    .unwrap_or("");
                let checksum = node.attribute("checksum").unwrap_or("");
                let ctype = node.attribute("checksum-type").unwrap_or("");
                let leaf_title = first_descendant_text(node, &["title"]).unwrap_or_default();
                let module = infer_ctd_module(node, href);
                let cs_display = if checksum.is_empty() {
                    String::new()
                } else if ctype.is_empty() {
                    checksum.to_owned()
                } else {
                    format!("{ctype}:{checksum}")
                };
                leaf_rows.push(vec![
                    module.to_owned(),
                    id.to_owned(),
                    leaf_title,
                    op.to_owned(),
                    href.to_owned(),
                    cs_display,
                ]);
            }
            "document" if is_v4 => {
                let id = node
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "id")
                    .and_then(|n| n.attribute("root").or_else(|| n.attribute("extension")))
                    .unwrap_or("");
                let leaf_title = first_descendant_text(node, &["title"]).unwrap_or_default();
                let href = node
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "reference")
                    .and_then(|n| n.attribute("value"))
                    .unwrap_or("");
                let hash = node
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "integrityCheck")
                    .and_then(|n| n.text())
                    .unwrap_or("")
                    .trim();
                op_new += 1;
                leaf_rows.push(vec![
                    "RPS".into(),
                    id.to_owned(),
                    leaf_title,
                    "v4".into(),
                    href.to_owned(),
                    hash.to_owned(),
                ]);
            }
            _ => {}
        }
    }

    let title = match (brand_name.as_deref(), seq_number.as_deref()) {
        (Some(drug), Some(seq)) => format!("PMDA eCTD（{drug} / Seq {seq}）"),
        (Some(drug), None) => format!("PMDA eCTD（{drug}）"),
        (None, Some(seq)) => format!("{spec_label}（Seq {seq}）"),
        (None, None) => spec_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "eCTD 規格".into(),
        value: spec_label.into(),
    }];
    if let Some(v) = dtd_version {
        metadata.push(KeyValue {
            label: "DTD バージョン".into(),
            value: v,
        });
    }
    if let Some(v) = applicant {
        metadata.push(KeyValue {
            label: "申請者".into(),
            value: v,
        });
    }
    if let Some(v) = brand_name {
        metadata.push(KeyValue {
            label: "販売名・成分名".into(),
            value: v,
        });
    }
    if let Some(v) = app_number {
        metadata.push(KeyValue {
            label: "申請番号・識別子".into(),
            value: v,
        });
    }
    if let Some(v) = seq_number {
        metadata.push(KeyValue {
            label: "シーケンス番号".into(),
            value: v,
        });
    }
    if let Some(v) = sub_type {
        metadata.push(KeyValue {
            label: "申請区分".into(),
            value: v,
        });
    }
    if let Some(v) = sub_date {
        metadata.push(KeyValue {
            label: "提出日".into(),
            value: v,
        });
    }
    metadata.push(KeyValue {
        label: "リーフ総数".into(),
        value: format!(
            "{} 件（new: {op_new}, replace: {op_replace}, append: {op_append}, delete: {op_delete}）",
            leaf_rows.len()
        ),
    });

    let mut sections = Vec::new();
    if !leaf_rows.is_empty() {
        sections.push(TableSection {
            title: "eCTD リーフ・提出文書一覧".into(),
            headers: vec![
                "モジュール".into(),
                "Leaf ID".into(),
                "文書タイトル".into(),
                "操作".into(),
                "ファイルパス".into(),
                "チェックサム".into(),
            ],
            rows: leaf_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    Ok(GovDocument {
        kind: DocKind::PmdaEctd,
        format_id: Some("pmda-ectd".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn infer_ctd_module(node: Node<'_, '_>, href: &str) -> &'static str {
    for anc in node.ancestors() {
        if !anc.is_element() {
            continue;
        }
        let n = anc.tag_name().name();
        if n.starts_with("m1-") || n == "jp-ectd" {
            return "M1";
        }
        if n.starts_with("m2-") {
            return "M2";
        }
        if n.starts_with("m3-") {
            return "M3";
        }
        if n.starts_with("m4-") {
            return "M4";
        }
        if n.starts_with("m5-") {
            return "M5";
        }
    }
    if href.starts_with("m1/") {
        "M1"
    } else if href.starts_with("m2/") {
        "M2"
    } else if href.starts_with("m3/") {
        "M3"
    } else if href.starts_with("m4/") {
        "M4"
    } else if href.starts_with("m5/") {
        "M5"
    } else {
        "-"
    }
}
