// SPDX-License-Identifier: MIT OR Apache-2.0

//! Specialized reader for Japanese Social Insurance & Employment Insurance notices
//! (日本年金機構・ハローワーク主要公文書 XML: 資格取得/喪失確認通知書・算定基礎/月額変更決定通知書・
//! 保険料納入告知額通知書・雇用保険離職票).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, format_jp_date_node, format_yen_if_integer, looks_like_xml,
        sniff_head,
    },
};

const SOCIAL_INSURANCE_ROOT_MARKERS: &[&str] = &[
    "<社会保険通知書",
    "<健康保険厚生年金保険",
    "<資格取得確認通知書",
    "<資格喪失確認通知書",
    "<標準報酬決定通知書",
    "<算定基礎決定通知書",
    "<保険料納入告知額通知書",
    "<雇用保険被保険者資格取得等確認通知書",
    "<雇用保険被保険者離職票",
    "<離職票",
    "nenkin.go.jp/xml",
    "hellowork.mhlw.go.jp/xml",
];

/// Return true if bytes represent a dedicated Japanese Social or Employment Insurance notice XML.
///
/// Generic `<公文書>` envelopes continue to be classified as [`DocKind::EgovOfficial`] for
/// backward compatibility.
pub fn is_social_insurance_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    SOCIAL_INSURANCE_ROOT_MARKERS
        .iter()
        .any(|m| head.contains(m))
}

/// Inspect a Social or Employment Insurance notice XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Social or Employment Insurance notice XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let title = first_descendant_text(root, &["通知書名称", "帳票名称", "件名", "表題"])
        .unwrap_or_else(|| root.tag_name().name().to_owned());

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["発行機関", "年金事務所名", "公共職業安定所名"][..],
            "発行機関",
        ),
        (&["事業所整理記号"][..], "事業所整理記号"),
        (&["事業所番号", "適用事業所番号"][..], "事業所番号"),
        (&["事業所名称", "事業主名称"][..], "事業所名称"),
        (&["事業所所在地"][..], "事業所所在地"),
        (
            &["到達番号", "受付番号", "通知書番号"][..],
            "通知・受付番号",
        ),
        (&["対象年月", "適用年月"][..], "対象・適用年月"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }
    if let Some(node) = root.descendants().find(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "通知年月日" | "決定年月日" | "交付年月日"
            )
    }) {
        let dt = format_jp_date_node(node).unwrap_or_else(|| collect_text(node).trim().to_owned());
        if !dt.is_empty() {
            metadata.push(KeyValue {
                label: "通知・決定年月日".into(),
                value: dt,
            });
        }
    }
    for (tags, label) in [
        (
            &["納入告知額", "保険料合計額", "領収済額"][..],
            "納入告知額 / 保険料合計",
        ),
        (&["健康保険料"][..], "健康保険料"),
        (&["厚生年金保険料"][..], "厚生年金保険料"),
        (&["子ども子育て拠出金"][..], "子ども・子育て拠出金"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: format_yen_if_integer(&val),
            });
        }
    }

    let mut insured_rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "被保険者" | "被保険者明細" | "対象者" | "離職者"
            )
    }) {
        if insured_rows.len() >= 256 {
            break;
        }
        let id = child_text(item, "被保険者整理番号")
            .or_else(|| child_text(item, "雇用保険被保険者番号"))
            .or_else(|| child_text(item, "基礎年金番号"))
            .unwrap_or("")
            .to_owned();
        let name = child_text(item, "被保険者氏名")
            .or_else(|| child_text(item, "氏名"))
            .unwrap_or("")
            .to_owned();
        let birth = child_text(item, "生年月日").unwrap_or("").to_owned();
        let event_date = child_text(item, "資格取得年月日")
            .or_else(|| child_text(item, "資格喪失年月日"))
            .or_else(|| child_text(item, "離職年月日"))
            .or_else(|| child_text(item, "改定年月"))
            .or_else(|| child_text(item, "適用年月日"))
            .unwrap_or("")
            .to_owned();
        let amount = child_text(item, "標準報酬月額")
            .or_else(|| child_text(item, "標準賞与額"))
            .or_else(|| child_text(item, "賃金日額"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        let note = child_text(item, "離職理由")
            .or_else(|| child_text(item, "備考"))
            .or_else(|| child_text(item, "種別"))
            .unwrap_or("")
            .to_owned();
        if !id.is_empty() || !name.is_empty() || !amount.is_empty() {
            insured_rows.push(vec![id, name, birth, event_date, amount, note]);
        }
    }

    let mut sections = Vec::new();
    if !insured_rows.is_empty() {
        sections.push(TableSection {
            title: "被保険者明細".into(),
            headers: vec![
                "整理番号 / 被保険者番号".into(),
                "氏名".into(),
                "生年月日".into(),
                "取得・喪失・改定日".into(),
                "標準報酬月額 / 賃金日額".into(),
                "備考・理由".into(),
            ],
            rows: insured_rows,
        });
    }

    Ok(GovDocument {
        kind: DocKind::SocialInsuranceNotice,
        format_id: Some("jp-social-insurance".into()),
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
    })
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
