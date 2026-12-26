// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MIC Political Funds Balance Report & Audit Report XML
//! (総務省 政治資金収支報告書・政治資金監査報告書 XML — mandatory online filing from Jan 2027).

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

const POLITICAL_FUNDS_MARKERS: &[&str] = &[
    "kyoudou.soumu.go.jp",
    "seijishikin",
    "<SYUSHI_HOUKOKUSYO",
    "<SHUSHI_HOUKOKUSHO",
    "<KANSA_HOUKOKUSYO",
    "<政治資金収支報告書",
    "<政治資金監査報告書",
    "<収支報告書",
];

/// Return true if bytes represent a MIC Political Funds Balance Report or Audit Report XML.
pub fn is_political_funds_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if POLITICAL_FUNDS_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    (head.contains("政治団体") && (head.contains("会計責任者") || head.contains("収支")))
        || (head.contains("登録政治資金監査人") && head.contains("監査"))
}

/// Inspect a Political Funds Report XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Political Funds Report XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let is_audit = matches!(
        root.tag_name().name(),
        "政治資金監査報告書" | "KANSA_HOUKOKUSYO"
    ) || first_descendant_text(root, &["登録政治資金監査人", "監査人氏名"])
        .is_some();

    let org_name = first_descendant_text(
        root,
        &[
            "政治団体の名称",
            "政治団体名称",
            "団体名称",
            "DANTAI_NM",
            "OrganizationName",
        ],
    );
    let year = first_descendant_text(
        root,
        &[
            "報告年分",
            "対象年分",
            "開催年",
            "HOUKOKU_NEN",
            "ReportYear",
        ],
    );

    let base_title = if is_audit {
        "政治資金監査報告書"
    } else {
        "政治資金収支報告書"
    };
    let title = match (org_name.as_deref(), year.as_deref()) {
        (Some(name), Some(y)) => format!("{base_title}（{y}・{name}）"),
        (Some(name), None) => format!("{base_title}（{name}）"),
        (None, Some(y)) => format!("{base_title}（{y}）"),
        (None, None) => base_title.to_owned(),
    };

    let mut metadata = Vec::new();
    if let Some(y) = year {
        metadata.push(KeyValue {
            label: "対象年分".into(),
            value: y,
        });
    }
    if let Some(name) = org_name {
        metadata.push(KeyValue {
            label: "政治団体の名称".into(),
            value: name,
        });
    }
    for (tags, label) in [
        (
            &["政治団体の区分", "団体区分", "DANTAI_KBN"][..],
            "団体区分",
        ),
        (
            &["代表者の氏名", "代表者氏名", "DAIHYO_NM"][..],
            "代表者氏名",
        ),
        (
            &["会計責任者の氏名", "会計責任者氏名", "KAIKEI_NM"][..],
            "会計責任者氏名",
        ),
        (
            &["事務担当者の氏名", "事務担当者氏名"][..],
            "事務担当者氏名",
        ),
        (
            &["主たる事務所の所在地", "所在地", "SHOZAICHI"][..],
            "主たる事務所所在地",
        ),
        (
            &["国会議員関係政治団体の区分", "関係公職の候補者"][..],
            "関係公職候補者・区分",
        ),
        (
            &["登録政治資金監査人", "監査人氏名"][..],
            "登録政治資金監査人",
        ),
        (&["監査人登録番号", "登録番号"][..], "監査人登録番号"),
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
                "提出年月日" | "作成年月日" | "監査年月日" | "TEISHUTSU_DT"
            )
    }) {
        let dt = format_jp_date_node(node).unwrap_or_else(|| collect_text(node).trim().to_owned());
        if !dt.is_empty() {
            metadata.push(KeyValue {
                label: "提出・作成年月日".into(),
                value: dt,
            });
        }
    }

    let mut sections = Vec::new();

    // Balance summary table
    let mut summary_rows = Vec::new();
    for (tags, label) in [
        (
            &["収入総額", "SYUNYU_SOUGAKU", "TotalIncome"][..],
            "収入総額",
        ),
        (
            &["前年からの繰越額", "前年繰越額", "ZEN_KURIKOSHI"][..],
            "前年からの繰越額",
        ),
        (
            &["本年の収入額", "本年収入額", "HON_SYUNYU"][..],
            "本年の収入額",
        ),
        (
            &["支出総額", "SHISHUTSU_SOUGAKU", "TotalExpenditure"][..],
            "支出総額",
        ),
        (
            &["翌年への繰越額", "翌年繰越額", "YOKU_KURIKOSHI"][..],
            "翌年への繰越額",
        ),
    ] {
        if let Some(raw) = first_descendant_text(root, tags) {
            summary_rows.push(vec![label.to_owned(), format_yen_if_integer(&raw)]);
        }
    }
    if !summary_rows.is_empty() {
        sections.push(TableSection {
            title: "収支の総括".into(),
            headers: vec!["項目".into(), "金額".into()],
            rows: summary_rows,
        });
    }

    // Income items (寄附・パーティ・借入金等)
    let income_rows = collect_transaction_rows(
        root,
        &[
            "収入明細",
            "寄附明細",
            "特定パーティー対価明細",
            "SYUNYU_MEISAI",
            "KIFU_MEISAI",
            "IncomeItem",
        ],
    );
    if !income_rows.is_empty() {
        sections.push(TableSection {
            title: "収入・寄附明細".into(),
            headers: vec![
                "区分・項目".into(),
                "寄附者・相手方".into(),
                "金額".into(),
                "年月日".into(),
                "住所・備考".into(),
            ],
            rows: income_rows,
        });
    }

    // Expenditure items
    let expense_rows = collect_transaction_rows(
        root,
        &[
            "支出明細",
            "政治活動費明細",
            "経常経費明細",
            "SHISHUTSU_MEISAI",
            "ExpenseItem",
        ],
    );
    if !expense_rows.is_empty() {
        sections.push(TableSection {
            title: "支出明細".into(),
            headers: vec![
                "費目・区分".into(),
                "支出先・相手方".into(),
                "金額".into(),
                "年月日".into(),
                "目的・住所".into(),
            ],
            rows: expense_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS);
    Ok(GovDocument {
        kind: DocKind::PoliticalFundsReport,
        format_id: Some("political-funds".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: root.default_namespace().map(str::to_owned),
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn collect_transaction_rows(root: Node<'_, '_>, item_tags: &[&str]) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && item_tags.contains(&n.tag_name().name()))
    {
        if rows.len() >= 256 {
            break;
        }
        let category = child_text(item, "項目")
            .or_else(|| child_text(item, "費目"))
            .or_else(|| child_text(item, "区分"))
            .or_else(|| child_text(item, "Category"))
            .unwrap_or("")
            .to_owned();
        let counterparty = child_text(item, "寄附者氏名")
            .or_else(|| child_text(item, "氏名又は名称"))
            .or_else(|| child_text(item, "支出先"))
            .or_else(|| child_text(item, "相手方"))
            .or_else(|| child_text(item, "Counterparty"))
            .unwrap_or("")
            .to_owned();
        let amount = child_text(item, "金額")
            .or_else(|| child_text(item, "KINGAKU"))
            .or_else(|| child_text(item, "Amount"))
            .map(format_yen_if_integer)
            .unwrap_or_default();
        let date = child_text(item, "年月日")
            .or_else(|| child_text(item, "受領年月日"))
            .or_else(|| child_text(item, "支出年月日"))
            .or_else(|| child_text(item, "Date"))
            .unwrap_or("")
            .to_owned();
        let note = child_text(item, "目的")
            .or_else(|| child_text(item, "住所"))
            .or_else(|| child_text(item, "備考"))
            .or_else(|| child_text(item, "Purpose"))
            .unwrap_or("")
            .to_owned();
        if !category.is_empty() || !counterparty.is_empty() || !amount.is_empty() {
            rows.push(vec![category, counterparty, amount, date, note]);
        }
    }
    rows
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
