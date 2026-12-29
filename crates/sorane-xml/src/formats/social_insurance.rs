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
    "<時間外労働休日労働に関する協定届",
    "<三六協定届",
    "<就業規則届",
    "<就業規則変更届",
    "<労働保険概算確定保険料申告書",
    "<労働保険料申告書",
    "<労働者死傷病報告",
    "nenkin.go.jp/xml",
    "hellowork.mhlw.go.jp/xml",
    "mhlw.go.jp/rouki/xml",
];

/// Return true if bytes represent a dedicated Japanese Social, Employment, or Labor Insurance /
/// Labor Standards notice or filing XML.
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

/// Inspect a Social, Employment, or Labor Insurance XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed Social, Employment, or Labor Insurance XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let title = first_descendant_text(
        root,
        &["通知書名称", "届出名称", "帳票名称", "件名", "表題"],
    )
    .unwrap_or_else(|| root.tag_name().name().to_owned());

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &[
                "発行機関",
                "年金事務所名",
                "公共職業安定所名",
                "提出先労働基準監督署",
            ][..],
            "発行・提出先機関",
        ),
        (&["事業所整理記号"][..], "事業所整理記号"),
        (
            &["事業所番号", "適用事業所番号", "労働保険番号"][..],
            "事業所・労働保険番号",
        ),
        (
            &["事業所名称", "事業主名称", "事業場の名称"][..],
            "事業所名称",
        ),
        (&["事業所所在地", "事業場の所在地"][..], "事業所所在地"),
        (&["事業の種類"][..], "事業の種類"),
        (
            &["到達番号", "受付番号", "通知書番号"][..],
            "通知・受付番号",
        ),
        (
            &["対象年月", "適用年月", "協定有効期間", "保険年度"][..],
            "対象期間・年度",
        ),
        (&["特別条項有無", "特別条項"][..], "特別条項"),
        (&["災害発生日時", "発生日時"][..], "災害発生日時"),
        (&["傷病名", "傷病の部位及び程度"][..], "傷病名・程度"),
        (&["休業見込日数"][..], "休業見込日数"),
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
                "通知年月日" | "決定年月日" | "交付年月日" | "協定成立年月日" | "提出年月日"
            )
    }) {
        let dt = format_jp_date_node(node).unwrap_or_else(|| collect_text(node).trim().to_owned());
        if !dt.is_empty() {
            metadata.push(KeyValue {
                label: "通知・届出年月日".into(),
                value: dt,
            });
        }
    }
    for (tags, label) in [
        (
            &[
                "納入告知額",
                "保険料合計額",
                "領収済額",
                "納付すべき保険料額",
            ][..],
            "納入告知額 / 保険料合計",
        ),
        (&["健康保険料"][..], "健康保険料"),
        (&["厚生年金保険料"][..], "厚生年金保険料"),
        (&["子ども子育て拠出金"][..], "子ども・子育て拠出金"),
        (&["確定保険料算定基礎賃金総額", "賃金総額"][..], "賃金総額"),
        (&["確定保険料額"][..], "確定保険料額"),
        (&["概算保険料額"][..], "概算保険料額"),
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

    // 36協定届: 業務の種類別 時間外労働上限テーブル
    let mut overtime_rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "業務明細" | "時間外労働明細" | "協定対象業務"
            )
    }) {
        if overtime_rows.len() >= 128 {
            break;
        }
        let job = first_descendant_text(item, &["業務の種類", "業務名"]).unwrap_or_default();
        let workers =
            first_descendant_text(item, &["労働者数", "対象労働者数"]).unwrap_or_default();
        let day_lim = first_descendant_text(item, &["一日延長時間", "1日上限"]).unwrap_or_default();
        let month_lim = first_descendant_text(item, &["一箇月延長時間", "1箇月上限", "月上限"])
            .unwrap_or_default();
        let year_lim =
            first_descendant_text(item, &["一年延長時間", "1年上限", "年上限"]).unwrap_or_default();
        if !job.is_empty() || !month_lim.is_empty() {
            overtime_rows.push(vec![job, workers, day_lim, month_lim, year_lim]);
        }
    }
    if !overtime_rows.is_empty() {
        sections.push(TableSection {
            title: "36協定 対象業務・延長時間上限一覧".into(),
            headers: vec![
                "業務の種類".into(),
                "労働者数".into(),
                "1日上限".into(),
                "1箇月上限".into(),
                "1年上限".into(),
            ],
            rows: overtime_rows,
        });
    }

    // 労働保険年度更新: 保険料算定内訳テーブル
    let mut labor_ins_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "保険料内訳" | "労働保険内訳"))
    {
        if labor_ins_rows.len() >= 64 {
            break;
        }
        let kind = first_descendant_text(item, &["保険区分", "区分"]).unwrap_or_default();
        let wages = first_descendant_text(item, &["賃金総額"])
            .map(|v| format_yen_if_integer(&v))
            .unwrap_or_default();
        let rate = first_descendant_text(item, &["保険料率"]).unwrap_or_default();
        let premium = first_descendant_text(item, &["保険料額"])
            .map(|v| format_yen_if_integer(&v))
            .unwrap_or_default();
        if !kind.is_empty() || !premium.is_empty() {
            labor_ins_rows.push(vec![kind, wages, rate, premium]);
        }
    }
    if !labor_ins_rows.is_empty() {
        sections.push(TableSection {
            title: "労働保険料算定内訳".into(),
            headers: vec![
                "保険区分".into(),
                "賃金総額".into(),
                "保険料率".into(),
                "保険料額".into(),
            ],
            rows: labor_ins_rows,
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
