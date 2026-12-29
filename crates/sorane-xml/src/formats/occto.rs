// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for OCCTO (電力広域的運営推進機関) Wide-Area Grid System Plan Submission XML
//! (広域機関システム 計画提出 XML: 発電販売計画・需要調達計画・連系線利用計画・作業停止計画・供給計画).

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

const OCCTO_MARKERS: &[&str] = &[
    "occto.or.jp",
    "<HatsudenHanbaiKeikaku",
    "<JuyoChotatsuKeikaku",
    "<RenkeisenRiyoKeikaku",
    "<SagyoteishiKeikaku",
    "<KyokyuKeikaku",
    "<発電販売計画",
    "<需要調達計画",
    "<連系線利用計画",
    "<作業停止計画",
    "<供給計画",
    "<BPID>",
];

/// Return true if bytes represent an OCCTO wide-area power grid plan XML document.
pub fn is_occto_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if OCCTO_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    head.contains("<情報区分コード")
        && (head.contains("<対象年月日")
            || head.contains("<BGコード")
            || head.contains("<事業者コード"))
}

/// Inspect an OCCTO power plan XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed OCCTO power plan XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let info_code = first_descendant_text(root, &["情報区分コード", "InfoClassCode"]);
    let plan_label = classify_occto_plan(root_name, info_code.as_deref());
    let target_date = first_descendant_text(
        root,
        &["対象年月日", "計画対象年月日", "TargetDate", "対象年度"],
    );
    let title = match target_date.as_deref() {
        Some(d) => format!("電力広域機関 (OCCTO) {plan_label}（{d}）"),
        None => format!("電力広域機関 (OCCTO) {plan_label}"),
    };

    let mut metadata = Vec::new();
    for (tags, label) in [
        (&["情報区分コード", "InfoClassCode"][..], "情報区分コード"),
        (
            &["BPID", "機関コード", "事業者コード", "CompanyCode"][..],
            "事業者・BPID コード",
        ),
        (&["事業者名", "CompanyName"][..], "事業者名"),
        (
            &["BGコード", "バランシンググループコード", "BGCode"][..],
            "BG コード",
        ),
        (&["エリアコード", "AreaCode"][..], "供給エリア"),
        (
            &["対象年月日", "計画対象年月日", "TargetDate", "対象年度"][..],
            "対象日・年度",
        ),
        (&["計画種別", "PlanType", "提出種別"][..], "計画種別"),
        (&["版数", "Revision", "作成日時"][..], "版数・作成日時"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }

    let mut sections = Vec::new();

    // 1. 30-minute time-slot schedule rows (48 slots / day)
    let mut slot_rows = Vec::new();
    let mut total_kw: i64 = 0;
    let mut parsed_slots = 0usize;
    for slot in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "時間帯" | "コマ" | "TimeSlot" | "Period" | "計画値" | "Jikantai" | "PlanValue"
                )
        })
        .take(MAX_ROWS)
    {
        let time_code = slot
            .attribute("code")
            .or_else(|| slot.attribute("no"))
            .or_else(|| slot.attribute("time"))
            .map(str::to_owned)
            .or_else(|| {
                first_descendant_text(slot, &["時間帯コード", "コマ番号", "時刻", "TimeCode"])
            });
        let value = first_descendant_text(
            slot,
            &[
                "発電計画値",
                "需要計画値",
                "調達計画値",
                "販売計画値",
                "計画電力量",
                "計画値",
                "PowerValue",
                "Value",
            ],
        )
        .or_else(|| {
            if !slot.children().any(|c| c.is_element()) {
                let t = collect_text(slot);
                (!t.is_empty()).then_some(t)
            } else {
                None
            }
        });
        let remark =
            first_descendant_text(slot, &["備考", "単位", "Unit"]).unwrap_or_else(|| "kWh".into());
        if let (Some(tc), Some(val)) = (time_code, value) {
            if let Ok(n) = val.replace(',', "").trim().parse::<i64>() {
                total_kw = total_kw.saturating_add(n);
                parsed_slots += 1;
            }
            slot_rows.push(vec![tc, val, remark]);
        }
    }
    if parsed_slots > 0 {
        metadata.push(KeyValue {
            label: "時間帯コマ集計".into(),
            value: format!("{parsed_slots} コマ / 合計 {total_kw}"),
        });
    }
    if !slot_rows.is_empty() {
        sections.push(TableSection {
            title: "時間帯別計画値一覧 (30分コマ)".into(),
            headers: vec!["時間帯・コマ".into(), "計画値".into(), "単位・備考".into()],
            rows: slot_rows,
        });
    }

    // 2. Outage / facility / interconnection rows (作業停止計画・発電機明細等)
    let mut item_rows = Vec::new();
    for item in root
        .descendants()
        .filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "作業停止明細" | "発電所明細" | "連系線明細" | "OutageItem" | "GeneratorItem"
                )
        })
        .take(MAX_ROWS)
    {
        let name = first_descendant_text(item, &["設備名", "発電所名", "連系線名", "FacilityName"])
            .unwrap_or_else(|| "-".into());
        let start = first_descendant_text(item, &["開始日時", "停止開始日時", "StartDateTime"])
            .unwrap_or_else(|| "-".into());
        let end = first_descendant_text(item, &["終了日時", "停止終了日時", "EndDateTime"])
            .unwrap_or_else(|| "-".into());
        let capacity = first_descendant_text(item, &["停止出力", "定格出力", "容量", "Capacity"])
            .unwrap_or_else(|| "-".into());
        item_rows.push(vec![name, start, end, capacity]);
    }
    if !item_rows.is_empty() {
        sections.push(TableSection {
            title: "設備・作業停止明細".into(),
            headers: vec![
                "設備・発電所名".into(),
                "開始日時".into(),
                "終了日時".into(),
                "出力・容量".into(),
            ],
            rows: item_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::OcctoPowerPlan,
        format_id: Some("occto-power-plan".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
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

fn classify_occto_plan(root_name: &str, info_code: Option<&str>) -> &'static str {
    if root_name.contains("Hatsuden") || root_name.contains("発電販売") {
        "発電販売計画 XML"
    } else if root_name.contains("Juyo") || root_name.contains("需要調達") {
        "需要調達計画 XML"
    } else if root_name.contains("Renkeisen") || root_name.contains("連系線") {
        "連系線利用計画 XML"
    } else if root_name.contains("Sagyoteishi") || root_name.contains("作業停止") {
        "作業停止計画 XML"
    } else if root_name.contains("Kyokyu") || root_name.contains("供給計画") {
        "供給計画 XML"
    } else if let Some(code) = info_code {
        if code.starts_with("11") {
            "発電販売計画 XML"
        } else if code.starts_with("12") {
            "需要調達計画 XML"
        } else {
            "広域機関計画提出 XML"
        }
    } else {
        "広域機関計画提出 XML"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_occto_power_plan() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<HatsudenHanbaiKeikaku xmlns="http://www.occto.or.jp/schema/plan/v3">
  <情報区分コード>1110</情報区分コード>
  <BPID>JP9999</BPID>
  <事業者名>ソラネ発電株式会社</事業者名>
  <BGコード>BG00123</BGコード>
  <エリアコード>03</エリアコード>
  <対象年月日>2026-12-29</対象年月日>
  <時間帯リスト>
    <時間帯 code="01"><計画電力量>1200</計画電力量><単位>kWh</単位></時間帯>
    <時間帯 code="02"><計画電力量>1350</計画電力量><単位>kWh</単位></時間帯>
  </時間帯リスト>
</HatsudenHanbaiKeikaku>"#
            .as_bytes();

        assert!(is_occto_xml(xml));
        let doc = inspect(xml).expect("inspect occto");
        assert_eq!(doc.kind, DocKind::OcctoPowerPlan);
        assert!(doc.title.contains("発電販売計画"));
        assert!(doc.title.contains("2026-12-29"));
        assert_eq!(doc.sections.len(), 1);
        assert_eq!(doc.sections[0].rows.len(), 2);
        assert!(doc.metadata.iter().any(|kv| kv.value.contains("2550")));
    }
}
