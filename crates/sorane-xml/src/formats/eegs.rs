// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for METI/MOE EEGS Electronic Reporting XML
//! (省エネ法・温対法・フロン法 電子報告システム XML).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_text,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const EEGS_MARKERS: &[&str] = &[
    "eegs.env.go.jp",
    "ghg-santeikohyo",
    "<EEGS",
    "<温対法報告書",
    "<省エネ法定期報告書",
    "<フロン法報告書",
    "<特定排出者報告書",
    "<SpecifiedEmitterReport",
    "<EnergyConservationReport",
    "<FluorocarbonsReport",
];

/// Return true if bytes represent an EEGS (省エネ法・温対法・フロン法) electronic report XML.
pub fn is_eegs_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if EEGS_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    (head.contains("特定排出者")
        || head.contains("特定事業者")
        || head.contains("フロン類算定漏えい量"))
        && (head.contains("排出量")
            || head.contains("エネルギー使用量")
            || head.contains("報告年度"))
}

/// Inspect an EEGS electronic report XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed EEGS electronic report XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let root_name = root.tag_name().name();
    let report_kind = detect_report_kind(root, root_name);

    let fiscal_year = first_descendant_text(
        root,
        &[
            "報告年度",
            "対象年度",
            "ReportingFiscalYear",
            "FiscalYear",
            "NENDO",
        ],
    );
    let company_name = first_descendant_text(
        root,
        &[
            "事業者名",
            "特定排出者名称",
            "特定事業者名称",
            "氏名又は名称",
            "CompanyName",
            "EntityName",
        ],
    );
    let corporate_number =
        first_descendant_text(root, &["法人番号", "CorporateNumber", "HOUJIN_BANGO"]);
    let form_code = first_descendant_text(
        root,
        &["様式番号", "様式ID", "FormCode", "FormId", "YOSHIKI_NO"],
    );
    let ministry = first_descendant_text(root, &["事業所管大臣", "主務大臣", "CompetentMinistry"]);

    let title = match (company_name.as_deref(), fiscal_year.as_deref()) {
        (Some(name), Some(year)) => format!("{report_kind}（{year}・{name}）"),
        (Some(name), None) => format!("{report_kind}（{name}）"),
        (None, Some(year)) => format!("{report_kind}（{year}）"),
        (None, None) => report_kind.to_owned(),
    };

    let mut metadata = Vec::new();
    metadata.push(KeyValue {
        label: "報告制度".into(),
        value: report_kind.into(),
    });
    if let Some(y) = fiscal_year {
        metadata.push(KeyValue {
            label: "報告年度".into(),
            value: y,
        });
    }
    if let Some(name) = company_name {
        metadata.push(KeyValue {
            label: "事業者名".into(),
            value: name,
        });
    }
    if let Some(cn) = corporate_number {
        metadata.push(KeyValue {
            label: "法人番号".into(),
            value: cn,
        });
    }
    if let Some(fc) = form_code {
        metadata.push(KeyValue {
            label: "様式".into(),
            value: fc,
        });
    }
    if let Some(min) = ministry {
        metadata.push(KeyValue {
            label: "事業所管大臣".into(),
            value: min,
        });
    }

    let mut sections = Vec::new();
    collect_eegs_tables(root, &mut sections);

    let mut fields = Vec::new();
    collect_leaf_fields(root, "", &mut fields, DEFAULT_MAX_FIELDS);

    Ok(GovDocument {
        kind: DocKind::EegsEnvReport,
        format_id: Some("eegs-env-report".into()),
        title,
        root_element: root_name.to_owned(),
        namespace: root.tag_name().namespace().map(str::to_owned),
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

fn detect_report_kind(root: Node<'_, '_>, root_name: &str) -> &'static str {
    let lower = root_name.to_ascii_lowercase();
    if root_name.contains("温対法")
        || lower.contains("emitter")
        || lower.contains("ghg")
        || first_descendant_text(
            root,
            &["温室効果ガス排出量合計", "調整後温室効果ガス排出量"],
        )
        .is_some()
    {
        "温対法 温室効果ガス排出量報告書 (EEGS)"
    } else if root_name.contains("フロン")
        || lower.contains("fluorocarbon")
        || first_descendant_text(root, &["算定漏えい量", "フロン類の種類"]).is_some()
    {
        "フロン法 算定漏えい量報告書 (EEGS)"
    } else if root_name.contains("省エネ")
        || lower.contains("energy")
        || first_descendant_text(root, &["原油換算エネルギー使用量", "エネルギー使用量合計"])
            .is_some()
    {
        "省エネ法 定期報告書 (EEGS)"
    } else {
        "EEGS 環境・エネルギー電子報告書"
    }
}

fn collect_eegs_tables(root: Node<'_, '_>, sections: &mut Vec<TableSection>) {
    let facility_headers = ["事業所名", "所在地", "排出量", "エネルギー使用量", "備考"];
    let mut facility_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "事業所" | "特定事業所" | "Facility" | "Office" | "Site"
            )
    }) {
        let name = child_text_any(node, &["事業所名", "名称", "FacilityName", "Name"]);
        let addr = child_text_any(node, &["所在地", "住所", "Address"]);
        let emission = child_text_any(
            node,
            &[
                "排出量",
                "温室効果ガス排出量",
                "CO2排出量",
                "EmissionAmount",
            ],
        );
        let energy = child_text_any(node, &["エネルギー使用量", "原油換算量", "EnergyUsage"]);
        let note = child_text_any(node, &["備考", "Note", "Remarks"]);
        if name.is_some() || emission.is_some() || energy.is_some() {
            facility_rows.push(vec![
                name.unwrap_or_default(),
                addr.unwrap_or_default(),
                emission.unwrap_or_default(),
                energy.unwrap_or_default(),
                note.unwrap_or_default(),
            ]);
        }
    }
    if !facility_rows.is_empty() {
        sections.push(TableSection {
            title: "事業所別集計".into(),
            headers: facility_headers.into_iter().map(str::to_owned).collect(),
            rows: facility_rows,
        });
    }

    let gas_headers = [
        "ガス種別 / 区分",
        "活動区分 / 用途",
        "排出量 (tCO2)",
        "算定方法 / 備考",
    ];
    let mut gas_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "排出明細" | "ガス別排出量" | "EmissionDetail" | "GasEmission" | "LeakageDetail"
            )
    }) {
        let gas = child_text_any(
            node,
            &["ガス種別", "フロン類の種類", "GasType", "Substance"],
        );
        let activity = child_text_any(node, &["活動区分", "区分", "Activity", "Category"]);
        let amount = child_text_any(
            node,
            &[
                "CO2換算排出量",
                "排出量",
                "算定漏えい量",
                "Amount",
                "CO2Equivalent",
            ],
        );
        let note = child_text_any(node, &["算定方法", "備考", "Method", "Note"]);
        if gas.is_some() || amount.is_some() {
            gas_rows.push(vec![
                gas.unwrap_or_default(),
                activity.unwrap_or_default(),
                amount.unwrap_or_default(),
                note.unwrap_or_default(),
            ]);
        }
    }
    if !gas_rows.is_empty() {
        sections.push(TableSection {
            title: "排出・漏えい明細".into(),
            headers: gas_headers.into_iter().map(str::to_owned).collect(),
            rows: gas_rows,
        });
    }
}

fn child_text_any(node: Node<'_, '_>, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| child_text(node, name).map(str::to_owned))
}

fn collect_leaf_fields(
    node: Node<'_, '_>,
    prefix: &str,
    fields: &mut Vec<FieldEntry>,
    max_fields: usize,
) {
    if fields.len() >= max_fields {
        return;
    }
    for child in node.children().filter(|n| n.is_element()) {
        if fields.len() >= max_fields {
            break;
        }
        let name = child.tag_name().name();
        if name == "Signature" {
            continue;
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let has_elem_children = child.children().any(|c| c.is_element());
        if has_elem_children {
            collect_leaf_fields(child, &path, fields, max_fields);
        } else {
            let val = collect_text(child);
            if !val.is_empty() {
                fields.push(FieldEntry::new(path, val));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_eegs_ontai_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<温対法報告書 xmlns="https://eegs.env.go.jp/schema/ontai/v1">
  <報告年度>令和7年度</報告年度>
  <様式番号>様式第1</様式番号>
  <特定排出者名称>株式会社ソラネ製作所</特定排出者名称>
  <法人番号>1234567890123</法人番号>
  <事業所管大臣>経済産業大臣</事業所管大臣>
  <温室効果ガス排出量合計>12450</温室効果ガス排出量合計>
  <事業所>
    <事業所名>東京工場</事業所名>
    <所在地>東京都大田区1-2-3</所在地>
    <排出量>8200</排出量>
    <エネルギー使用量>4100</エネルギー使用量>
  </事業所>
  <排出明細>
    <ガス種別>エネルギー起源CO2</ガス種別>
    <活動区分>都市ガス燃焼</活動区分>
    <CO2換算排出量>8200</CO2換算排出量>
    <算定方法>標準排出係数</算定方法>
  </排出明細>
</温対法報告書>"#
            .as_bytes();

        assert!(is_eegs_xml(xml));
        let doc = inspect(xml).expect("inspect eegs");
        assert_eq!(doc.kind, DocKind::EegsEnvReport);
        assert!(doc.title.contains("温対法"));
        assert!(doc.title.contains("株式会社ソラネ製作所"));
        assert_eq!(doc.sections.len(), 2);
        assert_eq!(doc.sections[0].rows[0][0], "東京工場");
        assert_eq!(doc.sections[1].rows[0][0], "エネルギー起源CO2");
    }
}
