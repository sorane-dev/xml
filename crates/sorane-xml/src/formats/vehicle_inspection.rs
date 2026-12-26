// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT Electronic Vehicle Inspection Certificate Intake XML
//! (国土交通省 電子車検証「車検証情報取込みファイル」XML / 自動車保有関係手続 OSS).

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, first_descendant_text, looks_like_xml,
        sniff_head,
    },
};

const VEHICLE_MARKERS: &[&str] = &[
    "denshishakensho",
    "mlit.go.jp/jidosha",
    "<CarInfo",
    "<VehicleInspectionCertificate",
    "<自動車検査証",
    "<車検証情報",
    "<電子車検証",
];

/// Return true if bytes represent an MLIT electronic vehicle inspection certificate XML.
pub fn is_vehicle_inspection_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if VEHICLE_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    (head.contains("自動車登録番号") || head.contains("CarNo") || head.contains("EntryNoCarNo"))
        && (head.contains("車台番号")
            || head.contains("VinNo")
            || head.contains("CarId")
            || head.contains("有効期間の満了する日")
            || head.contains("ValidPeriodExpirDate"))
}

/// Inspect an MLIT electronic vehicle inspection certificate XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MLIT electronic vehicle inspection certificate XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let car_no = first_descendant_text(
        root,
        &["EntryNoCarNo", "CarNo", "自動車登録番号", "車両番号"],
    );
    let car_name = first_descendant_text(root, &["CarName", "車名"]);
    let title = match (car_no.as_deref(), car_name.as_deref()) {
        (Some(no), Some(name)) => format!("電子車検証記録事項（{no}・{name}）"),
        (Some(no), None) => format!("電子車検証記録事項（{no}）"),
        (None, Some(name)) => format!("電子車検証記録事項（{name}）"),
        (None, None) => "電子車検証記録事項".to_owned(),
    };

    let mut metadata = Vec::new();
    for (tags, label) in [
        (
            &["EntryNoCarNo", "CarNo", "自動車登録番号", "車両番号"][..],
            "自動車登録番号 / 車両番号",
        ),
        (&["CarId", "VinNo", "車台番号"][..], "車台番号"),
        (&["CarName", "車名"][..], "車名"),
        (&["Model", "型式"][..], "型式"),
        (
            &["MotorModel", "原動機の型式", "原動機型式"][..],
            "原動機型式",
        ),
        (&["GrantdateE", "GrantDate", "交付年月日"][..], "交付年月日"),
        (
            &[
                "FirstinputYearMonthE",
                "FirstRegDate",
                "初度登録年月",
                "初度検査年月",
            ][..],
            "初度登録年月",
        ),
        (
            &[
                "ValidPeriodExpirDateE",
                "ValidPeriodExpirDate",
                "有効期間の満了する日",
                "有効期間満了日",
            ][..],
            "有効期間満了日",
        ),
        (&["Kind", "自動車の種別"][..], "自動車の種別"),
        (&["Use", "用途"][..], "用途"),
        (
            &["PrivateBusiness", "自家用・事業用の別"][..],
            "自家用・事業用の別",
        ),
        (
            &["OwnernameLowLevelChar", "OwnerName", "所有者の氏名又は名称"][..],
            "所有者氏名・名称",
        ),
        (
            &["OwnerAddressChar", "OwnerAddress", "所有者の住所"][..],
            "所有者住所",
        ),
        (
            &["UsernameLowLevelChar", "UserName", "使用者の氏名又は名称"][..],
            "使用者氏名・名称",
        ),
        (
            &["UserAddressChar", "UserAddress", "使用者の住所"][..],
            "使用者住所",
        ),
        (&["NoteInfo", "備考"][..], "備考"),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            metadata.push(KeyValue {
                label: label.into(),
                value: val,
            });
        }
    }

    let mut spec_rows = Vec::new();
    for (tags, label, unit) in [
        (&["Length", "長さ"][..], "長さ", "cm"),
        (&["Width", "幅"][..], "幅", "cm"),
        (&["Height", "高さ"][..], "高さ", "cm"),
        (&["CarWgt", "車両重量"][..], "車両重量", "kg"),
        (&["CarTotalWgt", "車両総重量"][..], "車両総重量", "kg"),
        (&["TakeCap", "乗車定員"][..], "乗車定員", "人"),
        (&["Maxloadage", "最大積載量"][..], "最大積載量", "kg"),
        (
            &["Displacement", "総排気量又は定格出力", "総排気量"][..],
            "総排気量・定格出力",
            "",
        ),
        (&["FuelClass", "燃料の種類"][..], "燃料の種類", ""),
        (&["ModelSpecifyNo", "型式指定番号"][..], "型式指定番号", ""),
        (
            &["ClassifyAroundNo", "類別区分番号"][..],
            "類別区分番号",
            "",
        ),
    ] {
        if let Some(val) = first_descendant_text(root, tags) {
            let formatted = if unit.is_empty() || val.ends_with(unit) {
                val
            } else {
                format!("{val} {unit}")
            };
            spec_rows.push(vec![label.to_owned(), formatted]);
        }
    }

    let mut sections = Vec::new();
    if !spec_rows.is_empty() {
        sections.push(TableSection {
            title: "車両諸元".into(),
            headers: vec!["項目".into(), "値".into()],
            rows: spec_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS);
    Ok(GovDocument {
        kind: DocKind::VehicleInspectionCert,
        format_id: Some("vehicle-inspection".into()),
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
