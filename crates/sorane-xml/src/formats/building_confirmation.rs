// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT / ICBA Electronic Building Confirmation Application XML
//! (国土交通省・建築行政情報センター ICBA 建築確認申請書・完了検査申請書・建築計画概要書 XML).

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, collect_leaf_fields,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const BUILDING_MARKERS: &[&str] = &[
    "icba.or.jp",
    "kenchiku-kakunin",
    "<確認申請書",
    "<完了検査申請書",
    "<中間検査申請書",
    "<建築計画概要書",
    "<建築工事届",
    "<BuildingConfirmation",
];

/// Return true if bytes represent an MLIT / ICBA building confirmation or inspection XML.
pub fn is_building_confirmation_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if BUILDING_MARKERS.iter().any(|m| head.contains(m)) {
        return true;
    }
    (head.contains("建築主") || head.contains("確認済証"))
        && (head.contains("敷地面積") || head.contains("延べ面積") || head.contains("用途地域"))
}

/// Inspect an MLIT / ICBA building confirmation XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed MLIT / ICBA building confirmation XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();

    let form_kind = detect_form_kind(root.tag_name().name());
    let building_name = first_descendant_text(
        root,
        &["建築物名称", "建物名称", "工事名称", "BuildingName"],
    );
    let applicant = first_descendant_text(root, &["建築主氏名", "建築主", "ApplicantName"]);
    let designer = first_descendant_text(root, &["設計者氏名", "設計者", "DesignerName"]);
    let designer_lic =
        first_descendant_text(root, &["建築士登録番号", "設計者資格", "ArchitectLicense"]);
    let supervisor =
        first_descendant_text(root, &["工事監理者氏名", "工事監理者", "SupervisorName"]);
    let contractor =
        first_descendant_text(root, &["工事施工者名称", "工事施工者", "ContractorName"]);
    let site_address = first_descendant_text(
        root,
        &["敷地の地名地番", "地名地番", "敷地所在地", "SiteAddress"],
    );
    let zoning = first_descendant_text(root, &["用途地域", "ZoningDistrict"]);
    let fire_zone =
        first_descendant_text(root, &["防火地域", "防火地域等", "FirePreventionDistrict"]);
    let main_use = first_descendant_text(root, &["主要用途", "MainUse"]);
    let structure = first_descendant_text(root, &["構造", "主要構造", "StructureType"]);
    let stories_above =
        first_descendant_text(root, &["地上階数", "階数地上", "StoriesAboveGround"]);
    let stories_below =
        first_descendant_text(root, &["地下階数", "階数地下", "StoriesBelowGround"]);
    let height = first_descendant_text(root, &["建築物の高さ", "最高高さ", "BuildingHeight"]);
    let site_area = first_descendant_text(root, &["敷地面積", "SiteArea"]);
    let building_area = first_descendant_text(root, &["建築面積", "BuildingArea"]);
    let total_floor_area = first_descendant_text(root, &["延べ面積", "延床面積", "TotalFloorArea"]);
    let bcr = first_descendant_text(root, &["建蔽率", "建ぺい率", "BuildingCoverageRatio"]);
    let far = first_descendant_text(root, &["容積率", "FloorAreaRatio"]);
    let app_date = first_descendant_text(root, &["申請年月日", "届出年月日", "ApplicationDate"]);
    let authority = first_descendant_text(
        root,
        &[
            "建築主事",
            "指定確認検査機関",
            "確認検査機関",
            "ReviewAuthority",
        ],
    );

    let title = match building_name.as_deref().or(site_address.as_deref()) {
        Some(label) => format!("{form_kind}（{label}）"),
        None => form_kind.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "申請種別".into(),
        value: form_kind.into(),
    }];
    if let Some(v) = app_date {
        metadata.push(KeyValue {
            label: "申請年月日".into(),
            value: v,
        });
    }
    if let Some(v) = authority {
        metadata.push(KeyValue {
            label: "提出先".into(),
            value: v,
        });
    }
    if let Some(v) = applicant {
        metadata.push(KeyValue {
            label: "建築主".into(),
            value: v,
        });
    }
    if let Some(v) = designer {
        let val = match designer_lic {
            Some(lic) => format!("{v}（{lic}）"),
            None => v,
        };
        metadata.push(KeyValue {
            label: "設計者".into(),
            value: val,
        });
    }
    if let Some(v) = supervisor {
        metadata.push(KeyValue {
            label: "工事監理者".into(),
            value: v,
        });
    }
    if let Some(v) = contractor {
        metadata.push(KeyValue {
            label: "工事施工者".into(),
            value: v,
        });
    }
    if let Some(v) = site_address {
        metadata.push(KeyValue {
            label: "敷地地名地番".into(),
            value: v,
        });
    }
    if let Some(v) = zoning {
        metadata.push(KeyValue {
            label: "用途地域".into(),
            value: v,
        });
    }
    if let Some(v) = fire_zone {
        metadata.push(KeyValue {
            label: "防火地域等".into(),
            value: v,
        });
    }
    if let Some(v) = main_use {
        metadata.push(KeyValue {
            label: "主要用途".into(),
            value: v,
        });
    }
    if let Some(v) = structure {
        metadata.push(KeyValue {
            label: "構造".into(),
            value: v,
        });
    }
    if stories_above.is_some() || stories_below.is_some() {
        let above = stories_above.as_deref().unwrap_or("0");
        let below = stories_below.as_deref().unwrap_or("0");
        metadata.push(KeyValue {
            label: "階数".into(),
            value: format!("地上 {above} 階 / 地下 {below} 階"),
        });
    }
    if let Some(v) = height {
        metadata.push(KeyValue {
            label: "建築物の高さ".into(),
            value: format_unit(v, "m"),
        });
    }

    let mut sections = Vec::new();

    // Area & ratio summary table (第三面相当)
    let mut area_rows = Vec::new();
    if let Some(v) = site_area {
        area_rows.push(vec!["敷地面積".into(), format_unit(v, "㎡")]);
    }
    if let Some(v) = building_area {
        area_rows.push(vec!["建築面積".into(), format_unit(v, "㎡")]);
    }
    if let Some(v) = total_floor_area {
        area_rows.push(vec!["延べ面積".into(), format_unit(v, "㎡")]);
    }
    if let Some(v) = bcr {
        area_rows.push(vec!["建蔽率".into(), format_unit(v, "%")]);
    }
    if let Some(v) = far {
        area_rows.push(vec!["容積率".into(), format_unit(v, "%")]);
    }
    if !area_rows.is_empty() {
        sections.push(TableSection {
            title: "面積・建蔽率・容積率".into(),
            headers: vec!["項目".into(), "数値".into()],
            rows: area_rows,
        });
    }

    // Floor-by-floor breakdown (第四面相当)
    let mut floor_rows = Vec::new();
    for node in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "階別面積" | "FloorArea" | "階" | "Floor"
            )
    }) {
        let floor_name = child_text(node, "階名称")
            .or_else(|| child_text(node, "階名"))
            .or_else(|| child_text(node, "FloorName"))
            .or_else(|| node.attribute("name"))
            .unwrap_or("");
        let area = child_text(node, "床面積")
            .or_else(|| child_text(node, "面積"))
            .or_else(|| child_text(node, "Area"))
            .unwrap_or("");
        let use_kind = child_text(node, "用途")
            .or_else(|| child_text(node, "Use"))
            .unwrap_or("");
        if !floor_name.is_empty() || !area.is_empty() {
            floor_rows.push(vec![
                floor_name.to_owned(),
                if area.is_empty() {
                    String::new()
                } else {
                    format_unit(area.to_owned(), "㎡")
                },
                use_kind.to_owned(),
            ]);
        }
    }
    if !floor_rows.is_empty() {
        sections.push(TableSection {
            title: "階別床面積".into(),
            headers: vec!["階".into(), "床面積".into(), "用途".into()],
            rows: floor_rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    Ok(GovDocument {
        kind: DocKind::BuildingConfirmation,
        format_id: Some("building-confirmation".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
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

fn detect_form_kind(root_name: &str) -> &'static str {
    match root_name {
        "完了検査申請書" => "完了検査申請書 (建築基準法)",
        "中間検査申請書" => "中間検査申請書 (建築基準法)",
        "建築計画概要書" => "建築計画概要書 (建築基準法)",
        "建築工事届" => "建築工事届 (建築基準法)",
        _ => "建築確認申請書 (ICBA / 国土交通省)",
    }
}

fn format_unit(val: String, unit: &str) -> String {
    let t = val.trim();
    if t.ends_with(unit) || t.ends_with("m2") || t.ends_with("m²") || t.ends_with("％") {
        t.to_owned()
    } else {
        format!("{t} {unit}")
    }
}
