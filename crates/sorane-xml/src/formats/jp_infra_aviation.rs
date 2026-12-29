// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Infrastructure Maintenance, Hydrology, and Aviation XML formats:
//! - MLIT Bridge/Tunnel Periodic Inspection & Road DRM-GML (橋梁・トンネル定期点検調書 / 道路基盤地図情報)
//! - OGC WaterML 2.0 & MLIT River Cross-Section/Hydrology XML (河川定期横断測量・水文水質)
//! - ICAO/EUROCONTROL AIXM 5.1 & WMO/ICAO IWXXM Aviation Weather XML (航空情報・航空気象 METAR/TAF/SIGMET)

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, first_descendant_text,
        looks_like_xml, sniff_head,
    },
};

/// Return true if bytes represent MLIT infra inspection/DRM, WaterML 2.0/river, or AIXM/IWXXM XML.
pub fn is_jp_infra_aviation_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_aviation_head(&head) || is_hydrology_head(&head) || is_infra_head(&head)
}

fn is_aviation_head(head: &str) -> bool {
    head.contains("aixm.aero/schema")
        || head.contains("icao.int/iwxxm")
        || head.contains("fixm.aero/flight")
        || head.contains("fixm.aero/base")
        || head.contains("<aixm:AIXMBasicMessage")
        || head.contains("<AIXMBasicMessage")
        || head.contains("<iwxxm:METAR")
        || head.contains("<iwxxm:TAF")
        || head.contains("<iwxxm:SIGMET")
        || head.contains("<iwxxm:SPECI")
        || head.contains("<fx:Flight")
        || (head.contains("<Flight") && head.contains("fixm"))
}

fn is_hydrology_head(head: &str) -> bool {
    head.contains("opengis.net/waterml/2.0")
        || head.contains("<wml2:Collection")
        || head.contains("<wml2:WaterMonitoringObservation")
        || head.contains("<河川定期横断測量")
        || head.contains("<水文水質")
}

fn is_infra_head(head: &str) -> bool {
    head.contains("<橋梁定期点検")
        || head.contains("<トンネル定期点検")
        || head.contains("<定期点検調書")
        || head.contains("<BridgeInspection")
        || head.contains("<TunnelInspection")
        || head.contains("drm.jp")
        || head.contains("<DRM_")
}

/// Inspect an infrastructure, hydrology, or aviation XML into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed infrastructure, hydrology, or aviation XML.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    if is_aviation_head(&head) {
        Ok(inspect_aviation(root, stylesheet_href, signatures))
    } else if is_hydrology_head(&head) {
        Ok(inspect_hydrology(root, stylesheet_href, signatures))
    } else {
        Ok(inspect_infra(root, stylesheet_href, signatures))
    }
}

fn inspect_infra(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let facility = first_descendant_text(
        root,
        &[
            "橋梁名",
            "トンネル名",
            "施設名",
            "FacilityName",
            "BridgeName",
            "TunnelName",
        ],
    );
    let route = first_descendant_text(root, &["路線名", "RouteName"]);
    let manager = first_descendant_text(root, &["道路管理者", "管理者", "Manager"]);
    let date = first_descendant_text(root, &["点検年月日", "調査日", "InspectionDate"]);
    let grade_raw = first_descendant_text(
        root,
        &["健全性診断区分", "判定区分", "健全度", "SoundnessGrade"],
    );
    let grade = grade_raw.as_deref().map(decode_soundness_grade);

    let kind_label = match root.tag_name().name() {
        n if n.contains("トンネル") || n.contains("Tunnel") => {
            "国交省 トンネル定期点検調書 XML"
        }
        n if n.contains("DRM") => "道路基盤地図情報 DRM-GML",
        _ => "国交省 橋梁定期点検調書 XML",
    };

    let title = match facility.as_deref() {
        Some(name) => format!("{kind_label}（{name}）"),
        None => kind_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "データ種別".into(),
        value: kind_label.into(),
    }];
    if let Some(v) = facility {
        metadata.push(KeyValue {
            label: "施設名".into(),
            value: v,
        });
    }
    if let Some(v) = route {
        metadata.push(KeyValue {
            label: "路線名".into(),
            value: v,
        });
    }
    if let Some(v) = manager {
        metadata.push(KeyValue {
            label: "道路管理者".into(),
            value: v,
        });
    }
    if let Some(v) = date {
        metadata.push(KeyValue {
            label: "点検年月日".into(),
            value: v,
        });
    }
    if let Some(v) = grade {
        metadata.push(KeyValue {
            label: "健全性診断区分".into(),
            value: v,
        });
    }

    let mut rows = Vec::new();
    for item in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "部材評価" | "損傷記録" | "MemberEvaluation" | "Damage"
            )
    }) {
        let member = first_descendant_text(item, &["部材名", "MemberName"]).unwrap_or_default();
        let damage = first_descendant_text(item, &["損傷種類", "損傷状況", "DamageType"])
            .unwrap_or_default();
        let eval = first_descendant_text(item, &["判定区分", "対策区分", "Grade"])
            .map(|g| decode_soundness_grade(&g))
            .unwrap_or_default();
        let note = first_descendant_text(item, &["所見", "備考", "Remark"]).unwrap_or_default();
        if !member.is_empty() || !damage.is_empty() {
            rows.push(vec![member, damage, eval, note]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "部材別健全性・損傷評価".into(),
            headers: vec![
                "部材名".into(),
                "損傷種類・状況".into(),
                "判定区分".into(),
                "所見".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpInfraAviation,
        format_id: Some("jp-infra-aviation".into()),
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
    }
}

fn inspect_hydrology(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let station = first_descendant_text(root, &["観測所名", "河川名", "name", "StationName"]);
    let property = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "observedProperty")
        .and_then(|n| n.attribute("title").or_else(|| n.attribute("href")))
        .map(str::to_owned)
        .or_else(|| first_descendant_text(root, &["観測項目", "水質項目"]));
    let unit = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "uom")
        .and_then(|n| n.attribute("code").or_else(|| n.attribute("title")))
        .map(str::to_owned)
        .or_else(|| first_descendant_text(root, &["単位"]));

    let title = match station.as_deref() {
        Some(s) => format!("河川・水文水質データ XML（{s}）"),
        None => "WaterML 2.0 / 河川・水文水質 XML".into(),
    };

    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "OGC WaterML 2.0 / 国交省 河川・水文水質 XML".into(),
    }];
    if let Some(v) = station {
        metadata.push(KeyValue {
            label: "観測所・河川名".into(),
            value: v,
        });
    }
    if let Some(v) = property {
        metadata.push(KeyValue {
            label: "観測項目".into(),
            value: v,
        });
    }
    if let Some(v) = unit.as_ref() {
        metadata.push(KeyValue {
            label: "単位".into(),
            value: v.clone(),
        });
    }

    let mut rows = Vec::new();
    for pt in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "MeasurementTVP" | "観測データ" | "断面点" | "CrossSectionPoint"
            )
    }) {
        let time_or_dist = first_descendant_text(pt, &["time", "観測日時", "距離標", "追加距離"])
            .unwrap_or_default();
        let val = first_descendant_text(pt, &["value", "水位", "流量", "地盤高", "測定値"])
            .unwrap_or_default();
        let qual =
            first_descendant_text(pt, &["quality", "品質フラグ", "備考"]).unwrap_or_default();
        if !time_or_dist.is_empty() || !val.is_empty() {
            rows.push(vec![
                time_or_dist,
                val,
                unit.clone().unwrap_or_default(),
                qual,
            ]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "時系列観測値・横断測量点".into(),
            headers: vec![
                "日時 / 距離".into(),
                "測定値".into(),
                "単位".into(),
                "品質・備考".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpInfraAviation,
        format_id: Some("jp-infra-aviation".into()),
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
    }
}

fn inspect_aviation(
    root: Node<'_, '_>,
    stylesheet_href: Option<String>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let root_name = root.tag_name().name();
    let is_aixm = root_name == "AIXMBasicMessage"
        || root
            .default_namespace()
            .is_some_and(|ns| ns.contains("aixm.aero"));
    let is_fixm =
        root_name == "Flight" || root.namespaces().any(|ns| ns.uri().contains("fixm.aero"));

    let icao = first_descendant_text(
        root,
        &[
            "aircraftIdentification",
            "locationIndicatorICAO",
            "designator",
            "designatorIATA",
        ],
    );
    let issue_time = first_descendant_text(
        root,
        &["estimatedOffBlockTime", "timePosition", "beginPosition"],
    );
    let wind_dir = first_descendant_text(root, &["meanWindDirection"]);
    let wind_spd = first_descendant_text(root, &["meanWindSpeed"]);
    let visibility = first_descendant_text(root, &["prevailingVisibility"]);
    let qnh = first_descendant_text(root, &["qnh"]);
    let air_temp = first_descendant_text(root, &["airTemperature"]);

    let kind_label = if is_fixm {
        "航空交通管理 FIXM 飛行計画 XML"
    } else if is_aixm {
        "航空情報 AIXM 5.1 XML"
    } else {
        match root_name {
            "METAR" => "航空気象報 IWXXM METAR",
            "SPECI" => "航空気象報 IWXXM SPECI",
            "TAF" => "飛行場予報 IWXXM TAF",
            "SIGMET" => "悪天情報 IWXXM SIGMET",
            _ => "航空気象情報 IWXXM XML",
        }
    };

    let title = match icao.as_deref() {
        Some(code) => format!("{kind_label}（{code}）"),
        None => kind_label.to_owned(),
    };

    let mut metadata = vec![KeyValue {
        label: "航空規格".into(),
        value: kind_label.into(),
    }];
    if let Some(v) = icao {
        metadata.push(KeyValue {
            label: if is_fixm {
                "便名 / 航空機識別 (Callsign)"
            } else {
                "ICAO 地点略号・識別子"
            }
            .into(),
            value: v,
        });
    }
    if is_fixm {
        for (tags, label) in [
            (&["departureAerodrome", "locationIndicator"][..], "出発空港"),
            (&["destinationAerodrome"][..], "到着空港"),
            (&["aircraftType", "icaoModelIdentifier"][..], "機材型式"),
            (&["routeText"][..], "飛行経路 (Route)"),
            (&["flightRulesCategory", "flightType"][..], "飛行方式・種別"),
        ] {
            if let Some(val) = first_descendant_text(root, tags) {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: val,
                });
            }
        }
    }
    if let Some(v) = issue_time {
        metadata.push(KeyValue {
            label: "発表・観測時刻".into(),
            value: v,
        });
    }
    if let Some(v) = air_temp {
        metadata.push(KeyValue {
            label: "気温".into(),
            value: format!("{v} °C"),
        });
    }
    if wind_dir.is_some() || wind_spd.is_some() {
        metadata.push(KeyValue {
            label: "地上風".into(),
            value: format!(
                "{}° / {} kt",
                wind_dir.as_deref().unwrap_or("-"),
                wind_spd.as_deref().unwrap_or("-")
            ),
        });
    }
    if let Some(v) = visibility {
        metadata.push(KeyValue {
            label: "卓越視程".into(),
            value: format!("{v} m"),
        });
    }
    if let Some(v) = qnh {
        metadata.push(KeyValue {
            label: "QNH 気圧".into(),
            value: format!("{v} hPa"),
        });
    }

    let mut rows = Vec::new();
    for feat in root.descendants().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "AirportHeliport" | "Runway" | "Airspace" | "Navaid" | "CloudLayer"
            )
    }) {
        let ftype = feat.tag_name().name();
        let desig = first_descendant_text(feat, &["designator", "locationIndicatorICAO", "amount"])
            .unwrap_or_default();
        let name = first_descendant_text(feat, &["name", "type", "base"]).unwrap_or_default();
        let limits = [
            first_descendant_text(feat, &["lowerLimit"]).map(|v| format!("下限:{v}")),
            first_descendant_text(feat, &["upperLimit"]).map(|v| format!("上限:{v}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" / ");
        if !desig.is_empty() || !name.is_empty() {
            rows.push(vec![ftype.to_owned(), desig, name, limits]);
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "航空地物・気象レイヤ一覧".into(),
            headers: vec![
                "種別".into(),
                "識別子 / 雲量".into(),
                "名称 / 雲底".into(),
                "高度制限等".into(),
            ],
            rows,
        });
    }

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);
    GovDocument {
        kind: DocKind::JpInfraAviation,
        format_id: Some("jp-infra-aviation".into()),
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
    }
}

fn decode_soundness_grade(code: &str) -> String {
    match code.trim() {
        "I" | "Ⅰ" | "1" => "区分 I（健全）".into(),
        "II" | "Ⅱ" | "2" => "区分 II（予防保全段階）".into(),
        "III" | "Ⅲ" | "3" => "区分 III（早期措置段階）".into(),
        "IV" | "Ⅳ" | "4" => "区分 IV（緊急措置段階）".into(),
        other => other.to_owned(),
    }
}
