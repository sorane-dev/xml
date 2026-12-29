// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for JMA disaster prevention XML, JMA Atom feeds, L-Alert / Public Information Commons
//! EDXL XML, and standalone OASIS CAP 1.2 / 1.1 alert XML documents.

use std::fmt::Write as _;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_by_local, child_text, escape_xml,
        first_descendant_text, looks_like_xml, sniff_head, truncate_chars,
    },
};

const JMA_NS_PREFIX: &str = "http://xml.kishou.go.jp/jmaxml1/";
const EDXL_NS: &str = "urn:oasis:names:tc:emergency:EDXL:DE:1.0";
const EDXL_HAVE_NS_PREFIX: &str = "urn:oasis:names:tc:emergency:EDXL:HAVE:";
const EDXL_SITREP_NS_PREFIX: &str = "urn:oasis:names:tc:emergency:edxl:sitrep:";
const COMMONS_NS_PREFIX: &str = "http://xml.public-commons.jp/";
const CAP_NS_PREFIX: &str = "urn:oasis:names:tc:emergency:cap:";
const ATOM_NS: &str = "http://www.w3.org/2005/Atom";

/// Return true if bytes represent a JMA Disaster Prevention Information XML or Atom feed.
pub fn is_jma_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains(JMA_NS_PREFIX) {
        return true;
    }
    head.contains(ATOM_NS)
        && (head.contains("xml.kishou.go.jp") || head.contains("data.jma.go.jp/developer/xml/feed"))
}

/// Return true if bytes represent an L-Alert / Public Information Commons EDXL, CAP,
/// EDXL-HAVE, or EDXL-SitRep alert XML.
pub fn is_l_alert_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    head.contains(EDXL_NS)
        || head.contains(EDXL_HAVE_NS_PREFIX)
        || head.contains(EDXL_SITREP_NS_PREFIX)
        || head.contains(COMMONS_NS_PREFIX)
        || head.contains(CAP_NS_PREFIX)
        || head.contains("<HospitalStatus")
        || head.contains(":HospitalStatus")
        || (head.contains("<SitRep") && head.contains("emergency"))
}

/// Inspect a JMA, Atom feed, CAP, or L-Alert XML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed JMA, Atom feed, CAP, or L-Alert XML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let signatures = parsed.signatures();
    let root_ns = root
        .default_namespace()
        .or_else(|| root.tag_name().namespace())
        .unwrap_or("");

    // 1. JMA Disaster Prevention Atom Feed
    if root.tag_name().name() == "feed" && root_ns.contains("Atom") {
        let title = child_text(root, "title")
            .unwrap_or("気象庁防災情報フィード (Atom)")
            .to_owned();
        let mut metadata = Vec::new();
        for (tag, label) in [
            ("subtitle", "説明"),
            ("updated", "最終更新日時"),
            ("id", "フィードID"),
        ] {
            if let Some(v) = child_text(root, tag) {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: v.to_owned(),
                });
            }
        }
        let mut rows = Vec::new();
        for entry in root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "entry")
            .take(100)
        {
            let updated = child_text(entry, "updated").unwrap_or("-").to_owned();
            let etitle = child_text(entry, "title").unwrap_or("-").to_owned();
            let author = child_by_local(entry, "author")
                .and_then(|a| child_text(a, "name"))
                .unwrap_or("-")
                .to_owned();
            let summary = child_text(entry, "content")
                .or_else(|| child_text(entry, "id"))
                .map(|s| truncate_chars(s, 100))
                .unwrap_or_else(|| "-".into());
            rows.push(vec![updated, etitle, author, summary]);
        }
        let mut sections = Vec::new();
        if !rows.is_empty() {
            sections.push(TableSection {
                title: "防災電文フィード一覧".into(),
                headers: vec![
                    "更新日時".into(),
                    "タイトル".into(),
                    "発信元".into(),
                    "概要 / ID".into(),
                ],
                rows,
            });
        }
        return Ok(GovDocument {
            kind: DocKind::JmaDisaster,
            format_id: Some("jma-disaster".into()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
            stylesheet_href: None,
            metadata,
            sections,
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        });
    }

    // 2. Standard JMA XML
    if is_jma_xml(parsed.bytes) {
        let control = child_by_local(root, "Control");
        let head = child_by_local(root, "Head");

        let title = control
            .and_then(|c| child_text(c, "Title"))
            .or_else(|| head.and_then(|h| child_text(h, "Title")))
            .unwrap_or("気象庁防災情報 XML")
            .to_owned();

        let mut metadata = Vec::new();
        if let Some(c) = control {
            for (tag, label) in [
                ("DateTime", "発表日時"),
                ("Status", "運用種別"),
                ("PublishingOffice", "発表官署"),
            ] {
                if let Some(v) = child_text(c, tag) {
                    metadata.push(KeyValue {
                        label: label.into(),
                        value: v.to_owned(),
                    });
                }
            }
        }
        if let Some(h) = head {
            if let Some(v) = child_text(h, "ReportDateTime") {
                metadata.push(KeyValue {
                    label: "報告日時".into(),
                    value: v.to_owned(),
                });
            }
            if let Some(v) = child_text(h, "InfoType") {
                metadata.push(KeyValue {
                    label: "情報形態".into(),
                    value: v.to_owned(),
                });
            }
            if let Some(v) = child_text(h, "InfoKind") {
                metadata.push(KeyValue {
                    label: "情報種別".into(),
                    value: v.to_owned(),
                });
            }
            if let Some(v) = first_descendant_text(h, &["Text"]) {
                metadata.push(KeyValue {
                    label: "見出し".into(),
                    value: v,
                });
            }
        }

        let mut sections = Vec::new();
        let mut specialized_items = false;

        if let Some(body) = child_by_local(root, "Body") {
            extract_jma_earthquake(body, &mut metadata);
            if let Some(sec) = extract_jma_intensity(body, &mut metadata) {
                sections.push(sec);
            }
            if let Some(sec) = extract_jma_tsunami(body) {
                specialized_items = true;
                sections.push(sec);
            }
            if let Some(sec) = extract_jma_volcano(body) {
                specialized_items = true;
                sections.push(sec);
            }
            if let Some(sec) = extract_jma_typhoon(body, &mut metadata) {
                sections.push(sec);
            }
        }

        if !specialized_items {
            let mut area_rows = Vec::new();
            for item in root
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "Item")
            {
                if area_rows.len() >= DEFAULT_MAX_FIELDS {
                    break;
                }
                let kind_name = child_by_local(item, "Kind")
                    .and_then(|k| child_text(k, "Name"))
                    .unwrap_or("-");
                let area_name = child_by_local(item, "Areas")
                    .and_then(|a| child_by_local(a, "Area"))
                    .and_then(|a| child_text(a, "Name"))
                    .or_else(|| child_by_local(item, "Area").and_then(|a| child_text(a, "Name")))
                    .or_else(|| child_text(item, "Name"))
                    .map(str::to_owned)
                    .or_else(|| {
                        item.children()
                            .filter(|c| c.is_element() && c.tag_name().name() != "Kind")
                            .find_map(|c| first_descendant_text(c, &["Name"]))
                    })
                    .unwrap_or_else(|| "-".into());
                if kind_name != "-" || area_name != "-" {
                    area_rows.push(vec![area_name, kind_name.to_owned()]);
                }
            }
            if !area_rows.is_empty() {
                sections.push(TableSection {
                    title: "対象区域・警報等".into(),
                    headers: vec!["名称".into(), "種別".into()],
                    rows: area_rows,
                });
            }
        }

        return Ok(GovDocument {
            kind: DocKind::JmaDisaster,
            format_id: Some("jma-disaster".into()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
            stylesheet_href: None,
            metadata,
            sections,
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        });
    }

    // 3. Standalone OASIS CAP 1.2 / 1.1 <alert>
    if root.tag_name().name() == "alert" || root_ns.contains(CAP_NS_PREFIX) {
        return inspect_cap_alert(root, root_ns, signatures);
    }

    // 3b. OASIS EDXL-HAVE (Hospital Availability Exchange)
    if root.tag_name().name() == "HospitalStatus" || root_ns.contains(EDXL_HAVE_NS_PREFIX) {
        let mut hosp_rows = Vec::new();
        for h in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Hospital")
            .take(120)
        {
            let name = first_descendant_text(h, &["OrganizationName", "NameElement", "Name"])
                .unwrap_or_else(|| "-".into());
            let ed = first_descendant_text(
                h,
                &["EMSTrafficStatus", "EMSStatus", "EmergencyDepartmentStatus"],
            )
            .unwrap_or_else(|| "-".into());
            let bed_type = first_descendant_text(h, &["BedType"]).unwrap_or_else(|| "-".into());
            let avail = first_descendant_text(h, &["AvailableCount", "BaselineCount"])
                .unwrap_or_else(|| "-".into());
            let updated =
                first_descendant_text(h, &["LastUpdateTime"]).unwrap_or_else(|| "-".into());
            hosp_rows.push(vec![name, ed, bed_type, avail, updated]);
        }
        let mut sections = Vec::new();
        if !hosp_rows.is_empty() {
            sections.push(TableSection {
                title: "災害医療・病院稼働状況一覧 (EDXL-HAVE)".into(),
                headers: vec![
                    "医療機関名".into(),
                    "救急受入状況".into(),
                    "病床種別".into(),
                    "空床数 / 基準数".into(),
                    "更新日時".into(),
                ],
                rows: hosp_rows,
            });
        }
        return Ok(GovDocument {
            kind: DocKind::LAlertCommons,
            format_id: Some("l-alert-commons".into()),
            title: "OASIS EDXL-HAVE 災害医療・病院稼働状況 XML".into(),
            root_element: root.tag_name().name().to_owned(),
            namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
            stylesheet_href: None,
            metadata: vec![KeyValue {
                label: "規格".into(),
                value: "OASIS EDXL-HAVE (Hospital Availability Exchange)".into(),
            }],
            sections,
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        });
    }

    // 3c. OASIS EDXL-SitRep (Situation Reporting)
    if root.tag_name().name() == "SitRep" || root_ns.contains(EDXL_SITREP_NS_PREFIX) {
        let incident = first_descendant_text(root, &["IncidentID", "ReportTitle", "IncidentName"]);
        let title = match incident.as_deref() {
            Some(inc) => format!("OASIS EDXL-SitRep 災害状況報告 XML（{inc}）"),
            None => "OASIS EDXL-SitRep 災害状況報告 XML".to_owned(),
        };
        let mut metadata = vec![KeyValue {
            label: "規格".into(),
            value: "OASIS EDXL-SitRep (Situation Reporting)".into(),
        }];
        for (tags, label) in [
            (&["MessageID"][..], "電文ID"),
            (&["IncidentID", "IncidentName"][..], "事案ID・名称"),
            (&["ReportTitle"][..], "報告表題"),
            (&["Severity"][..], "重大度"),
            (
                &["PreparedDateTime", "ForTimePeriod"][..],
                "作成日時・対象期間",
            ),
        ] {
            if let Some(v) = first_descendant_text(root, tags) {
                metadata.push(KeyValue {
                    label: label.into(),
                    value: v,
                });
            }
        }
        return Ok(GovDocument {
            kind: DocKind::LAlertCommons,
            format_id: Some("l-alert-commons".into()),
            title,
            root_element: root.tag_name().name().to_owned(),
            namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
            stylesheet_href: None,
            metadata,
            sections: Vec::new(),
            fields: Vec::new(),
            signatures,
            package_entries: Vec::new(),
            preview_svg: None,
            diagnostics: Vec::new(),
        });
    }

    // 4. L-Alert / Public Information Commons EDXL
    let title = first_descendant_text(root, &["Title", "Headline", "EventName"])
        .unwrap_or_else(|| "Lアラート / 公共情報コモンズ".into());
    let mut metadata = Vec::new();
    for (tag, label) in [
        ("distributionID", "配信ID"),
        ("senderID", "発信元ID"),
        ("dateTimeSent", "配信日時"),
        ("distributionStatus", "ステータス"),
        ("distributionType", "種別"),
    ] {
        if let Some(v) = first_descendant_text(root, &[tag]) {
            metadata.push(KeyValue {
                label: label.into(),
                value: v,
            });
        }
    }
    Ok(GovDocument {
        kind: DocKind::LAlertCommons,
        format_id: Some("l-alert-commons".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: None,
        metadata,
        sections: Vec::new(),
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg: None,
        diagnostics: Vec::new(),
    })
}

fn inspect_cap_alert(
    root: Node<'_, '_>,
    root_ns: &str,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> Result<GovDocument, GovXmlError> {
    let title = first_descendant_text(root, &["headline", "event"])
        .unwrap_or_else(|| "CAP 災害・緊急警報 XML".into());
    let mut metadata = Vec::new();
    for (tag, label) in [
        ("identifier", "警報ID"),
        ("sender", "発信元"),
        ("sent", "配信日時"),
        ("status", "運用種別"),
        ("msgType", "電文種別"),
        ("scope", "配信範囲"),
    ] {
        if let Some(v) = child_text(root, tag) {
            metadata.push(KeyValue {
                label: label.into(),
                value: v.to_owned(),
            });
        }
    }

    let mut rows = Vec::new();
    let mut polygons: Vec<(String, Vec<(f64, f64)>)> = Vec::new();
    for info in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "info")
    {
        let event = child_text(info, "event").unwrap_or("-");
        let severity = child_text(info, "severity").unwrap_or("-");
        let urgency = child_text(info, "urgency").unwrap_or("-");
        let certainty = child_text(info, "certainty").unwrap_or("-");
        let desc = child_text(info, "description")
            .map(|s| truncate_chars(s, 140))
            .unwrap_or_default();

        let areas: Vec<Node<'_, '_>> = info
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "area")
            .collect();
        if areas.is_empty() {
            rows.push(vec![
                event.to_owned(),
                format!("{severity} / {urgency} / {certainty}"),
                "-".into(),
                desc,
            ]);
        } else {
            for area in areas {
                let area_desc = child_text(area, "areaDesc").unwrap_or("-");
                rows.push(vec![
                    event.to_owned(),
                    format!("{severity} / {urgency} / {certainty}"),
                    area_desc.to_owned(),
                    desc.clone(),
                ]);
                for poly in area
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "polygon")
                {
                    if let Some(raw) = poly.text() {
                        let coords = parse_cap_polygon(raw);
                        if coords.len() >= 3 && polygons.len() < 100 {
                            polygons.push((area_desc.to_owned(), coords));
                        }
                    }
                }
            }
        }
    }

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "警報・対象区域 (CAP)".into(),
            headers: vec![
                "事象".into(),
                "深刻度 / 緊急度 / 確度".into(),
                "対象区域".into(),
                "内容".into(),
            ],
            rows,
        });
    }

    let preview_svg = if !polygons.is_empty() {
        Some(render_cap_svg(&title, &polygons))
    } else {
        None
    };

    Ok(GovDocument {
        kind: DocKind::LAlertCommons,
        format_id: Some("l-alert-commons".into()),
        title,
        root_element: root.tag_name().name().to_owned(),
        namespace: (!root_ns.is_empty()).then(|| root_ns.to_owned()),
        stylesheet_href: None,
        metadata,
        sections,
        fields: Vec::new(),
        signatures,
        package_entries: Vec::new(),
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn parse_cap_polygon(raw: &str) -> Vec<(f64, f64)> {
    raw.split_whitespace()
        .take(512)
        .filter_map(|pair| {
            let (lat_s, lon_s) = pair.split_once(',')?;
            let lat = lat_s.parse::<f64>().ok()?;
            let lon = lon_s.parse::<f64>().ok()?;
            (lat.is_finite() && lon.is_finite()).then_some((lat, lon))
        })
        .collect()
}

fn render_cap_svg(title: &str, polygons: &[(String, Vec<(f64, f64)>)]) -> String {
    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;

    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for (_, ring) in polygons {
        for &(lat, lon) in ring {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
    }

    let cos_lat = super::geo_svg::cos_lat_scale(false, min_lat, max_lat);
    let min_sx = min_lon * cos_lat;
    let max_sx = max_lon * cos_lat;
    let min_sy = -max_lat;
    let max_sy = -min_lat;
    let span_x = (max_sx - min_sx).max(1e-6);
    let span_y = (max_sy - min_sy).max(1e-6);
    let pad = 26.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let off_x = map_left + (map_w - span_x * scale) * 0.5;
    let off_y = map_top + (map_h - span_y * scale) * 0.5;

    let to_svg = |lat: f64, lon: f64| -> (f64, f64) {
        (
            off_x + (lon * cos_lat - min_sx) * scale,
            off_y + (-lat - min_sy) * scale,
        )
    };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img" font-family="{}" text-rendering="geometricPrecision" shape-rendering="geometricPrecision">"#,
        super::geo_svg::SVG_FONT_SANS
    );
    let _ = writeln!(svg, "<title>{}</title>", escape_xml(title));
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="{height:.0}" fill="#f8fafc"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<rect width="{width:.0}" height="44" fill="#7f1d1d"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="20" y="27" fill="#fef2f2" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 40))
    );
    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );
    for (_, ring) in polygons {
        let mut pts = String::new();
        for (i, &(lat, lon)) in ring.iter().enumerate() {
            let (px, py) = to_svg(lat, lon);
            if i > 0 {
                pts.push(' ');
            }
            let _ = write!(pts, "{px:.1},{py:.1}");
        }
        let _ = writeln!(
            svg,
            r##"<polygon points="{pts}" fill="#fecaca" fill-opacity="0.65" stroke="#b91c1c" stroke-width="1.8"/>"##
        );
    }
    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    let _ = writeln!(
        svg,
        r##"<text x="{map_left:.0}" y="504" fill="#475569" font-size="10">({min_lat:.4}, {min_lon:.4}) 〜 ({max_lat:.4}, {max_lon:.4})</text>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">OASIS CAP 警報対象区域ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

fn push_meta_if_nonempty(metadata: &mut Vec<KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        metadata.push(KeyValue {
            label: label.into(),
            value: v,
        });
    }
}

fn extract_jma_earthquake(body: Node<'_, '_>, metadata: &mut Vec<KeyValue>) {
    let Some(eq) = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Earthquake")
    else {
        return;
    };
    push_meta_if_nonempty(
        metadata,
        "発生時刻",
        child_text(eq, "OriginTime").map(str::to_owned),
    );
    push_meta_if_nonempty(
        metadata,
        "検知時刻",
        child_text(eq, "ArrivalTime").map(str::to_owned),
    );
    if let Some(hypo) = child_by_local(eq, "Hypocenter") {
        let area = child_by_local(hypo, "Area");
        if let Some(a) = area {
            push_meta_if_nonempty(metadata, "震源地", child_text(a, "Name").map(str::to_owned));
            let coord = a
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "Coordinate")
                .and_then(|c| {
                    c.attribute("description")
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| c.text().filter(|s| !s.trim().is_empty()))
                        .map(str::to_owned)
                });
            push_meta_if_nonempty(metadata, "震源座標", coord);
        }
    }
    if let Some(mag_node) = eq
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Magnitude")
    {
        let mag = mag_node
            .attribute("description")
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                mag_node
                    .text()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|t| {
                        if t.starts_with('M') || t.starts_with('Ｍ') {
                            t.to_owned()
                        } else {
                            format!("M{t}")
                        }
                    })
            });
        push_meta_if_nonempty(metadata, "マグニチュード", mag);
    }
}

fn extract_jma_intensity(body: Node<'_, '_>, metadata: &mut Vec<KeyValue>) -> Option<TableSection> {
    let obs = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Intensity")
        .and_then(|i| child_by_local(i, "Observation"))?;
    push_meta_if_nonempty(
        metadata,
        "最大震度",
        child_text(obs, "MaxInt").map(str::to_owned),
    );
    let mut rows = Vec::new();
    for pref in obs
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Pref")
    {
        let pref_name = child_text(pref, "Name").unwrap_or("-");
        let pref_max = child_text(pref, "MaxInt").unwrap_or("-");
        let areas: Vec<Node<'_, '_>> = pref
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Area")
            .collect();
        if areas.is_empty() {
            if rows.len() < DEFAULT_MAX_FIELDS {
                rows.push(vec![pref_name.to_owned(), "-".into(), pref_max.to_owned()]);
            }
            continue;
        }
        for area in areas {
            let area_name = child_text(area, "Name").unwrap_or("-");
            let area_max = child_text(area, "MaxInt").unwrap_or(pref_max);
            let cities: Vec<Node<'_, '_>> = area
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "City")
                .collect();
            if cities.is_empty() {
                if rows.len() >= DEFAULT_MAX_FIELDS {
                    break;
                }
                rows.push(vec![
                    pref_name.to_owned(),
                    area_name.to_owned(),
                    area_max.to_owned(),
                ]);
            } else {
                for city in cities {
                    if rows.len() >= DEFAULT_MAX_FIELDS {
                        break;
                    }
                    let city_name = child_text(city, "Name").unwrap_or(area_name);
                    let city_max = child_text(city, "MaxInt").unwrap_or(area_max);
                    rows.push(vec![
                        pref_name.to_owned(),
                        city_name.to_owned(),
                        city_max.to_owned(),
                    ]);
                }
            }
        }
        if rows.len() >= DEFAULT_MAX_FIELDS {
            break;
        }
    }
    (!rows.is_empty()).then(|| TableSection {
        title: "各地の震度".into(),
        headers: vec!["都道府県".into(), "地域・市区町村".into(), "震度".into()],
        rows,
    })
}

fn extract_jma_tsunami(body: Node<'_, '_>) -> Option<TableSection> {
    let tsunami = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Tsunami")?;
    let mut rows = Vec::new();
    for container_name in ["Forecast", "Observation"] {
        let Some(container) = child_by_local(tsunami, container_name) else {
            continue;
        };
        for item in container
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Item")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let area = child_by_local(item, "Area")
                .and_then(|a| child_text(a, "Name"))
                .unwrap_or("-");
            let kind = child_by_local(item, "Category")
                .and_then(|c| child_by_local(c, "Kind"))
                .and_then(|k| child_text(k, "Name"))
                .unwrap_or("-");
            let height = child_by_local(item, "MaxHeight")
                .and_then(|m| {
                    m.children()
                        .find(|n| n.is_element() && n.tag_name().name() == "TsunamiHeight")
                })
                .and_then(|h| {
                    h.attribute("description")
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                        .or_else(|| {
                            h.text().map(str::trim).filter(|s| !s.is_empty()).map(|t| {
                                let unit = h.attribute("unit").unwrap_or("");
                                format!("{t}{unit}")
                            })
                        })
                })
                .unwrap_or_else(|| "-".into());
            let timing = child_by_local(item, "FirstHeight")
                .and_then(|f| child_text(f, "ArrivalTime").or_else(|| child_text(f, "Condition")))
                .or_else(|| {
                    child_by_local(item, "MaxHeight").and_then(|m| child_text(m, "DateTime"))
                })
                .unwrap_or("-");
            if area != "-" || kind != "-" {
                rows.push(vec![
                    area.to_owned(),
                    kind.to_owned(),
                    height,
                    timing.to_owned(),
                ]);
            }
        }
    }
    (!rows.is_empty()).then(|| TableSection {
        title: "津波情報".into(),
        headers: vec![
            "津波予報区".into(),
            "警報・注意報種別".into(),
            "予想高さ / 観測値".into(),
            "到達時刻・状況".into(),
        ],
        rows,
    })
}

fn extract_jma_volcano(body: Node<'_, '_>) -> Option<TableSection> {
    let mut rows = Vec::new();
    for vi in body
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "VolcanoInfo")
    {
        for item in vi
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Item")
        {
            if rows.len() >= DEFAULT_MAX_FIELDS {
                break;
            }
            let area = child_by_local(item, "Areas")
                .and_then(|a| child_by_local(a, "Area"))
                .and_then(|a| child_text(a, "Name"))
                .unwrap_or("-");
            let kind_node = child_by_local(item, "Kind");
            let kind_name = kind_node.and_then(|k| child_text(k, "Name")).unwrap_or("-");
            let cond = kind_node
                .and_then(|k| child_text(k, "Condition"))
                .unwrap_or("-");
            if area != "-" || kind_name != "-" {
                rows.push(vec![area.to_owned(), kind_name.to_owned(), cond.to_owned()]);
            }
        }
    }
    (!rows.is_empty()).then(|| TableSection {
        title: "火山情報".into(),
        headers: vec!["火山名".into(), "噴火警報・レベル".into(), "状況".into()],
        rows,
    })
}

fn extract_jma_typhoon(body: Node<'_, '_>, metadata: &mut Vec<KeyValue>) -> Option<TableSection> {
    let has_typhoon = body
        .descendants()
        .any(|n| n.is_element() && matches!(n.tag_name().name(), "TyphoonNamePart" | "CenterPart"));
    if !has_typhoon {
        return None;
    }
    let mut rows = Vec::new();
    let typhoon_name = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "TyphoonNamePart");
    if let Some(tn) = typhoon_name {
        if let Some(name) = child_text(tn, "Name") {
            push_meta_if_nonempty(metadata, "台風名", Some(name.to_owned()));
            rows.push(vec!["台風名".into(), name.to_owned()]);
        }
        if let Some(num) = child_text(tn, "Number") {
            push_meta_if_nonempty(metadata, "台風番号", Some(num.to_owned()));
            rows.push(vec!["台風番号".into(), num.to_owned()]);
        }
    }
    if let Some(cp) = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "CenterPart")
        && let Some(p) = cp
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Pressure")
    {
        let val = p
            .attribute("description")
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                p.text().map(str::trim).filter(|s| !s.is_empty()).map(|t| {
                    let unit = p.attribute("unit").unwrap_or("hPa");
                    format!("{t} {unit}")
                })
            });
        if let Some(v) = val {
            push_meta_if_nonempty(metadata, "中心気圧", Some(v.clone()));
            rows.push(vec!["中心気圧".into(), v]);
        }
    }
    if let Some(wp) = body
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "WindPart")
        && let Some(ws) = wp
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "WindSpeed")
    {
        let val = ws
            .attribute("description")
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                ws.text().map(str::trim).filter(|s| !s.is_empty()).map(|t| {
                    let unit = ws.attribute("unit").unwrap_or("m/s");
                    format!("{t} {unit}")
                })
            });
        if let Some(v) = val {
            push_meta_if_nonempty(metadata, "最大風速", Some(v.clone()));
            rows.push(vec!["最大風速".into(), v]);
        }
    }
    (!rows.is_empty()).then(|| TableSection {
        title: "台風・気象詳細".into(),
        headers: vec!["項目".into(), "値".into()],
        rows,
    })
}
