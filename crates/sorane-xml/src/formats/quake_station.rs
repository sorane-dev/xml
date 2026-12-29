// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for Seismological Observation & Earthquake Catalog XML formats:
//! - QuakeML 1.2 (`<quakeml>`, `<eventParameters>`, `http://quakeml.org/xmlns/quakeml/1.2`)
//! - FDSN StationXML (`<FDSNStationXML>`, `http://www.fdsn.org/xml/station/1`)

use std::fmt::Write as _;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, collect_leaf_fields, escape_xml,
        first_descendant_text, looks_like_xml, sniff_head,
    },
};

const MAX_ROWS: usize = 200;

/// Return true if bytes represent a QuakeML 1.2 or FDSN StationXML document.
pub fn is_quake_station_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    is_quakeml_head(&head) || is_stationxml_head(&head)
}

fn is_quakeml_head(head: &str) -> bool {
    head.contains("quakeml.org/xmlns/")
        || head.contains("<quakeml")
        || head.contains(":quakeml")
        || head.contains("<eventParameters")
}

fn is_stationxml_head(head: &str) -> bool {
    head.contains("fdsn.org/xml/station/")
        || head.contains("<FDSNStationXML")
        || head.contains(":FDSNStationXML")
}

/// Inspect a QuakeML or FDSN StationXML document into a [`GovDocument`].
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed QuakeML or FDSN StationXML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_name = root.tag_name().name();
    let namespace = root.tag_name().namespace().map(str::to_owned);
    let stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    let signatures = parsed.signatures();
    let head = sniff_head(parsed.bytes, 4096);

    let (title, metadata, sections, preview_svg) = if is_quakeml_head(&head) {
        inspect_quakeml(root)
    } else {
        inspect_stationxml(root)
    };

    let fields = collect_leaf_fields(root, DEFAULT_MAX_FIELDS, false);

    Ok(GovDocument {
        kind: DocKind::QuakeStationXml,
        format_id: Some("quake-station-xml".into()),
        title,
        root_element: root_name.to_owned(),
        namespace,
        stylesheet_href,
        metadata,
        sections,
        fields,
        package_entries: Vec::new(),
        signatures,
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn inspect_quakeml(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let agency = first_descendant_text(root, &["agencyID", "author"]);
    let mut rows = Vec::new();
    let mut points: Vec<(f64, f64, String)> = Vec::new();

    for ev in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "event")
        .take(MAX_ROWS)
    {
        let id = ev.attribute("publicID").unwrap_or("-").to_owned();
        let region = ev
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "description")
            .and_then(|d| first_descendant_text(d, &["text"]))
            .unwrap_or_else(|| "-".into());
        let origin = ev
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "origin");
        let time = origin
            .and_then(|o| {
                o.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "time")
            })
            .and_then(|t| first_descendant_text(t, &["value"]))
            .unwrap_or_else(|| "-".into());
        let lat = origin
            .and_then(|o| {
                o.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "latitude")
            })
            .and_then(|n| first_descendant_text(n, &["value"]));
        let lon = origin
            .and_then(|o| {
                o.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "longitude")
            })
            .and_then(|n| first_descendant_text(n, &["value"]));
        let depth_km = origin
            .and_then(|o| {
                o.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "depth")
            })
            .and_then(|n| first_descendant_text(n, &["value"]))
            .map(|d| match d.parse::<f64>() {
                Ok(meters) if meters.abs() > 1000.0 => format!("{:.1} km", meters / 1000.0),
                Ok(val) => format!("{val:.1} m"),
                Err(_) => d,
            })
            .unwrap_or_else(|| "-".into());
        let mag_node = ev
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "magnitude");
        let mag_val = mag_node
            .and_then(|m| {
                m.children()
                    .find(|c| c.is_element() && c.tag_name().name() == "mag")
            })
            .and_then(|v| first_descendant_text(v, &["value"]));
        let mag_type = mag_node.and_then(|m| first_descendant_text(m, &["type"]));
        let mag = match (mag_type.as_deref(), mag_val.as_deref()) {
            (Some(t), Some(v)) => format!("{t} {v}"),
            (None, Some(v)) => format!("M{v}"),
            _ => "-".into(),
        };

        if let (Some(la), Some(lo)) = (
            lat.as_deref().and_then(|s| s.parse::<f64>().ok()),
            lon.as_deref().and_then(|s| s.parse::<f64>().ok()),
        ) && la.is_finite()
            && lo.is_finite()
        {
            points.push((la, lo, mag.clone()));
        }

        let coords = match (lat.as_deref(), lon.as_deref()) {
            (Some(la), Some(lo)) => format!("{la}, {lo}"),
            _ => "-".into(),
        };
        rows.push(vec![time, region, mag, depth_km, coords, id]);
    }

    let title = format!("QuakeML 地震カタログ XML（{} 件）", rows.len());
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "QuakeML 1.2 (Seismological Event Catalog)".into(),
    }];
    push_kv(&mut metadata, "解析・配信機関", agency);
    push_kv(
        &mut metadata,
        "収録イベント数",
        Some(rows.len().to_string()),
    );
    push_kv(
        &mut metadata,
        "作成日時",
        first_descendant_text(root, &["creationTime"]),
    );

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "地震イベント一覧 (event)".into(),
            headers: vec![
                "発震時刻 (UTC)".into(),
                "震央地域".into(),
                "マグニチュード".into(),
                "深さ".into(),
                "緯度・経度".into(),
                "Event ID".into(),
            ],
            rows,
        });
    }
    let preview_svg = render_points_svg(&points, "QuakeML Epicenters", "#dc2626");
    (title, metadata, sections, preview_svg)
}

fn inspect_stationxml(
    root: Node<'_, '_>,
) -> (String, Vec<KeyValue>, Vec<TableSection>, Option<String>) {
    let source = first_descendant_text(root, &["Source"]);
    let sender = first_descendant_text(root, &["Sender"]);
    let mut rows = Vec::new();
    let mut points: Vec<(f64, f64, String)> = Vec::new();

    for net in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Network")
    {
        let net_code = net.attribute("code").unwrap_or("-").to_owned();
        for sta in net
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Station")
        {
            if rows.len() >= MAX_ROWS {
                break;
            }
            let sta_code = sta.attribute("code").unwrap_or("-").to_owned();
            let site = sta
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == "Site")
                .and_then(|s| first_descendant_text(s, &["Name"]))
                .unwrap_or_else(|| "-".into());
            let lat = first_descendant_text(sta, &["Latitude"]);
            let lon = first_descendant_text(sta, &["Longitude"]);
            let elev = first_descendant_text(sta, &["Elevation"]).unwrap_or_else(|| "-".into());
            let ch_count = sta
                .children()
                .filter(|c| c.is_element() && c.tag_name().name() == "Channel")
                .count();
            if let (Some(la), Some(lo)) = (
                lat.as_deref().and_then(|s| s.parse::<f64>().ok()),
                lon.as_deref().and_then(|s| s.parse::<f64>().ok()),
            ) && la.is_finite()
                && lo.is_finite()
            {
                points.push((la, lo, format!("{net_code}.{sta_code}")));
            }
            let coords = match (lat.as_deref(), lon.as_deref()) {
                (Some(la), Some(lo)) => format!("{la}, {lo}"),
                _ => "-".into(),
            };
            rows.push(vec![
                net_code.clone(),
                sta_code,
                site,
                coords,
                elev,
                ch_count.to_string(),
            ]);
        }
    }

    let title = match source.as_deref() {
        Some(s) => format!(
            "FDSN StationXML 地震観測点メタデータ（{s} / {} 点）",
            rows.len()
        ),
        None => format!("FDSN StationXML 地震観測点メタデータ（{} 点）", rows.len()),
    };
    let mut metadata = vec![KeyValue {
        label: "規格".into(),
        value: "FDSN StationXML".into(),
    }];
    push_kv(&mut metadata, "ソース (Source)", source);
    push_kv(&mut metadata, "配信機関 (Sender)", sender);
    push_kv(
        &mut metadata,
        "スキーマバージョン",
        root.attribute("schemaVersion").map(str::to_owned),
    );
    push_kv(
        &mut metadata,
        "作成日時",
        first_descendant_text(root, &["Created"]),
    );

    let mut sections = Vec::new();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "観測点一覧 (Network / Station)".into(),
            headers: vec![
                "ネットワーク".into(),
                "観測点コード".into(),
                "観測点名".into(),
                "緯度・経度".into(),
                "標高 (m)".into(),
                "チャネル数".into(),
            ],
            rows,
        });
    }
    let preview_svg = render_points_svg(&points, "FDSN Stations", "#0284c7");
    (title, metadata, sections, preview_svg)
}

fn render_points_svg(points: &[(f64, f64, String)], aria: &str, color: &str) -> Option<String> {
    if points.is_empty() {
        return None;
    }
    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for &(la, lo, _) in points {
        min_lat = min_lat.min(la);
        max_lat = max_lat.max(la);
        min_lon = min_lon.min(lo);
        max_lon = max_lon.max(lo);
    }
    let span_lat = (max_lat - min_lat).max(0.5);
    let span_lon = (max_lon - min_lon).max(0.5);
    let w = 360.0_f64;
    let h = 220.0_f64;
    let pad = 28.0_f64;

    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 220" width="360" height="220" role="img" aria-label="{}">
  <rect x="0" y="0" width="360" height="220" fill="#f8fafc" stroke="#cbd5e1"/>
  <text x="336" y="20" font-size="11" font-weight="bold" fill="#334155">N ↑</text>
"##,
        escape_xml(aria)
    );
    for (idx, (la, lo, label)) in points.iter().take(120).enumerate() {
        let x = pad + ((lo - min_lon) / span_lon) * (w - pad * 2.0);
        let y = h - pad - ((la - min_lat) / span_lat) * (h - pad * 2.0);
        let _ = writeln!(
            svg,
            r##"  <circle cx="{x:.1}" cy="{y:.1}" r="4.5" fill="{color}" fill-opacity="0.8" stroke="#ffffff" stroke-width="1"><title>{}</title></circle>"##,
            escape_xml(label)
        );
        if idx < 8 {
            let _ = writeln!(
                svg,
                r##"  <text x="{:.1}" y="{:.1}" font-size="9" fill="#1e293b">{}</text>"##,
                x + 6.0,
                y + 3.0,
                escape_xml(label)
            );
        }
    }
    svg.push_str("</svg>");
    Some(svg)
}

fn push_kv(meta: &mut Vec<KeyValue>, label: &str, value: Option<String>) {
    if let Some(v) = value {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            meta.push(KeyValue {
                label: label.into(),
                value: trimmed.to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_inspects_quakeml_and_stationxml() {
        let qml = r#"<?xml version="1.0" encoding="UTF-8"?>
<q:quakeml xmlns:q="http://quakeml.org/xmlns/quakeml/1.2" xmlns="http://quakeml.org/xmlns/bed/1.2">
  <eventParameters publicID="smi:jp.bosai/catalog/2026">
    <event publicID="smi:jp.bosai/event/2026001">
      <description><text>茨城県沖</text></description>
      <origin publicID="smi:jp.bosai/origin/1">
        <time><value>2026-12-28T03:15:00Z</value></time>
        <latitude><value>36.42</value></latitude>
        <longitude><value>140.95</value></longitude>
        <depth><value>42000</value></depth>
      </origin>
      <magnitude publicID="smi:jp.bosai/mag/1">
        <mag><value>5.2</value></mag>
        <type>Mw</type>
      </magnitude>
    </event>
  </eventParameters>
</q:quakeml>"#
            .as_bytes();
        assert!(is_quake_station_xml(qml));
        let doc = inspect(qml).expect("inspect quakeml");
        assert_eq!(doc.kind, DocKind::QuakeStationXml);
        assert_eq!(doc.sections[0].rows[0][2], "Mw 5.2");
        assert!(
            doc.preview_svg
                .as_deref()
                .is_some_and(|s| s.contains("<svg"))
        );
    }
}
