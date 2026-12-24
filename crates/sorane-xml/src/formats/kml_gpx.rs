// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for KML 2.2 / 2.x and GPX 1.1 / 1.0 geospatial XML documents.

use std::fmt::Write as _;

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, child_text, escape_xml, looks_like_xml,
        sniff_head, truncate_chars,
    },
};

const MAX_FEATURES: usize = 600;
const MAX_VERTICES_PER_GEOM: usize = 512;
const MAX_TABLE_ROWS: usize = 100;

#[derive(Clone, Copy)]
enum GeoKind {
    Point,
    Line,
    Polygon,
}

struct GeoFeature {
    kind: GeoKind,
    name: String,
    desc: String,
    coords: Vec<(f64, f64)>, // (lat, lon)
}

/// Return true if raw bytes appear to be a KML or GPX XML document.
pub fn is_kml_gpx_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("opengis.net/kml/")
        || head.contains("earth.google.com/kml/")
        || head.contains("topografix.com/GPX/")
    {
        return true;
    }
    if (head.contains("<kml") || head.contains(":kml"))
        && (head.contains("<Placemark")
            || head.contains("<Document")
            || head.contains("<coordinates"))
    {
        return true;
    }
    (head.contains("<gpx") || head.contains(":gpx"))
        && (head.contains("<wpt") || head.contains("<trk") || head.contains("<rte"))
}

/// Inspect a standalone KML or GPX document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed KML or GPX document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_local = root.tag_name().name();
    let root_ns = root
        .default_namespace()
        .or_else(|| root.tag_name().namespace());

    let is_gpx = root_local == "gpx" || root_ns.is_some_and(|ns| ns.contains("topografix.com/GPX"));
    let (format_label, doc_name, features) = if is_gpx {
        ("GPX", gpx_doc_name(root), extract_gpx_features(root))
    } else {
        ("KML", kml_doc_name(root), extract_kml_features(root))
    };

    let pts = features
        .iter()
        .filter(|f| matches!(f.kind, GeoKind::Point))
        .count();
    let lines = features
        .iter()
        .filter(|f| matches!(f.kind, GeoKind::Line))
        .count();
    let polys = features
        .iter()
        .filter(|f| matches!(f.kind, GeoKind::Polygon))
        .count();

    let mut metadata = vec![KeyValue {
        label: "形式".into(),
        value: format_label.into(),
    }];
    if let Some(name) = &doc_name {
        metadata.push(KeyValue {
            label: "ドキュメント名".into(),
            value: name.clone(),
        });
    }
    metadata.push(KeyValue {
        label: "ポイント / ライン / ポリゴン".into(),
        value: format!("{pts} / {lines} / {polys}"),
    });

    let title = match &doc_name {
        Some(name) => format!("{name}（{format_label}）"),
        None => format!("{format_label} 地理空間データ"),
    };

    let mut sections = Vec::new();
    let rows: Vec<Vec<String>> = features
        .iter()
        .take(MAX_TABLE_ROWS)
        .map(|f| {
            let kind_lbl = match f.kind {
                GeoKind::Point => "ポイント",
                GeoKind::Line => "ライン",
                GeoKind::Polygon => "ポリゴン",
            };
            vec![
                kind_lbl.into(),
                f.name.clone(),
                f.coords.len().to_string(),
                truncate_chars(&f.desc, 80),
            ]
        })
        .collect();
    if !rows.is_empty() {
        sections.push(TableSection {
            title: "地物一覧".into(),
            headers: vec!["種別".into(), "名称".into(), "頂点数".into(), "説明".into()],
            rows,
        });
    }

    let preview_svg = if !features.is_empty() {
        Some(render_geo_svg(&title, format_label, &features))
    } else {
        None
    };

    let mut fields = Vec::new();
    for feat in features.iter().take(DEFAULT_MAX_FIELDS.min(50)) {
        if let Some(&(lat, lon)) = feat.coords.first() {
            fields.push(crate::ir::FieldEntry::new(
                &feat.name,
                format!("{lat:.6}, {lon:.6}"),
            ));
        }
    }

    Ok(GovDocument {
        kind: DocKind::GeoXml,
        format_id: Some("kml-gpx".into()),
        title,
        root_element: root_local.to_owned(),
        namespace: root_ns.map(str::to_owned),
        stylesheet_href: parsed.stylesheet_href.map(str::to_owned),
        metadata,
        sections,
        fields,
        signatures: parsed.signatures(),
        package_entries: Vec::new(),
        preview_svg,
        diagnostics: Vec::new(),
    })
}

fn kml_doc_name(root: Node<'_, '_>) -> Option<String> {
    root.children()
        .find(|n| n.is_element() && n.tag_name().name() == "Document")
        .and_then(|d| child_text(d, "name"))
        .or_else(|| child_text(root, "name"))
        .map(str::to_owned)
}

fn gpx_doc_name(root: Node<'_, '_>) -> Option<String> {
    root.children()
        .find(|n| n.is_element() && n.tag_name().name() == "metadata")
        .and_then(|m| child_text(m, "name"))
        .or_else(|| {
            root.attribute("creator")
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_owned)
}

fn extract_kml_features(root: Node<'_, '_>) -> Vec<GeoFeature> {
    let mut out = Vec::new();
    for pm in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Placemark")
    {
        if out.len() >= MAX_FEATURES {
            break;
        }
        let name = child_text(pm, "name").unwrap_or("-").to_owned();
        let desc = child_text(pm, "description").unwrap_or("").to_owned();

        if let Some(poly) = pm
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Polygon")
            && let Some(coords) = first_kml_coords(poly)
        {
            out.push(GeoFeature {
                kind: GeoKind::Polygon,
                name,
                desc,
                coords,
            });
        } else if let Some(line) = pm
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "LineString")
            && let Some(coords) = first_kml_coords(line)
        {
            out.push(GeoFeature {
                kind: GeoKind::Line,
                name,
                desc,
                coords,
            });
        } else if let Some(pt) = pm
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Point")
            && let Some(coords) = first_kml_coords(pt)
        {
            out.push(GeoFeature {
                kind: GeoKind::Point,
                name,
                desc,
                coords,
            });
        }
    }
    out
}

/// KML `<coordinates>` stores `lon,lat[,alt]` tuples separated by whitespace.
fn first_kml_coords(scope: Node<'_, '_>) -> Option<Vec<(f64, f64)>> {
    let raw = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "coordinates")?
        .text()?;
    let coords: Vec<(f64, f64)> = raw
        .split_whitespace()
        .take(MAX_VERTICES_PER_GEOM)
        .filter_map(|tok| {
            let mut parts = tok.split(',');
            let lon = parts.next()?.parse::<f64>().ok()?;
            let lat = parts.next()?.parse::<f64>().ok()?;
            (lat.is_finite() && lon.is_finite()).then_some((lat, lon))
        })
        .collect();
    (!coords.is_empty()).then_some(coords)
}

fn extract_gpx_features(root: Node<'_, '_>) -> Vec<GeoFeature> {
    let mut out = Vec::new();
    for wpt in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "wpt")
    {
        if out.len() >= MAX_FEATURES {
            break;
        }
        if let Some(coord) = parse_lat_lon_attrs(wpt) {
            out.push(GeoFeature {
                kind: GeoKind::Point,
                name: child_text(wpt, "name").unwrap_or("Waypoint").to_owned(),
                desc: child_text(wpt, "desc").unwrap_or("").to_owned(),
                coords: vec![coord],
            });
        }
    }
    for trk in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "trk")
    {
        if out.len() >= MAX_FEATURES {
            break;
        }
        let coords: Vec<(f64, f64)> = trk
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "trkpt")
            .take(MAX_VERTICES_PER_GEOM)
            .filter_map(parse_lat_lon_attrs)
            .collect();
        if !coords.is_empty() {
            out.push(GeoFeature {
                kind: GeoKind::Line,
                name: child_text(trk, "name").unwrap_or("Track").to_owned(),
                desc: child_text(trk, "desc").unwrap_or("").to_owned(),
                coords,
            });
        }
    }
    for rte in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "rte")
    {
        if out.len() >= MAX_FEATURES {
            break;
        }
        let coords: Vec<(f64, f64)> = rte
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "rtept")
            .take(MAX_VERTICES_PER_GEOM)
            .filter_map(parse_lat_lon_attrs)
            .collect();
        if !coords.is_empty() {
            out.push(GeoFeature {
                kind: GeoKind::Line,
                name: child_text(rte, "name").unwrap_or("Route").to_owned(),
                desc: child_text(rte, "desc").unwrap_or("").to_owned(),
                coords,
            });
        }
    }
    out
}

fn parse_lat_lon_attrs(node: Node<'_, '_>) -> Option<(f64, f64)> {
    let lat = node.attribute("lat")?.trim().parse::<f64>().ok()?;
    let lon = node.attribute("lon")?.trim().parse::<f64>().ok()?;
    (lat.is_finite() && lon.is_finite()).then_some((lat, lon))
}

fn render_geo_svg(title: &str, format_label: &str, features: &[GeoFeature]) -> String {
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
    for f in features {
        for &(lat, lon) in &f.coords {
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
        r##"<rect width="{width:.0}" height="44" fill="#0f172a"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="20" y="27" fill="#f8fafc" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 38))
    );
    let _ = writeln!(
        svg,
        r##"<rect x="610" y="10" width="170" height="24" rx="12" fill="#047857"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="695" y="26" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold">{format_label} / {}件</text>"##,
        features.len()
    );
    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    for f in features
        .iter()
        .filter(|f| matches!(f.kind, GeoKind::Polygon))
    {
        let pts = format_pts(&f.coords, to_svg);
        let _ = writeln!(
            svg,
            r##"<polygon points="{pts}" fill="#bbf7d0" fill-opacity="0.55" stroke="#047857" stroke-width="1.4"/>"##
        );
    }
    for f in features.iter().filter(|f| matches!(f.kind, GeoKind::Line)) {
        let pts = format_pts(&f.coords, to_svg);
        let _ = writeln!(
            svg,
            r##"<polyline points="{pts}" fill="none" stroke="#0284c7" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>"##
        );
    }
    for f in features.iter().filter(|f| matches!(f.kind, GeoKind::Point)) {
        for &(lat, lon) in &f.coords {
            let (px, py) = to_svg(lat, lon);
            let _ = writeln!(
                svg,
                r##"<circle cx="{px:.1}" cy="{py:.1}" r="4.0" fill="#dc2626" stroke="#ffffff" stroke-width="1"/>"##
            );
        }
    }

    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    let _ = writeln!(
        svg,
        r##"<text x="{map_left:.0}" y="504" fill="#475569" font-size="10">({min_lat:.4}, {min_lon:.4}) 〜 ({max_lat:.4}, {max_lon:.4})</text>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">{format_label} 地理空間プレビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

fn format_pts(coords: &[(f64, f64)], to_svg: impl Fn(f64, f64) -> (f64, f64)) -> String {
    let mut out = String::new();
    for (i, &(lat, lon)) in coords.iter().enumerate() {
        let (px, py) = to_svg(lat, lon);
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{px:.1},{py:.1}");
    }
    out
}
