// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for GSI Fundamental Geospatial Data (基盤地図情報 JPGIS 2.0 GML)
//! and MLIT National Land Numerical Information (国土数値情報 KSJ GML).

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, escape_xml, looks_like_xml, sniff_head,
        truncate_chars,
    },
};

const MAX_SVG_FEATURES: usize = 600;
const MAX_VERTICES_PER_GEOM: usize = 512;
const MAX_FEATURE_ROWS: usize = 100;
const MAX_DEM_TUPLES: usize = 50_000;

#[derive(Clone, Copy)]
enum GeomKind {
    Polygon,
    Polyline,
    Point,
}

type IndexedGeom = (GeomKind, Vec<(f64, f64)>);

struct DrawnGeom {
    tag: String,
    kind: GeomKind,
    coords: Vec<(f64, f64)>, // (lat, lon)
}

/// Return true if raw bytes appear to be GSI FGD GML or MLIT KSJ GML.
pub fn is_gsi_gml_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("opengis.net/citygml")
        || head.contains("<CityModel")
        || head.contains(":CityModel")
    {
        return false;
    }
    if head.contains("fgd.gsi.go.jp/spec/")
        || head.contains("FGD_GMLSchema")
        || head.contains("dkgd.gsi.go.jp/spec/")
        || head.contains("DKGD_GMLSchema")
        || head.contains("gi.gsi.go.jp/spec/")
        || head.contains("DKGNI_GMLSchema")
        || head.contains("nlftp.mlit.go.jp/ksj/")
        || head.contains("ksj-app")
    {
        return true;
    }
    head.contains("http://www.opengis.net/gml/")
        && (head.contains("<Dataset") || head.contains(":Dataset"))
        && (head.contains("fgd")
            || head.contains("dkgd")
            || head.contains("dkgni")
            || head.contains("ksj")
            || head.contains("BldA")
            || head.contains("RdEdg")
            || head.contains("AdmArea")
            || head.contains("DEM"))
}

/// Inspect a standalone GSI FGD/DKGD/DKGNI GML or MLIT KSJ GML document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed GSI FGD/DKGD/DKGNI GML or MLIT KSJ GML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root.tag_name().namespace();
    let has_ns = |needle: &str| {
        root_ns.is_some_and(|ns| ns.contains(needle))
            || root.namespaces().any(|ns| ns.uri().contains(needle))
    };
    let is_ksj = has_ns("nlftp.mlit.go.jp/ksj")
        || root
            .namespaces()
            .any(|ns| ns.name().is_some_and(|p| p.eq_ignore_ascii_case("ksj")));
    let subtype = if is_ksj {
        "国土数値情報 (MLIT KSJ GML)"
    } else if has_ns("dkgd.gsi.go.jp") {
        "数値地図（国土基本情報） (GSI DKGD GML)"
    } else if has_ns("gi.gsi.go.jp/spec/") || has_ns("DKGNI_GMLSchema") {
        "電子国土基本図（地名情報） (GSI DKGNI GML)"
    } else {
        "基盤地図情報 (GSI FGD GML)"
    };

    // Index top-level GML geometry primitives by gml:id so KSJ xlink:href references resolve.
    let mut geom_index: HashMap<&str, IndexedGeom> = HashMap::new();
    for child in root.children().filter(Node::is_element) {
        let local = child.tag_name().name();
        if matches!(
            local,
            "Curve" | "LineString" | "Surface" | "Polygon" | "Point"
        ) && let Some(id) = gml_id(child)
            && let Some((kind, coords)) = extract_inline_geom(child, local)
        {
            geom_index.insert(id, (kind, coords));
        }
    }

    let dataset_name = direct_child_text(root, "name")
        .or_else(|| direct_child_text(root, "description"))
        .map(|s| truncate_chars(&s, 120));

    let srs_name = find_srs_name(root);
    let envelope = extract_envelope(root);

    let mut feature_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut feature_rows: Vec<Vec<String>> = Vec::new();
    let mut drawn_geoms: Vec<DrawnGeom> = Vec::new();
    let mut dem_info: Option<DemSummary> = None;

    for child in root.children().filter(Node::is_element) {
        let local = child.tag_name().name();
        if matches!(local, "featureMember" | "featureMembers") {
            for member in child.children().filter(Node::is_element) {
                process_feature(
                    member,
                    &geom_index,
                    &mut feature_counts,
                    &mut feature_rows,
                    &mut drawn_geoms,
                    &mut dem_info,
                );
            }
        } else {
            process_feature(
                child,
                &geom_index,
                &mut feature_counts,
                &mut feature_rows,
                &mut drawn_geoms,
                &mut dem_info,
            );
        }
    }

    let total_features: usize = feature_counts.values().sum();

    let mut metadata = vec![KeyValue {
        label: "データ種別".into(),
        value: subtype.into(),
    }];
    if let Some(name) = &dataset_name {
        metadata.push(KeyValue {
            label: "データセット名".into(),
            value: name.clone(),
        });
    }
    if let Some(srs) = &srs_name {
        let formatted = match srs_hint(srs) {
            Some(hint) => format!("{srs} ({hint})"),
            None => srs.clone(),
        };
        metadata.push(KeyValue {
            label: "測地系 / CRS".into(),
            value: formatted,
        });
    }
    if let Some((lc, uc)) = &envelope {
        metadata.push(KeyValue {
            label: "範囲 (南西〜北東)".into(),
            value: format!("{}, {} 〜 {}, {}", lc.0, lc.1, uc.0, uc.1),
        });
    }
    metadata.push(KeyValue {
        label: "地物総数".into(),
        value: format!("{total_features} 件"),
    });

    if let Some(dem) = &dem_info {
        if let Some(t) = &dem.dem_type {
            metadata.push(KeyValue {
                label: "DEM種別".into(),
                value: t.clone(),
            });
        }
        if let Some(mesh) = &dem.mesh {
            metadata.push(KeyValue {
                label: "メッシュコード".into(),
                value: mesh.clone(),
            });
        }
        if let Some(grid) = &dem.grid_size {
            metadata.push(KeyValue {
                label: "グリッドサイズ".into(),
                value: grid.clone(),
            });
        }
        if let Some((min_z, max_z, valid_count)) = dem.elevation_stats {
            metadata.push(KeyValue {
                label: "標高範囲 (m)".into(),
                value: format!("{min_z:.2} 〜 {max_z:.2} m (有効 {valid_count} 点)"),
            });
        }
    }

    let title = if let Some(name) = &dataset_name {
        format!("{name}（{subtype}）")
    } else if let Some(mesh) = dem_info.as_ref().and_then(|d| d.mesh.as_deref()) {
        format!("DEM {mesh}（{subtype}）")
    } else {
        subtype.to_owned()
    };

    let mut sections = Vec::new();
    if !feature_counts.is_empty() {
        let rows = feature_counts
            .iter()
            .map(|(tag, count)| {
                vec![
                    tag.clone(),
                    feature_label(tag).to_owned(),
                    count.to_string(),
                ]
            })
            .collect();
        sections.push(TableSection {
            title: "地物種別サマリ".into(),
            headers: vec!["要素タグ".into(), "地物名".into(), "件数".into()],
            rows,
        });
    }
    if !feature_rows.is_empty() {
        sections.push(TableSection {
            title: "主要地物一覧".into(),
            headers: vec!["ID".into(), "種別".into(), "属性・名称 / 値".into()],
            rows: feature_rows,
        });
    }

    let preview_svg = if !drawn_geoms.is_empty() || envelope.is_some() {
        Some(render_gsi_svg(
            &title,
            srs_name.as_deref().unwrap_or(""),
            total_features,
            &drawn_geoms,
            envelope,
            dem_info.as_ref(),
        ))
    } else {
        None
    };

    let mut fields = Vec::new();
    collect_summary_fields(root, "", &mut fields);

    Ok(GovDocument {
        kind: DocKind::GsiGml,
        format_id: Some("gsi-gml".into()),
        title,
        root_element: root.tag_name().name().into(),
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

struct DemSummary {
    dem_type: Option<String>,
    mesh: Option<String>,
    grid_size: Option<String>,
    elevation_stats: Option<(f64, f64, usize)>,
}

fn process_feature(
    node: Node<'_, '_>,
    geom_index: &HashMap<&str, IndexedGeom>,
    feature_counts: &mut BTreeMap<String, usize>,
    feature_rows: &mut Vec<Vec<String>>,
    drawn_geoms: &mut Vec<DrawnGeom>,
    dem_info: &mut Option<DemSummary>,
) {
    let local = node.tag_name().name();
    if matches!(
        local,
        "description"
            | "name"
            | "boundedBy"
            | "Curve"
            | "LineString"
            | "Surface"
            | "Polygon"
            | "Point"
            | "Grid"
            | "RectifiedGrid"
            | "Signature"
            | "QualifyingProperties"
    ) {
        return;
    }

    *feature_counts.entry(local.to_owned()).or_insert(0) += 1;

    if local == "DEM" && dem_info.is_none() {
        *dem_info = Some(extract_dem_summary(node));
    }

    if feature_rows.len() < MAX_FEATURE_ROWS {
        let id = gml_id(node).unwrap_or("-").to_owned();
        let attrs = summarize_feature_attrs(node);
        feature_rows.push(vec![id, feature_label(local).to_owned(), attrs]);
    }

    if drawn_geoms.len() < MAX_SVG_FEATURES
        && local != "DEM"
        && let Some((kind, coords)) = extract_feature_geom(node, local, geom_index)
        && !coords.is_empty()
    {
        drawn_geoms.push(DrawnGeom {
            tag: local.to_owned(),
            kind,
            coords,
        });
    }
}

fn extract_dem_summary(node: Node<'_, '_>) -> DemSummary {
    let dem_type = direct_child_text(node, "type");
    let mesh = direct_child_text(node, "mesh");
    let mut grid_size = None;
    for ge in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "GridEnvelope")
    {
        let low = direct_child_text(ge, "low");
        let high = direct_child_text(ge, "high");
        if let (Some(l), Some(h)) = (low, high) {
            let l_nums: Vec<i64> = l
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            let h_nums: Vec<i64> = h
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if l_nums.len() >= 2 && h_nums.len() >= 2 {
                let cols = (h_nums[0] - l_nums[0] + 1).max(0);
                let rows = (h_nums[1] - l_nums[1] + 1).max(0);
                grid_size = Some(format!("{cols} x {rows}"));
            } else {
                grid_size = Some(format!("{l} .. {h}"));
            }
            break;
        }
    }

    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;
    let mut valid_count = 0usize;
    if let Some(tuple_node) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "tupleList")
        && let Some(raw) = tuple_node.text()
    {
        for line in raw.lines().take(MAX_DEM_TUPLES) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val_str = trimmed.rsplit(',').next().unwrap_or(trimmed).trim();
            if let Ok(z) = val_str.parse::<f64>()
                && z.is_finite()
                && z > -999.0
            {
                min_z = min_z.min(z);
                max_z = max_z.max(z);
                valid_count += 1;
            }
        }
    }
    let elevation_stats = if valid_count > 0 {
        Some((min_z, max_z, valid_count))
    } else {
        None
    };

    DemSummary {
        dem_type,
        mesh,
        grid_size,
        elevation_stats,
    }
}

fn extract_feature_geom(
    node: Node<'_, '_>,
    feature_tag: &str,
    geom_index: &HashMap<&str, IndexedGeom>,
) -> Option<IndexedGeom> {
    // 1. Check xlink:href references first (common in MLIT KSJ GML).
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(href) = desc
            .attributes()
            .find(|a| a.name() == "href")
            .map(|a| a.value())
            && let Some(id) = href.strip_prefix('#')
            && let Some((kind, coords)) = geom_index.get(id)
        {
            return Some((refine_geom_kind(feature_tag, *kind, coords), coords.clone()));
        }
    }
    // 2. Fall back to inline geometry.
    extract_inline_geom(node, feature_tag)
}

fn extract_inline_geom(
    node: Node<'_, '_>,
    feature_tag: &str,
) -> Option<(GeomKind, Vec<(f64, f64)>)> {
    let default_kind = default_geom_kind(feature_tag);

    if let Some(pl) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")
        && let Some(text) = pl.text()
    {
        let dim = parse_srs_dim(pl).unwrap_or(2);
        let coords = parse_lat_lon_list(text, dim, MAX_VERTICES_PER_GEOM);
        if !coords.is_empty() {
            let kind = if pl
                .ancestors()
                .any(|a| matches!(a.tag_name().name(), "Polygon" | "Surface" | "LinearRing"))
            {
                GeomKind::Polygon
            } else if pl
                .ancestors()
                .any(|a| matches!(a.tag_name().name(), "Curve" | "LineString"))
            {
                GeomKind::Polyline
            } else {
                default_kind
            };
            return Some((refine_geom_kind(feature_tag, kind, &coords), coords));
        }
    }

    if let Some(pos) = node.descendants().find(|n| {
        n.is_element()
            && n.tag_name().name() == "pos"
            && n.children().all(|c| !c.is_element())
            && n.text().is_some_and(|t| !t.trim().is_empty())
    }) && let Some(text) = pos.text()
    {
        let dim = parse_srs_dim(pos).unwrap_or(2);
        let coords = parse_lat_lon_list(text, dim, 4);
        if !coords.is_empty() {
            return Some((GeomKind::Point, coords));
        }
    }

    None
}

fn default_geom_kind(tag: &str) -> GeomKind {
    match tag {
        "BldA" | "AdmArea" | "WA" | "Surface" | "Polygon" => GeomKind::Polygon,
        "ElevPt" | "GCP" | "CommPt" | "Point" => GeomKind::Point,
        _ => GeomKind::Polyline,
    }
}

fn refine_geom_kind(feature_tag: &str, geom_kind: GeomKind, coords: &[(f64, f64)]) -> GeomKind {
    if coords.len() == 1 {
        return GeomKind::Point;
    }
    match feature_tag {
        "BldA" | "AdmArea" | "WA" => GeomKind::Polygon,
        "BldL" | "RdEdg" | "RdCompt" | "RailCL" | "WL" | "Cntr" | "AdmBdry" | "Cstline" => {
            GeomKind::Polyline
        }
        "ElevPt" | "GCP" | "CommPt" => GeomKind::Point,
        _ => geom_kind,
    }
}

fn parse_srs_dim(node: Node<'_, '_>) -> Option<usize> {
    node.attribute("srsDimension")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&d| d == 2 || d == 3)
}

fn parse_lat_lon_list(raw: &str, dim: usize, max_pts: usize) -> Vec<(f64, f64)> {
    let stride = if dim == 3 { 3 } else { 2 };
    let mut nums = Vec::new();
    for tok in raw.split_whitespace() {
        if let Ok(v) = tok.parse::<f64>()
            && v.is_finite()
        {
            nums.push(v);
            if nums.len() >= max_pts * stride {
                break;
            }
        }
    }
    let mut out = Vec::with_capacity(nums.len() / stride);
    let mut i = 0;
    while i + 1 < nums.len() {
        out.push((nums[i], nums[i + 1]));
        i += stride;
    }
    out
}

fn extract_envelope(root: Node<'_, '_>) -> Option<((f64, f64), (f64, f64))> {
    let env = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Envelope")?;
    let lc_text = direct_child_text(env, "lowerCorner")?;
    let uc_text = direct_child_text(env, "upperCorner")?;
    let lc = parse_lat_lon_list(&lc_text, 2, 1);
    let uc = parse_lat_lon_list(&uc_text, 2, 1);
    Some((*lc.first()?, *uc.first()?))
}

fn find_srs_name(root: Node<'_, '_>) -> Option<String> {
    for node in root.descendants().filter(Node::is_element) {
        if let Some(srs) = node
            .attribute("srsName")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(srs.to_owned());
        }
    }
    None
}

fn srs_hint(srs: &str) -> Option<&'static str> {
    let lower = srs.to_ascii_lowercase();
    if lower.contains("jgd2024") {
        Some("JGD2024 経緯度")
    } else if lower.contains("jgd2011") || lower.contains("6668") {
        Some("JGD2011 経緯度")
    } else if lower.contains("6697") {
        Some("JGD2011 経緯度+標高")
    } else if lower.contains("4612") || lower.contains("jgd2000") {
        Some("JGD2000 経緯度")
    } else if lower.contains("4326") {
        Some("WGS84 経緯度")
    } else if (6669..=6687).any(|epsg| lower.contains(&epsg.to_string())) {
        Some("JGD2011 平面直角座標系")
    } else {
        None
    }
}

fn feature_label(tag: &str) -> &str {
    match tag {
        "BldA" => "建築物の外周線",
        "BldL" => "建築物の外周線（線）",
        "RdEdg" => "道路縁",
        "RdCompt" => "道路構成線",
        "AdmBdry" => "行政区画境界線",
        "AdmArea" => "行政区画",
        "RailCL" => "軌道の中心線",
        "WL" => "水涯線",
        "WA" => "水域",
        "Cntr" => "等高線",
        "ElevPt" => "標高点",
        "GCP" => "基準点",
        "DEM" => "数値標高モデル",
        "Cstline" => "海岸線",
        "CommPt" => "行政区画代表点",
        "CommBdry" => "町字の境界線",
        "SBArea" => "街区",
        "SBAPt" => "街区の代表点",
        "AdministrativeBoundary" => "行政区域",
        "Station" => "駅",
        "RailroadSection" => "鉄道区間",
        "LandPrice" => "地価公示",
        "FloodedArea" => "浸水想定区域",
        other => other,
    }
}

fn summarize_feature_attrs(node: Node<'_, '_>) -> String {
    let preferred = [
        "name",
        "type",
        "alti",
        "admCode",
        "mesh",
        "stationName",
        "prefectureName",
        "cityName",
        "vis",
        "orgGILvl",
    ];
    let mut parts = Vec::new();
    for key in preferred {
        if let Some(val) = direct_child_text(node, key) {
            parts.push(format!("{key}={val}"));
            if parts.len() >= 4 {
                break;
            }
        }
    }
    if parts.is_empty() {
        for child in node.children().filter(Node::is_element) {
            if let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty()) {
                parts.push(format!("{}={val}", child.tag_name().name()));
                if parts.len() >= 3 {
                    break;
                }
            }
        }
    }
    truncate_chars(&parts.join(", "), 120)
}

fn gml_id<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == "id" || a.name() == "fid")
        .map(|a| a.value().trim())
        .filter(|s| !s.is_empty())
}

fn direct_child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn collect_summary_fields(node: Node<'_, '_>, prefix: &str, out: &mut Vec<FieldEntry>) {
    if out.len() >= DEFAULT_MAX_FIELDS {
        return;
    }
    let name = node.tag_name().name();
    if matches!(
        name,
        "posList" | "tupleList" | "Signature" | "QualifyingProperties"
    ) {
        return;
    }
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let mut has_child_elem = false;
    for child in node.children().filter(Node::is_element) {
        has_child_elem = true;
        collect_summary_fields(child, &path, out);
    }
    if !has_child_elem && let Some(val) = node.text().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(FieldEntry::new(path, truncate_chars(val, 160)));
    }
}

fn render_gsi_svg(
    title: &str,
    srs_name: &str,
    total_features: usize,
    geoms: &[DrawnGeom],
    envelope: Option<((f64, f64), (f64, f64))>,
    dem_info: Option<&DemSummary>,
) -> String {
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

    for g in geoms {
        for &(lat, lon) in &g.coords {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
    }
    if (!min_lat.is_finite() || !min_lon.is_finite())
        && let Some((lc, uc)) = envelope
    {
        min_lat = lc.0.min(uc.0);
        max_lat = lc.0.max(uc.0);
        min_lon = lc.1.min(uc.1);
        max_lon = lc.1.max(uc.1);
    }

    let projected = super::geo_svg::is_projected_crs(srs_name, min_lat, max_lat, min_lon, max_lon);
    let cos_lat = super::geo_svg::cos_lat_scale(projected, min_lat, max_lat);

    let min_sx = min_lon * cos_lat;
    let max_sx = max_lon * cos_lat;
    let min_sy = -max_lat;
    let max_sy = -min_lat;
    let span_x = (max_sx - min_sx).max(1e-6);
    let span_y = (max_sy - min_sy).max(1e-6);
    let pad = 22.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let drawn_w = span_x * scale;
    let drawn_h = span_y * scale;
    let off_x = map_left + (map_w - drawn_w) * 0.5;
    let off_y = map_top + (map_h - drawn_h) * 0.5;

    let to_svg = |lat: f64, lon: f64| -> (f64, f64) {
        let sx = lon * cos_lat;
        let sy = -lat;
        (off_x + (sx - min_sx) * scale, off_y + (sy - min_sy) * scale)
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

    let badge = if srs_name.is_empty() {
        format!("{total_features}地物")
    } else {
        format!(
            "{} / {total_features}地物",
            truncate_chars(srs_hint(srs_name).unwrap_or(srs_name), 12)
        )
    };
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#0f766e"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="678" y="26" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold">{}</text>"##,
        escape_xml(&badge)
    );

    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    if geoms.is_empty() && envelope.is_some() {
        // DEM envelope preview box when only gridded elevation data exists.
        let (x1, y1) = to_svg(max_lat, min_lon);
        let (x2, y2) = to_svg(min_lat, max_lon);
        let rw = (x2 - x1).max(20.0);
        let rh = (y2 - y1).max(20.0);
        let _ = writeln!(
            svg,
            r##"<rect x="{x1:.1}" y="{y1:.1}" width="{rw:.1}" height="{rh:.1}" fill="#ecfeff" stroke="#0891b2" stroke-width="1.5" stroke-dasharray="6,4"/>"##
        );
        let label = dem_info
            .and_then(|d| {
                d.elevation_stats
                    .map(|(mn, mx, _)| format!("DEM 標高 {mn:.1} 〜 {mx:.1} m"))
            })
            .unwrap_or_else(|| "DEM グリッド範囲".into());
        let _ = writeln!(
            svg,
            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" dominant-baseline="central" fill="#0e7490" font-size="13" font-weight="bold">{}</text>"##,
            x1 + rw * 0.5,
            y1 + rh * 0.5,
            escape_xml(&label)
        );
    }

    // Layer order: polygons -> polylines -> points
    for g in geoms {
        if !matches!(g.kind, GeomKind::Polygon) {
            continue;
        }
        let (fill, stroke, sw, dash) = match g.tag.as_str() {
            "WA" => ("#dbeafe", "#2563eb", "1.0", ""),
            "BldA" => ("#e2e8f0", "#334155", "1.0", ""),
            "AdmArea" => ("#f8fafc", "#475569", "1.2", r#" stroke-dasharray="5,3""#),
            _ => ("#eff6ff", "#0f766e", "1.0", ""),
        };
        let pts = format_svg_points(&g.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
        );
    }

    for g in geoms {
        if !matches!(g.kind, GeomKind::Polyline) {
            continue;
        }
        let (stroke, sw, dash) = match g.tag.as_str() {
            "WL" | "Cstline" => ("#2563eb", "1.3", ""),
            "RdEdg" | "RdCompt" => ("#64748b", "1.4", ""),
            "RailCL" => ("#b45309", "1.8", r#" stroke-dasharray="6,3""#),
            "Cntr" => ("#d97706", "0.9", ""),
            "AdmBdry" => ("#475569", "1.3", r#" stroke-dasharray="5,3""#),
            _ => ("#334155", "1.2", ""),
        };
        let pts = format_svg_points(&g.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{dash}/>"#
        );
    }

    for g in geoms {
        if !matches!(g.kind, GeomKind::Point) {
            continue;
        }
        for &(lat, lon) in &g.coords {
            let (px, py) = to_svg(lat, lon);
            let _ = writeln!(
                svg,
                r##"<circle cx="{px:.1}" cy="{py:.1}" r="3.2" fill="#dc2626" stroke="#ffffff" stroke-width="0.8"/>"##
            );
        }
    }

    // North arrow in top-right of map canvas
    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);

    // Scale bar (for projected planar meters) or coordinate bounds footer
    if projected {
        super::geo_svg::draw_metric_scale_bar(&mut svg, map_left, 500.0, scale, 1.0);
    } else {
        let _ = writeln!(
            svg,
            r##"<text x="{map_left:.0}" y="504" fill="#475569" font-size="10">({min_lat:.4}, {min_lon:.4}) 〜 ({max_lat:.4}, {max_lon:.4})</text>"##
        );
    }
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">国土地理院 基盤地図情報 / 国土数値情報 GML ビュー</text>"##
    );
    svg.push_str("</svg>\n");
    svg
}

fn format_svg_points(coords: &[(f64, f64)], to_svg: impl Fn(f64, f64) -> (f64, f64)) -> String {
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
