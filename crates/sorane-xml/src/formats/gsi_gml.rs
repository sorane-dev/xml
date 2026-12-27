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
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, XmlParseOptions, escape_xml, looks_like_xml,
        sniff_head, truncate_chars,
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
            "Curve" | "LineString" | "Surface" | "PolyhedralSurface" | "Polygon" | "Point"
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
            | "PolyhedralSurface"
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
        for token in raw.split_whitespace().take(MAX_DEM_TUPLES) {
            let val_str = token.rsplit(',').next().unwrap_or(token).trim();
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
            let kind = if pl.ancestors().any(|a| {
                matches!(
                    a.tag_name().name(),
                    "Polygon" | "Surface" | "PolyhedralSurface" | "LinearRing"
                )
            }) {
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
        "BldA" | "AdmArea" | "WA" | "Surface" | "PolyhedralSurface" | "Polygon" => {
            GeomKind::Polygon
        }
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
        "knj",
        "pfName",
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

// ---------------------------------------------------------------------------
// Structured GeoDataset IR + multi-file / cross-file OrientableCurve merge
// ---------------------------------------------------------------------------

use crate::geo_ir::{GeoBounds, GeoCoord, GeoDataset, GeoFeature, GeoGeometry};

/// One ordered curve segment within an indexed surface ring.
#[derive(Clone)]
enum RingSegmentSpec {
    Ref { href: String, reversed: bool },
    Inline(Vec<GeoCoord>),
}

/// Ring coordinates or ordered curve segments extracted for an indexed surface patch.
#[derive(Clone)]
enum RingSpec {
    Segments(Vec<RingSegmentSpec>),
    Incomplete,
    Inline(Vec<GeoCoord>),
}

/// Exterior and optional interior rings for a single polygon patch.
#[derive(Clone)]
struct PatchSpec {
    exterior: RingSpec,
    interiors: Vec<RingSpec>,
}

/// Raw indexed curve/point/surface primitive shared across all files in a merge.
#[derive(Clone)]
enum CrossGeom {
    Point(GeoCoord),
    Curve(Vec<GeoCoord>),
    OrientableCurve { href: String, reversed: bool },
    Surface(Vec<PatchSpec>),
}

/// Validate a GML `srsName` attribute value against known GSI / OGC / EPSG CRS identifiers.
///
/// Returns `Ok(())` for recognized CRS names (such as `fguuid:jgd2011.bl`, `jpsuuid:jgd2011.bl`,
/// `jpsuuid:jgd2024.bl`, `EPSG:6668`, `http://www.opengis.net/def/crs/EPSG/0/6668`,
/// `urn:ogc:def:crs:EPSG::6668`, `JGD2011`, `JGD2024`, `WGS84`, `CRS84`) and `Err(reason)`
/// otherwise.
pub fn validate_srs_name(srs: &str) -> Result<(), String> {
    let trimmed = srs.trim();
    if trimmed.is_empty() {
        return Err("srsName is empty".into());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("srsName contains control characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let recognized = lower
        .strip_prefix("fguuid:")
        .is_some_and(|rest| !rest.is_empty())
        || lower
            .strip_prefix("jpsuuid:")
            .is_some_and(|rest| !rest.is_empty())
        || lower.starts_with("http://www.opengis.net/def/crs/")
        || lower.starts_with("https://www.opengis.net/def/crs/")
        || lower.starts_with("http://www.opengis.net/gml/srs/")
        || lower.starts_with("urn:ogc:def:crs:")
        || lower.starts_with("urn:x-ogc:def:crs:")
        || lower
            .strip_prefix("epsg:")
            .is_some_and(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
        || matches!(
            lower.as_str(),
            "jgd2011" | "jgd2000" | "jgd2024" | "wgs84" | "crs84" | "tokyo"
        )
        || srs_hint(trimmed).is_some();
    if recognized {
        Ok(())
    } else {
        Err(format!("unrecognized CRS identifier `{trimmed}`"))
    }
}

fn canonical_srs_key(srs: &str) -> String {
    let lower = srs.trim().to_ascii_lowercase();
    if lower.contains("jgd2024") {
        return "jgd2024".into();
    }
    if lower.contains("6697") {
        return "epsg:6697".into();
    }
    if lower.contains("6668") || lower.contains("jgd2011.bl") || lower == "jgd2011" {
        return "epsg:6668".into();
    }
    if lower.contains("4612") || lower.contains("jgd2000.bl") || lower == "jgd2000" {
        return "epsg:4612".into();
    }
    if lower.contains("4326") || lower.contains("wgs84") || lower.contains("crs84") {
        return "epsg:4326".into();
    }
    for epsg in 6669..=6687 {
        let code = epsg.to_string();
        if lower.contains(&code) {
            return format!("epsg:{code}");
        }
    }
    lower
}

fn srs_names_compatible(a: &str, b: &str) -> bool {
    canonical_srs_key(a) == canonical_srs_key(b)
}

/// Options controlling bounded XML limits, CRS validation, attribute preservation, and
/// non-drawable feature handling for GSI FGD / DKGD / DKGNI / MLIT KSJ GML parsing and merging.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FgdGmlOptions {
    /// Bounded XML parsing options (byte limit, node limit, DOCTYPE policy).
    pub xml_options: XmlParseOptions,
    /// When true, retain features lacking drawable geometry in [`GeoDataset::features`] with
    /// [`GeoGeometry::Empty`] (preserving document order, IDs, layers, labels, and attributes)
    /// in addition to recording their per-file counts in [`GeoDataset::skipped_features_by_file`].
    pub include_empty_geometry: bool,
    /// Optional case-insensitive allowlist of accepted `srsName` attribute values.
    /// When `Some`, any unlisted `srsName` (or a dataset carrying no `srsName`) returns an error.
    pub allowed_srs_names: Option<Vec<String>>,
    /// When true, validate every `srsName` via [`validate_srs_name`] and reject missing or
    /// unrecognized values with an error.
    pub validate_srs: bool,
    /// When true, preserve `gml:id`, `srsName`, and child elements wrapping `<gml:timePosition>`
    /// (such as `lfSpanFr`, `lfSpanTo`, `devDate`) inside [`GeoFeature::properties`].
    pub include_gml_attributes: bool,
}

impl FgdGmlOptions {
    /// Override the bounded [`XmlParseOptions`] used to decode and parse each GML file.
    pub fn with_xml_options(mut self, xml_options: XmlParseOptions) -> Self {
        self.xml_options = xml_options;
        self
    }

    /// Control whether features lacking drawable geometry are retained as [`GeoGeometry::Empty`].
    pub fn with_include_empty_geometry(mut self, include_empty_geometry: bool) -> Self {
        self.include_empty_geometry = include_empty_geometry;
        self
    }

    /// Set a case-insensitive allowlist of permitted `srsName` attribute values.
    pub fn with_allowed_srs_names(
        mut self,
        allowed: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_srs_names = Some(allowed.into_iter().map(Into::into).collect());
        self
    }

    /// Enable or disable strict built-in `srsName` validation via [`validate_srs_name`].
    pub fn with_validate_srs(mut self, validate_srs: bool) -> Self {
        self.validate_srs = validate_srs;
        self
    }

    /// Control whether `gml:id`, `srsName`, and wrapped `<gml:timePosition>` elements are
    /// preserved inside [`GeoFeature::properties`].
    pub fn with_include_gml_attributes(mut self, include_gml_attributes: bool) -> Self {
        self.include_gml_attributes = include_gml_attributes;
        self
    }
}

impl From<XmlParseOptions> for FgdGmlOptions {
    fn from(xml_options: XmlParseOptions) -> Self {
        Self {
            xml_options,
            ..Self::default()
        }
    }
}

/// Parse a standalone GSI FGD/DKGD/DKGNI or MLIT KSJ GML document into a structured [`GeoDataset`].
///
/// Note: GML `posList` values are encoded as `(lat, lon)` (or `(northing, easting)`); they are
/// normalized into [`GeoCoord`] as `{ x: lon, y: lat, z }`.
pub fn parse_fgd_gml(data: &[u8]) -> Result<GeoDataset, GovXmlError> {
    parse_fgd_gml_with_options(data, &FgdGmlOptions::default())
}

/// Parse a standalone GSI FGD/DKGD/DKGNI or MLIT KSJ GML document with explicit [`FgdGmlOptions`].
pub fn parse_fgd_gml_with_options(
    data: &[u8],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    merge_fgd_gml_files_with_options(&[("input.gml", data)], options)
}

/// Merge multiple FGD / KSJ GML files into a single [`GeoDataset`] with two-pass cross-file
/// `gml:id` / `xlink:href` resolution (including `<OrientableCurve orientation="-">` reversal,
/// `<Ring>` -> `<curveMember>` stitching for `<Surface>` / `<Polygon>`, and
/// `<gml:PolyhedralSurface>` `<gml:polygonPatches>` extraction).
pub fn merge_fgd_gml_files(files: &[(&str, &[u8])]) -> Result<GeoDataset, GovXmlError> {
    merge_fgd_gml_files_with_options(files, &FgdGmlOptions::default())
}

/// Merge multiple FGD / KSJ GML files into a single [`GeoDataset`] with explicit [`FgdGmlOptions`]
/// (including custom [`XmlParseOptions`] limits, strict `srsName` allowlisting, GML attribute
/// preservation, and optional retention of attribute-only features as [`GeoGeometry::Empty`]).
pub fn merge_fgd_gml_files_with_options(
    files: &[(&str, &[u8])],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    use std::collections::BTreeSet;

    if files.is_empty() {
        return Err(GovXmlError::XmlParse("no GML files provided".into()));
    }

    let mut geom_index: HashMap<String, CrossGeom> = HashMap::new();
    let mut geom_srs_index: HashMap<String, String> = HashMap::new();
    let mut name: Option<String> = None;
    let mut srs_name: Option<String> = None;
    let mut source_files: Vec<String> = Vec::with_capacity(files.len());
    let mut feature_counts_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_features_by_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut diagnostics: Vec<String> = Vec::new();

    // Pass 1: index all geometry primitives across all files under `#id`, `base#id`, and
    // `filename#id`, and validate `srsName` attributes.
    for &(filename, bytes) in files {
        source_files.push(filename.to_owned());
        let prepared = PreparedXml::from_bytes_with_options(bytes, options.xml_options)?;
        let parsed = prepared.parse_with_options(bytes, options.xml_options)?;
        let root = parsed.root();
        if name.is_none() {
            name =
                direct_child_text(root, "name").or_else(|| direct_child_text(root, "description"));
        }
        let mut seen_file_srs: BTreeSet<String> = BTreeSet::new();
        for node in root.descendants().filter(Node::is_element) {
            if let Some(raw_srs) = node.attribute("srsName") {
                let trimmed = raw_srs.trim();
                if seen_file_srs.insert(trimmed.to_owned()) {
                    if let Some(ref allowlist) = options.allowed_srs_names
                        && (trimmed.is_empty()
                            || !allowlist
                                .iter()
                                .any(|a| a.trim().eq_ignore_ascii_case(trimmed)))
                    {
                        return Err(GovXmlError::XmlParse(format!(
                            "{filename}: srsName `{trimmed}` is not in allowed_srs_names"
                        )));
                    }
                    if options.validate_srs {
                        validate_srs_name(trimmed).map_err(|reason| {
                            GovXmlError::XmlParse(format!("{filename}: invalid srsName ({reason})"))
                        })?;
                    }
                    let accepted_for_primary = if options.allowed_srs_names.is_some() {
                        true
                    } else if let Err(reason) = validate_srs_name(trimmed) {
                        diagnostics.push(format!("{filename}: invalid srsName ({reason})"));
                        false
                    } else {
                        true
                    };
                    if accepted_for_primary {
                        if let Some(ref primary) = srs_name {
                            if !srs_names_compatible(primary, trimmed) {
                                diagnostics.push(format!(
                                    "{filename}: mismatched srsName `{trimmed}` (expected `{primary}`)"
                                ));
                            }
                        } else {
                            srs_name = Some(trimmed.to_owned());
                        }
                    }
                }
            }
        }
        let base = filename.rsplit('/').next().unwrap_or(filename);
        for node in root.descendants().filter(Node::is_element) {
            let local = node.tag_name().name();
            let Some(id) = gml_id(node) else {
                continue;
            };
            let entry = match local {
                "Point" => parse_node_coords(node, 4)
                    .into_iter()
                    .next()
                    .map(CrossGeom::Point),
                "Curve" | "LineString" => {
                    let cs = parse_curve_coords(node, MAX_VERTICES_PER_GEOM * 4);
                    (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                }
                "OrientableCurve" => {
                    let reversed = node
                        .attribute("orientation")
                        .is_some_and(|o| o.trim() == "-");
                    if let Some(bc) = node
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
                    {
                        if let Some(href) = xlink_href(bc) {
                            Some(CrossGeom::OrientableCurve {
                                href: href.to_owned(),
                                reversed,
                            })
                        } else {
                            let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
                            if reversed {
                                cs.reverse();
                            }
                            (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                        }
                    } else {
                        None
                    }
                }
                "Surface" | "PolyhedralSurface" | "Polygon" => {
                    let patches = extract_indexed_patches(node);
                    if !patches.is_empty() {
                        Some(CrossGeom::Surface(patches))
                    } else {
                        let cs = parse_node_coords(node, MAX_VERTICES_PER_GEOM * 4);
                        (!cs.is_empty()).then_some(CrossGeom::Curve(cs))
                    }
                }
                _ => None,
            };
            if let Some(prim) = entry {
                geom_index
                    .entry(id.to_owned())
                    .or_insert_with(|| prim.clone());
                geom_index
                    .entry(format!("{base}#{id}"))
                    .or_insert_with(|| prim.clone());
                geom_index.entry(format!("{filename}#{id}")).or_insert(prim);

                if let Some(node_srs) = node
                    .attribute("srsName")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    geom_srs_index
                        .entry(id.to_owned())
                        .or_insert_with(|| node_srs.to_owned());
                    geom_srs_index
                        .entry(format!("{base}#{id}"))
                        .or_insert_with(|| node_srs.to_owned());
                    geom_srs_index
                        .entry(format!("{filename}#{id}"))
                        .or_insert_with(|| node_srs.to_owned());
                }
            }
        }
    }

    if (options.allowed_srs_names.is_some() || options.validate_srs) && srs_name.is_none() {
        return Err(GovXmlError::XmlParse("missing srsName attribute".into()));
    }

    // Pass 2: extract features across all files using the shared cross-file index.
    let mut features = Vec::new();
    let mut layers_set: BTreeSet<String> = BTreeSet::new();
    let mut bounds: Option<GeoBounds> = None;

    for &(filename, bytes) in files {
        feature_counts_by_file
            .entry(filename.to_owned())
            .or_insert(0);
        let prepared = PreparedXml::from_bytes_with_options(bytes, options.xml_options)?;
        let parsed = prepared.parse_with_options(bytes, options.xml_options)?;
        let root = parsed.root();

        let mut feature_nodes = Vec::new();
        for child in root.children().filter(Node::is_element) {
            let local = child.tag_name().name();
            if matches!(local, "featureMember" | "featureMembers") {
                feature_nodes.extend(child.children().filter(Node::is_element));
            } else {
                feature_nodes.push(child);
            }
        }

        for node in feature_nodes {
            let layer = node.tag_name().name();
            if matches!(
                layer,
                "description"
                    | "name"
                    | "boundedBy"
                    | "Curve"
                    | "LineString"
                    | "OrientableCurve"
                    | "Surface"
                    | "PolyhedralSurface"
                    | "Polygon"
                    | "Point"
                    | "Grid"
                    | "RectifiedGrid"
                    | "DEM"
                    | "Signature"
                    | "QualifyingProperties"
            ) {
                continue;
            }
            *feature_counts_by_file
                .entry(filename.to_owned())
                .or_insert(0) += 1;

            let geometry = match extract_geo_feature_geometry(
                node,
                layer,
                filename,
                &geom_index,
                &mut diagnostics,
            ) {
                Some(geometry) => geometry,
                None => {
                    *skipped_features_by_file
                        .entry(filename.to_owned())
                        .or_insert(0) += 1;
                    if !options.include_empty_geometry {
                        continue;
                    }
                    GeoGeometry::Empty
                }
            };
            geometry.for_each_coord(|c| GeoBounds::extend_opt(&mut bounds, c));
            layers_set.insert(layer.to_owned());

            let mut properties = BTreeMap::new();
            for child in node.children().filter(Node::is_element) {
                if child.children().all(|c| !c.is_element())
                    && let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty())
                {
                    properties.insert(child.tag_name().name().to_owned(), val.to_owned());
                }
            }
            if options.include_gml_attributes {
                if let Some(id) = gml_id(node) {
                    properties.insert("gml:id".to_owned(), id.to_owned());
                }
                if let Some(srs) = find_feature_srs_name(node, filename, &geom_srs_index) {
                    properties.insert("srsName".to_owned(), srs);
                }
                for child in node.children().filter(Node::is_element) {
                    let key = child.tag_name().name();
                    if properties.contains_key(key) {
                        continue;
                    }
                    if let Some(tp) = child
                        .descendants()
                        .find(|n| {
                            n.is_element()
                                && n.tag_name().name() == "timePosition"
                                && n.children().all(|c| !c.is_element())
                        })
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        properties.insert(key.to_owned(), tp.to_owned());
                    }
                }
            }
            // Extract DKGNI / DKGD place name & annotation labels even when nested.
            for label_key in ["knj", "pfName", "kana"] {
                if !properties.contains_key(label_key)
                    && let Some(val) = node
                        .descendants()
                        .find(|n| {
                            n.is_element()
                                && n.tag_name().name() == label_key
                                && n.children().all(|c| !c.is_element())
                        })
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    properties.insert(label_key.to_owned(), val.to_owned());
                }
            }
            let label = properties
                .get("knj")
                .or_else(|| properties.get("pfName"))
                .or_else(|| properties.get("name"))
                .or_else(|| properties.get("stationName"))
                .cloned();
            features.push(GeoFeature {
                id: gml_id(node).map(str::to_owned),
                layer: layer.to_owned(),
                label,
                source_file: Some(filename.to_owned()),
                geometry,
                properties,
            });
        }
    }

    Ok(GeoDataset {
        name,
        srs_name,
        bounds,
        layers: layers_set.into_iter().collect(),
        features,
        source_files,
        feature_counts_by_file,
        skipped_features_by_file,
        diagnostics,
    })
}

/// Extract and merge FGD / KSJ GML vector files from a ZIP archive (including 1-level nested ZIPs).
#[cfg(feature = "zip")]
pub fn parse_fgd_zip(zip_bytes: &[u8]) -> Result<GeoDataset, GovXmlError> {
    parse_fgd_zip_with_options(zip_bytes, &FgdGmlOptions::default())
}

/// Extract and merge FGD / KSJ GML vector files from a ZIP archive with explicit [`FgdGmlOptions`].
#[cfg(feature = "zip")]
pub fn parse_fgd_zip_with_options(
    zip_bytes: &[u8],
    options: &FgdGmlOptions,
) -> Result<GeoDataset, GovXmlError> {
    let archive = crate::zip::ZipArchive::open(zip_bytes)?;
    let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
    let mut dem_fallback: Vec<(String, Vec<u8>)> = Vec::new();

    let mut push_entry = |name: String, bytes: Vec<u8>| {
        if !is_gsi_gml_xml(&bytes) {
            return;
        }
        let head = sniff_head(&bytes, 2048);
        if (head.contains("<DEM") || head.contains(":DEM"))
            && !head.contains("BldA")
            && !head.contains("RdEdg")
        {
            dem_fallback.push((name, bytes));
        } else {
            owned.push((name, bytes));
        }
    };

    for entry in archive.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if lower.ends_with(".xml") || lower.ends_with(".gml") {
            if let Ok(Some(bytes)) = archive.read_entry(&entry.name) {
                push_entry(entry.name.clone(), bytes);
            }
        } else if lower.ends_with(".zip")
            && let Ok(Some(nested_bytes)) = archive.read_entry(&entry.name)
            && let Ok(nested) = crate::zip::ZipArchive::open(&nested_bytes)
        {
            for inner in nested.entries() {
                if !inner.name.ends_with('/') {
                    let il = inner.name.to_ascii_lowercase();
                    if (il.ends_with(".xml") || il.ends_with(".gml"))
                        && let Ok(Some(bytes)) = nested.read_entry(&inner.name)
                    {
                        push_entry(format!("{}!{}", entry.name, inner.name), bytes);
                    }
                }
            }
        }
    }

    if owned.is_empty() {
        owned = dem_fallback;
    }
    if owned.is_empty() {
        return Err(GovXmlError::XmlParse(
            "no FGD/KSJ GML entries found in ZIP".into(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    merge_fgd_gml_files_with_options(&refs, options)
}

fn collect_curve_element_specs(
    elem: Node<'_, '_>,
    reversed: bool,
    out: &mut Vec<RingSegmentSpec>,
) -> bool {
    match elem.tag_name().name() {
        "OrientableCurve" => {
            let rev = reversed
                ^ elem
                    .attribute("orientation")
                    .is_some_and(|o| o.trim() == "-");
            if let Some(bc) = elem
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
            {
                if let Some(href) = xlink_href(bc) {
                    out.push(RingSegmentSpec::Ref {
                        href: href.to_owned(),
                        reversed: rev,
                    });
                    return true;
                }
                if let Some(inner) = bc.children().find(Node::is_element) {
                    return collect_curve_element_specs(inner, rev, out);
                }
                let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
                if cs.is_empty() {
                    return false;
                }
                if rev {
                    cs.reverse();
                }
                out.push(RingSegmentSpec::Inline(cs));
                return true;
            }
            if let Some(href) = xlink_href(elem) {
                out.push(RingSegmentSpec::Ref {
                    href: href.to_owned(),
                    reversed: rev,
                });
                return true;
            }
            false
        }
        "CompositeCurve" => {
            let mut sub = Vec::new();
            let mut found = false;
            for child in elem.children().filter(Node::is_element) {
                if child.tag_name().name() == "curveMember" {
                    found = true;
                    if !collect_curve_member_specs(child, false, &mut sub) {
                        return false;
                    }
                }
            }
            if !found {
                return false;
            }
            if reversed {
                sub.reverse();
                for seg in &mut sub {
                    match seg {
                        RingSegmentSpec::Ref { reversed: r, .. } => *r = !*r,
                        RingSegmentSpec::Inline(cs) => cs.reverse(),
                    }
                }
            }
            out.extend(sub);
            true
        }
        _ => {
            if let Some(href) = xlink_href(elem) {
                out.push(RingSegmentSpec::Ref {
                    href: href.to_owned(),
                    reversed,
                });
                return true;
            }
            let mut cs = parse_curve_coords(elem, MAX_VERTICES_PER_GEOM * 4);
            if cs.is_empty() {
                return false;
            }
            if reversed {
                cs.reverse();
            }
            out.push(RingSegmentSpec::Inline(cs));
            true
        }
    }
}

fn collect_curve_member_specs(
    member: Node<'_, '_>,
    reversed: bool,
    out: &mut Vec<RingSegmentSpec>,
) -> bool {
    if let Some(href) = xlink_href(member) {
        out.push(RingSegmentSpec::Ref {
            href: href.to_owned(),
            reversed,
        });
        return true;
    }
    if let Some(child) = member.children().find(Node::is_element) {
        return collect_curve_element_specs(child, reversed, out);
    }
    false
}

fn extract_ring_spec(ring_container: Node<'_, '_>) -> Option<RingSpec> {
    let ring_host = ring_container
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Ring")
        .unwrap_or(ring_container);

    let mut segs = Vec::new();
    let mut found_member = false;
    let mut incomplete = false;

    for child in ring_host.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "curveMember" => {
                found_member = true;
                if !collect_curve_member_specs(child, false, &mut segs) {
                    incomplete = true;
                }
            }
            "OrientableCurve" | "Curve" | "LineString" | "CompositeCurve" => {
                found_member = true;
                if !collect_curve_element_specs(child, false, &mut segs) {
                    incomplete = true;
                }
            }
            _ => {}
        }
    }

    if found_member {
        if incomplete || segs.is_empty() {
            return Some(RingSpec::Incomplete);
        }
        return Some(RingSpec::Segments(segs));
    }

    let coords = parse_curve_coords(ring_container, MAX_VERTICES_PER_GEOM * 4);
    (coords.len() >= 3).then_some(RingSpec::Inline(coords))
}

fn extract_patch_spec(patch_node: Node<'_, '_>) -> Option<PatchSpec> {
    let mut exterior = None;
    let mut interiors = Vec::new();
    for desc in patch_node.descendants().filter(Node::is_element) {
        if desc.tag_name().name() == "exterior" && exterior.is_none() {
            exterior = extract_ring_spec(desc);
        } else if desc.tag_name().name() == "interior"
            && let Some(ring) = extract_ring_spec(desc)
        {
            interiors.push(ring);
        }
    }
    exterior.map(|exterior| PatchSpec {
        exterior,
        interiors,
    })
}

fn extract_indexed_patches(surface_node: Node<'_, '_>) -> Vec<PatchSpec> {
    let patch_nodes: Vec<Node<'_, '_>> = surface_node
        .descendants()
        .filter(|n| n.is_element() && matches!(n.tag_name().name(), "PolygonPatch" | "Polygon"))
        .collect();
    if !patch_nodes.is_empty() {
        let patches: Vec<PatchSpec> = patch_nodes
            .into_iter()
            .filter_map(extract_patch_spec)
            .collect();
        if !patches.is_empty() {
            return patches;
        }
    }
    extract_patch_spec(surface_node).into_iter().collect()
}

fn xlink_href<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == "href")
        .map(|a| a.value().trim())
        .filter(|s| !s.is_empty())
}

fn resolve_relative_href_path(current_filename: &str, href_file: &str) -> String {
    let current_norm = current_filename.replace('\\', "/");
    let href_norm = href_file.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    if !href_norm.starts_with('/')
        && let Some((dir, _)) = current_norm.rsplit_once('/')
    {
        for seg in dir.split('/') {
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
        }
    }
    for seg in href_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn lookup_cross_map<'a, T>(
    href: &str,
    current_filename: &str,
    index: &'a HashMap<String, T>,
) -> Option<&'a T> {
    let current_base = current_filename
        .rsplit('/')
        .next()
        .unwrap_or(current_filename);
    if let Some(id) = href.strip_prefix('#') {
        index
            .get(&format!("{current_filename}#{id}"))
            .or_else(|| index.get(&format!("{current_base}#{id}")))
            .or_else(|| index.get(id))
    } else if let Some((file, id)) = href.split_once('#') {
        let resolved = resolve_relative_href_path(current_filename, file);
        let base = file.rsplit('/').next().unwrap_or(file);
        index
            .get(&format!("{resolved}#{id}"))
            .or_else(|| index.get(&format!("{file}#{id}")))
            .or_else(|| index.get(&format!("{base}#{id}")))
            .or_else(|| index.get(id))
    } else {
        index.get(href)
    }
}

fn lookup_cross_geom<'a>(
    href: &str,
    current_filename: &str,
    index: &'a HashMap<String, CrossGeom>,
) -> Option<&'a CrossGeom> {
    lookup_cross_map(href, current_filename, index)
}

fn find_feature_srs_name(
    node: Node<'_, '_>,
    current_filename: &str,
    geom_srs_index: &HashMap<String, String>,
) -> Option<String> {
    if let Some(srs) = node
        .attribute("srsName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(srs.to_owned());
    }
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(srs) = desc
            .attribute("srsName")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(srs.to_owned());
        }
    }
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(href) = xlink_href(desc)
            && let Some(srs) = lookup_cross_map(href, current_filename, geom_srs_index)
        {
            return Some(srs.clone());
        }
    }
    None
}

fn resolve_curve_ref(
    href: &str,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    depth: usize,
) -> Option<Vec<GeoCoord>> {
    if depth > 8 {
        return None;
    }
    match lookup_cross_geom(href, current_filename, index)? {
        CrossGeom::Curve(cs) => Some(cs.clone()),
        CrossGeom::Point(c) => Some(vec![*c]),
        CrossGeom::OrientableCurve {
            href: inner_href,
            reversed,
        } => {
            let mut cs = resolve_curve_ref(inner_href, current_filename, index, depth + 1)?;
            if *reversed {
                cs.reverse();
            }
            Some(cs)
        }
        CrossGeom::Surface(_) => None,
    }
}

fn resolve_ring_spec(
    spec: &RingSpec,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Vec<GeoCoord> {
    match spec {
        RingSpec::Incomplete => Vec::new(),
        RingSpec::Inline(coords) => coords.clone(),
        RingSpec::Segments(segments) => {
            let mut resolved = Vec::with_capacity(segments.len());
            for seg in segments {
                match seg {
                    RingSegmentSpec::Inline(cs) => {
                        if cs.is_empty() {
                            return Vec::new();
                        }
                        resolved.push(cs.clone());
                    }
                    RingSegmentSpec::Ref { href, reversed } => {
                        if let Some(mut cs) = resolve_curve_ref(href, current_filename, index, 0)
                            && !cs.is_empty()
                        {
                            if *reversed {
                                cs.reverse();
                            }
                            resolved.push(cs);
                        } else {
                            diagnostics.push(format!("unresolved ring curve href: {href}"));
                            return Vec::new();
                        }
                    }
                }
            }
            stitch_ring_segments(resolved)
        }
    }
}

fn polygons_to_geometry(
    mut polys: Vec<(Vec<GeoCoord>, Vec<Vec<GeoCoord>>)>,
) -> Option<GeoGeometry> {
    if polys.is_empty() {
        None
    } else if polys.len() == 1 {
        let (exterior, interiors) = polys.remove(0);
        Some(GeoGeometry::Polygon {
            exterior,
            interiors,
        })
    } else {
        let multi = polys
            .into_iter()
            .map(|(ext, mut ints)| {
                let mut rings = Vec::with_capacity(1 + ints.len());
                rings.push(ext);
                rings.append(&mut ints);
                rings
            })
            .collect();
        Some(GeoGeometry::MultiPolygon(multi))
    }
}

fn stitch_ring_segments(segments: Vec<Vec<GeoCoord>>) -> Vec<GeoCoord> {
    let mut ring: Vec<GeoCoord> = Vec::new();
    for seg in segments {
        for c in seg {
            let duplicate = ring
                .last()
                .is_some_and(|p| (p.x - c.x).abs() < 1e-12 && (p.y - c.y).abs() < 1e-12);
            if !duplicate {
                ring.push(c);
            }
        }
    }
    ring
}

fn extract_geo_feature_geometry(
    node: Node<'_, '_>,
    layer: &str,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Option<GeoGeometry> {
    // 1a. Check PolyhedralSurface / Surface with PolygonPatch elements (polygonPatches / patches).
    let patch_nodes: Vec<Node<'_, '_>> = node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "PolygonPatch")
        .collect();
    if !patch_nodes.is_empty() {
        let mut resolved = Vec::new();
        for patch in patch_nodes {
            let mut ext_node = None;
            let mut int_nodes = Vec::new();
            for desc in patch.descendants().filter(Node::is_element) {
                if desc.tag_name().name() == "exterior" && ext_node.is_none() {
                    ext_node = Some(desc);
                } else if desc.tag_name().name() == "interior" {
                    int_nodes.push(desc);
                }
            }
            if let Some(ext) = ext_node {
                let exterior = resolve_ring_node(ext, current_filename, index, diagnostics);
                if exterior.len() >= 3 {
                    let interiors = int_nodes
                        .into_iter()
                        .map(|n| resolve_ring_node(n, current_filename, index, diagnostics))
                        .filter(|r| r.len() >= 3)
                        .collect();
                    resolved.push((exterior, interiors));
                }
            }
        }
        return polygons_to_geometry(resolved);
    }

    // 1b. Check Surface / Polygon with exterior/interior Ring -> curveMember (including OrientableCurve)
    let mut ext_node = None;
    let mut int_nodes = Vec::new();
    for desc in node.descendants().filter(Node::is_element) {
        if desc.tag_name().name() == "exterior" && ext_node.is_none() {
            ext_node = Some(desc);
        } else if desc.tag_name().name() == "interior" {
            int_nodes.push(desc);
        }
    }
    if let Some(ext) = ext_node {
        let exterior = resolve_ring_node(ext, current_filename, index, diagnostics);
        if exterior.len() >= 3 {
            let interiors = int_nodes
                .into_iter()
                .map(|n| resolve_ring_node(n, current_filename, index, diagnostics))
                .filter(|r| r.len() >= 3)
                .collect();
            return Some(GeoGeometry::Polygon {
                exterior,
                interiors,
            });
        }
        return None;
    }

    // 2. Direct OrientableCurve child
    if let Some(oc) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "OrientableCurve")
    {
        let reversed = oc.attribute("orientation").is_some_and(|o| o.trim() == "-");
        if let Some(bc) = oc
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "baseCurve")
        {
            if let Some(href) = xlink_href(bc) {
                if let Some(mut cs) = resolve_curve_ref(href, current_filename, index, 0) {
                    if reversed {
                        cs.reverse();
                    }
                    return Some(GeoGeometry::LineString(cs));
                }
                diagnostics.push(format!("unresolved OrientableCurve xlink:href: {href}"));
                return None;
            }
            let mut cs = parse_curve_coords(bc, MAX_VERTICES_PER_GEOM * 4);
            if reversed {
                cs.reverse();
            }
            if !cs.is_empty() {
                return Some(GeoGeometry::LineString(cs));
            }
        }
        return None;
    }

    // 3. Direct xlink:href references on geometry properties (KSJ / FGD)
    for desc in node.descendants().filter(Node::is_element) {
        if let Some(href) = xlink_href(desc) {
            if let Some(cs) = resolve_curve_ref(href, current_filename, index, 0) {
                return Some(match default_geom_kind(layer) {
                    GeomKind::Polygon if cs.len() >= 3 => GeoGeometry::Polygon {
                        exterior: cs,
                        interiors: Vec::new(),
                    },
                    GeomKind::Point => GeoGeometry::Point(cs[0]),
                    _ => GeoGeometry::LineString(cs),
                });
            }
            if let Some(CrossGeom::Surface(patches)) =
                lookup_cross_geom(href, current_filename, index)
            {
                let mut resolved = Vec::new();
                for patch in patches {
                    let ext_ring =
                        resolve_ring_spec(&patch.exterior, current_filename, index, diagnostics);
                    if ext_ring.len() >= 3 {
                        let int_rings = patch
                            .interiors
                            .iter()
                            .map(|r| resolve_ring_spec(r, current_filename, index, diagnostics))
                            .filter(|r| r.len() >= 3)
                            .collect();
                        resolved.push((ext_ring, int_rings));
                    }
                }
                return polygons_to_geometry(resolved);
            }
            diagnostics.push(format!("unresolved xlink:href: {href}"));
        }
    }

    // 4. Inline posList / pos fallback
    let coords = parse_node_coords(node, MAX_VERTICES_PER_GEOM * 4);
    if coords.is_empty() {
        return None;
    }
    Some(match default_geom_kind(layer) {
        GeomKind::Polygon if coords.len() >= 3 => GeoGeometry::Polygon {
            exterior: coords,
            interiors: Vec::new(),
        },
        GeomKind::Point => GeoGeometry::Point(coords[0]),
        _ if coords.len() == 1 => GeoGeometry::Point(coords[0]),
        _ => GeoGeometry::LineString(coords),
    })
}

fn resolve_ring_node(
    ring_container: Node<'_, '_>,
    current_filename: &str,
    index: &HashMap<String, CrossGeom>,
    diagnostics: &mut Vec<String>,
) -> Vec<GeoCoord> {
    let Some(spec) = extract_ring_spec(ring_container) else {
        return Vec::new();
    };
    resolve_ring_spec(&spec, current_filename, index, diagnostics)
}

fn parse_curve_coords(node: Node<'_, '_>, max_pts: usize) -> Vec<GeoCoord> {
    let mut segs: Vec<Vec<GeoCoord>> = Vec::new();
    let mut remaining = max_pts;
    for pl in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "posList")
    {
        if remaining == 0 {
            break;
        }
        if let Some(text) = pl.text() {
            let dim = parse_srs_dim(pl).unwrap_or(2);
            let pts = parse_geo_coords_lat_lon(text, dim, remaining);
            if !pts.is_empty() {
                remaining = remaining.saturating_sub(pts.len());
                segs.push(pts);
            }
        }
    }
    if !segs.is_empty() {
        return stitch_ring_segments(segs);
    }
    let mut pos_pts = Vec::new();
    for pos in node.descendants().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "pos"
            && n.children().all(|c| !c.is_element())
            && n.text().is_some_and(|t| !t.trim().is_empty())
    }) {
        if pos_pts.len() >= max_pts {
            break;
        }
        if let Some(text) = pos.text() {
            let dim = parse_srs_dim(pos).unwrap_or(2);
            pos_pts.extend(parse_geo_coords_lat_lon(text, dim, 1));
        }
    }
    pos_pts
}

fn parse_node_coords(node: Node<'_, '_>, max_pts: usize) -> Vec<GeoCoord> {
    if let Some(pl) = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")
        && let Some(text) = pl.text()
    {
        let dim = parse_srs_dim(pl).unwrap_or(2);
        return parse_geo_coords_lat_lon(text, dim, max_pts);
    }
    if let Some(pos) = node.descendants().find(|n| {
        n.is_element()
            && n.tag_name().name() == "pos"
            && n.children().all(|c| !c.is_element())
            && n.text().is_some_and(|t| !t.trim().is_empty())
    }) && let Some(text) = pos.text()
    {
        let dim = parse_srs_dim(pos).unwrap_or(2);
        return parse_geo_coords_lat_lon(text, dim, 4);
    }
    Vec::new()
}

fn parse_geo_coords_lat_lon(raw: &str, dim: usize, max_pts: usize) -> Vec<GeoCoord> {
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
        let lat = nums[i];
        let lon = nums[i + 1];
        let z = if stride == 3 && i + 2 < nums.len() {
            Some(nums[i + 2])
        } else {
            None
        };
        out.push(GeoCoord { x: lon, y: lat, z });
        i += stride;
    }
    out
}
