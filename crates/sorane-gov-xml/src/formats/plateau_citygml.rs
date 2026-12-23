// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT PLATEAU / CityGML 2.0 & 3.0 3D city model XML documents
//! (including i-UR `uro:` / `urf:` Application Domain Extensions).

use std::{collections::BTreeMap, fmt::Write as _};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, escape_xml, looks_like_xml, sniff_head,
        truncate_chars,
    },
};

const MAX_SVG_POLYGONS: usize = 600;
const MAX_VERTICES_PER_POLY: usize = 512;
const MAX_BUILDING_ROWS: usize = 100;

struct Footprint {
    is_building: bool,
    tag: String,
    height_m: Option<f64>,
    coords: Vec<(f64, f64)>, // (lat, lon)
}

/// Return true if raw bytes appear to be a PLATEAU / CityGML XML document.
pub fn is_plateau_citygml_xml(data: &[u8]) -> bool {
    if !looks_like_xml(data) {
        return false;
    }
    let head = sniff_head(data, 4096);
    if head.contains("http://www.opengis.net/citygml/") || head.contains("geospatial.jp/iur/") {
        return true;
    }
    (head.contains("<CityModel") || head.contains(":CityModel"))
        && (head.contains("cityObjectMember") || head.contains("opengis.net/gml"))
}

/// Inspect a standalone PLATEAU / CityGML document.
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    let prepared = PreparedXml::from_bytes(data)?;
    let parsed = prepared.parse(data)?;
    inspect_parsed(&parsed)
}

/// Inspect a pre-parsed PLATEAU / CityGML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root.tag_name().namespace();

    let version = detect_citygml_version(root);
    let iur_modules = detect_iur_modules(root);
    let model_name = direct_child_text(root, "name")
        .or_else(|| direct_child_text(root, "description"))
        .map(|s| truncate_chars(&s, 120));

    let (srs_name, envelope, env_dim) = extract_envelope_info(root);

    let mut type_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut building_rows: Vec<Vec<String>> = Vec::new();
    let mut footprints: Vec<Footprint> = Vec::new();
    let mut heights: Vec<f64> = Vec::new();

    for member in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "cityObjectMember")
    {
        for obj in member.children().filter(Node::is_element) {
            let local = obj.tag_name().name();
            *type_counts.entry(local.to_owned()).or_insert(0) += 1;

            if local == "Building" {
                let id = gml_id(obj).unwrap_or("-").to_owned();
                let name = direct_child_text(obj, "name").unwrap_or_default();
                let usage_raw = direct_child_text(obj, "usage").unwrap_or_default();
                let usage_label = if usage_raw.is_empty() {
                    String::new()
                } else {
                    decode_usage_code(&usage_raw)
                };
                let name_and_usage = match (name.is_empty(), usage_label.is_empty()) {
                    (false, false) => format!("{name} / {usage_label}"),
                    (false, true) => name,
                    (true, false) => usage_label,
                    (true, true) => "-".into(),
                };

                let height_val = direct_child_text(obj, "measuredHeight")
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v >= 0.0);
                if let Some(h) = height_val {
                    heights.push(h);
                }
                let height_str = height_val
                    .map(|h| format!("{h:.1}"))
                    .unwrap_or_else(|| "-".into());
                let storeys =
                    direct_child_text(obj, "storeysAboveGround").unwrap_or_else(|| "-".into());
                let year =
                    direct_child_text(obj, "yearOfConstruction").unwrap_or_else(|| "-".into());
                let mut details = Vec::new();
                if let Some(bd) = extract_building_detail(obj) {
                    details.push(bd);
                }
                if let Some(risk) = extract_disaster_risk(obj) {
                    details.push(risk);
                }
                let risk_and_detail = if details.is_empty() {
                    "-".into()
                } else {
                    details.join(" / ")
                };

                if building_rows.len() < MAX_BUILDING_ROWS {
                    building_rows.push(vec![
                        id,
                        truncate_chars(&name_and_usage, 64),
                        height_str,
                        storeys,
                        year,
                        truncate_chars(&risk_and_detail, 96),
                    ]);
                }

                if footprints.len() < MAX_SVG_POLYGONS
                    && let Some(coords) = extract_building_footprint(obj, env_dim)
                {
                    footprints.push(Footprint {
                        is_building: true,
                        tag: local.to_owned(),
                        height_m: height_val,
                        coords,
                    });
                }
            } else if footprints.len() < MAX_SVG_POLYGONS
                && matches!(local, "Road" | "LandUse" | "WaterBody" | "Bridge")
                && let Some(coords) = extract_first_pos_list(obj, env_dim)
            {
                footprints.push(Footprint {
                    is_building: false,
                    tag: local.to_owned(),
                    height_m: None,
                    coords,
                });
            }
        }
    }

    let total_objects: usize = type_counts.values().sum();

    let mut metadata = vec![KeyValue {
        label: "CityGML バージョン".into(),
        value: version.to_owned(),
    }];
    if !iur_modules.is_empty() {
        metadata.push(KeyValue {
            label: "PLATEAU i-UR 拡張".into(),
            value: iur_modules.join(", "),
        });
    }
    if let Some(name) = &model_name {
        metadata.push(KeyValue {
            label: "モデル名".into(),
            value: name.clone(),
        });
    }
    if let Some(srs) = &srs_name {
        let formatted = match srs_hint(srs) {
            Some(hint) => format!("{srs} ({hint})"),
            None => srs.clone(),
        };
        metadata.push(KeyValue {
            label: "空間参照系 (SRS)".into(),
            value: formatted,
        });
    }
    if let Some((lc, uc)) = &envelope {
        metadata.push(KeyValue {
            label: "範囲 (Envelope)".into(),
            value: format!("{lc} 〜 {uc}"),
        });
    }
    metadata.push(KeyValue {
        label: "都市オブジェクト総数".into(),
        value: format!("{total_objects} 件"),
    });
    if !heights.is_empty() {
        let min_h = heights.iter().copied().fold(f64::INFINITY, f64::min);
        let max_h = heights.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg_h = heights.iter().sum::<f64>() / heights.len() as f64;
        metadata.push(KeyValue {
            label: "計測高さ統計".into(),
            value: format!("{min_h:.1} 〜 {max_h:.1} m (平均 {avg_h:.1} m)"),
        });
    }

    let title = if let Some(name) = &model_name {
        format!("{name}（PLATEAU CityGML {version}）")
    } else {
        format!("PLATEAU / CityGML {version} 3D都市モデル")
    };

    let mut sections = Vec::new();
    if !type_counts.is_empty() {
        let rows = type_counts
            .iter()
            .map(|(tag, count)| {
                vec![
                    tag.clone(),
                    city_object_label(tag).to_owned(),
                    count.to_string(),
                ]
            })
            .collect();
        sections.push(TableSection {
            title: "都市オブジェクト構成".into(),
            headers: vec!["オブジェクト種別".into(), "名称".into(), "件数".into()],
            rows,
        });
    }
    if !building_rows.is_empty() {
        sections.push(TableSection {
            title: "建築物一覧".into(),
            headers: vec![
                "ID".into(),
                "名称 / 用途".into(),
                "高さ (m)".into(),
                "階数".into(),
                "建築年".into(),
                "構造・災害リスク等".into(),
            ],
            rows: building_rows,
        });
    }

    let preview_svg = if !footprints.is_empty() {
        Some(render_plateau_svg(
            &title,
            version,
            srs_name.as_deref().unwrap_or(""),
            total_objects,
            &footprints,
        ))
    } else {
        None
    };

    let mut fields = Vec::new();
    collect_summary_fields(root, "", &mut fields);

    Ok(GovDocument {
        kind: DocKind::PlateauCityGml,
        format_id: Some("plateau-citygml".into()),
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

fn detect_citygml_version(root: Node<'_, '_>) -> &'static str {
    for ns in root.namespaces() {
        let uri = ns.uri();
        if uri.contains("citygml/3.0") || uri.contains("citygml/building/3.0") {
            return "3.0";
        }
        if uri.contains("citygml/2.0") || uri.contains("citygml/building/2.0") {
            return "2.0";
        }
        if uri.contains("citygml/1.0") {
            return "1.0";
        }
    }
    "不明"
}

fn detect_iur_modules(root: Node<'_, '_>) -> Vec<String> {
    let mut modules = Vec::new();
    for ns in root.namespaces() {
        let uri = ns.uri();
        if let Some(rest) = uri.split("geospatial.jp/iur/").nth(1) {
            let trimmed = rest.trim_end_matches('/');
            let entry = if let Some(prefix) = ns.name() {
                format!("{prefix} ({trimmed})")
            } else {
                trimmed.to_owned()
            };
            if !modules.contains(&entry) {
                modules.push(entry);
            }
        }
    }
    modules
}

fn extract_envelope_info(
    root: Node<'_, '_>,
) -> (Option<String>, Option<(String, String)>, Option<usize>) {
    let Some(env) = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Envelope")
    else {
        return (None, None, None);
    };
    let srs = env
        .attribute("srsName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let dim = env
        .attribute("srsDimension")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&d| d == 2 || d == 3);
    let bounds = match (
        direct_child_text(env, "lowerCorner"),
        direct_child_text(env, "upperCorner"),
    ) {
        (Some(lc), Some(uc)) => Some((lc, uc)),
        _ => None,
    };
    (srs, bounds, dim)
}

fn srs_hint(srs: &str) -> Option<&'static str> {
    let lower = srs.to_ascii_lowercase();
    if lower.contains("6697") {
        Some("JGD2011 経緯度+標高")
    } else if lower.contains("6668") {
        Some("JGD2011 経緯度")
    } else if lower.contains("4326") {
        Some("WGS84")
    } else if lower.contains("jgd2024") {
        Some("JGD2024")
    } else {
        None
    }
}

fn extract_building_footprint(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64)>> {
    let preferred_containers = [
        "lod0FootPrint",
        "lod0RoofEdge",
        "lod0MultiSurface",
        "GroundSurface",
    ];
    for container_name in preferred_containers {
        if let Some(container) = building
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == container_name)
            && let Some(coords) = extract_first_pos_list(container, env_dim)
        {
            return Some(coords);
        }
    }
    // Fallback for lod1Solid / lod2Solid: pick the horizontal polygon with the largest 2D projected area.
    let mut best: Option<(f64, Vec<(f64, f64)>)> = None;
    for pl in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "posList")
        .take(64)
    {
        if let Some(coords) = parse_pos_list_node(pl, env_dim) {
            let area = super::geo_svg::shoelace_area_2d(&coords);
            if area > 0.0 && best.as_ref().is_none_or(|(b, _)| area > *b) {
                best = Some((area, coords));
            }
        }
    }
    best.map(|(_, coords)| coords)
}

fn extract_first_pos_list(scope: Node<'_, '_>, env_dim: Option<usize>) -> Option<Vec<(f64, f64)>> {
    let pl = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")?;
    parse_pos_list_node(pl, env_dim)
}

fn parse_pos_list_node(pl: Node<'_, '_>, env_dim: Option<usize>) -> Option<Vec<(f64, f64)>> {
    let raw = pl.text()?;
    let mut nums = Vec::new();
    for tok in raw.split_whitespace() {
        if let Ok(v) = tok.parse::<f64>()
            && v.is_finite()
        {
            nums.push(v);
            if nums.len() >= MAX_VERTICES_PER_POLY * 3 {
                break;
            }
        }
    }
    if nums.len() < 6 {
        return None;
    }

    let explicit_dim = pl
        .attribute("srsDimension")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&d| d == 2 || d == 3)
        .or(env_dim);

    let stride = match explicit_dim {
        Some(d) => d,
        None => {
            if nums.len() >= 9
                && nums.len() % 3 == 0
                && (nums.len() % 2 != 0 || looks_like_triplets(&nums))
            {
                3
            } else {
                2
            }
        }
    };

    let mut coords = Vec::with_capacity(nums.len() / stride);
    let mut i = 0;
    while i + 1 < nums.len() && coords.len() < MAX_VERTICES_PER_POLY {
        coords.push((nums[i], nums[i + 1]));
        i += stride;
    }
    if coords.len() >= 3 {
        Some(coords)
    } else {
        None
    }
}

fn looks_like_triplets(nums: &[f64]) -> bool {
    // Heuristic for Japanese CityGML (lat ~ 20..46, lon ~ 122..154, height typically different).
    let (a, b) = (nums[0], nums[1]);
    let (a2, b2) = (nums[3], nums[4]);
    (20.0..=46.5).contains(&a)
        && (122.0..=154.5).contains(&b)
        && (20.0..=46.5).contains(&a2)
        && (122.0..=154.5).contains(&b2)
}

fn extract_building_detail(building: Node<'_, '_>) -> Option<String> {
    let detail = building
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "BuildingDetailAttribute")?;
    let mut parts = Vec::new();
    if let Some(area) = first_descendant_text(detail, "totalFloorArea") {
        parts.push(format!("延床 {area}㎡"));
    }
    if let Some(st) = first_descendant_text(detail, "buildingStructureType") {
        parts.push(format!("構造 {st}"));
    }
    if let Some(fp) = first_descendant_text(detail, "fireproofStructureType") {
        parts.push(format!("耐火 {fp}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn extract_disaster_risk(building: Node<'_, '_>) -> Option<String> {
    let risk = building
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "buildingDisasterRiskAttribute")?;
    let mut parts = Vec::new();
    for key in ["description", "rank", "depth"] {
        if let Some(val) = first_descendant_text(risk, key) {
            parts.push(if key == "depth" {
                format!("浸水深 {val}m")
            } else {
                val
            });
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" / "))
    }
}

fn decode_usage_code(code: &str) -> String {
    match code.trim() {
        "401" => "業務施設 (401)".into(),
        "402" => "商業施設 (402)".into(),
        "403" => "宿泊施設 (403)".into(),
        "404" => "商業系複合施設 (404)".into(),
        "411" => "住宅 (411)".into(),
        "412" => "共同住宅 (412)".into(),
        "413" => "店舗等併用住宅 (413)".into(),
        "414" => "店舗等併用共同住宅 (414)".into(),
        "415" => "作業所併用住宅 (415)".into(),
        "421" => "官公庁施設 (421)".into(),
        "422" => "文教厚生施設 (422)".into(),
        "431" => "運輸倉庫施設 (431)".into(),
        "441" => "工場 (441)".into(),
        "451" => "農林漁業施設 (451)".into(),
        "452" => "供給処理施設 (452)".into(),
        "461" => "不明 (461)".into(),
        other => other.to_owned(),
    }
}

fn city_object_label(tag: &str) -> &str {
    match tag {
        "Building" => "建築物",
        "Road" => "道路",
        "Bridge" => "橋梁",
        "Tunnel" => "トンネル",
        "LandUse" => "土地利用",
        "ReliefFeature" => "地形",
        "WaterBody" => "水域",
        "Vegetation" | "SolitaryVegetationObject" | "PlantCover" => "植生",
        "CityFurniture" => "都市設備",
        "GenericCityObject" => "汎用都市オブジェクト",
        "FloodingRisk" => "浸水想定区域",
        other => other,
    }
}

fn gml_id<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == "id")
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

fn first_descendant_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.descendants()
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
    if matches!(name, "posList" | "Signature" | "QualifyingProperties") {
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

fn height_fill_color(height_m: Option<f64>) -> &'static str {
    match height_m {
        Some(h) if h >= 60.0 => "#1e3a8a",
        Some(h) if h >= 30.0 => "#1d4ed8",
        Some(h) if h >= 12.0 => "#60a5fa",
        Some(_) => "#cbd5e1",
        None => "#94a3b8",
    }
}

fn render_plateau_svg(
    title: &str,
    version: &str,
    srs_name: &str,
    total_objects: usize,
    footprints: &[Footprint],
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
    for fp in footprints {
        for &(lat, lon) in &fp.coords {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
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
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0}" height="{height:.0}" viewBox="0 0 {width:.0} {height:.0}" role="img">"#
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
        r##"<text x="20" y="27" fill="#f8fafc" font-family="sans-serif" font-size="14" font-weight="bold">{}</text>"##,
        escape_xml(&truncate_chars(title, 38))
    );

    let badge = format!("CityGML {version} / {total_objects}件");
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#1e40af"/>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="678" y="26" text-anchor="middle" fill="#ffffff" font-family="sans-serif" font-size="11" font-weight="bold">{}</text>"##,
        escape_xml(&badge)
    );

    let _ = writeln!(
        svg,
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    // Background features first (roads, water, land use, bridges)
    for fp in footprints.iter().filter(|f| !f.is_building) {
        let (fill, stroke) = match fp.tag.as_str() {
            "WaterBody" => ("#bfdbfe", "#3b82f6"),
            "Road" => ("#e2e8f0", "#94a3b8"),
            "Bridge" => ("#fde68a", "#d97706"),
            _ => ("#ecfdf5", "#6ee7b7"),
        };
        let pts = format_svg_points(&fp.coords, to_svg);
        let _ = writeln!(
            svg,
            r#"<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="0.9"/>"#
        );
    }

    // Buildings shaded by measuredHeight
    for fp in footprints.iter().filter(|f| f.is_building) {
        let fill = height_fill_color(fp.height_m);
        let pts = format_svg_points(&fp.coords, to_svg);
        let _ = writeln!(
            svg,
            r##"<polygon points="{pts}" fill="{fill}" stroke="#0f172a" stroke-width="0.9" fill-opacity="0.88"/>"##
        );
    }

    // North arrow
    let na_x = map_left + map_w - 30.0;
    let na_y = map_top + 46.0;
    let _ = writeln!(
        svg,
        r##"<line x1="{na_x:.1}" y1="{:.1}" x2="{na_x:.1}" y2="{:.1}" stroke="#0f172a" stroke-width="2"/>"##,
        na_y + 10.0,
        na_y - 16.0
    );
    let _ = writeln!(
        svg,
        r##"<polygon points="{na_x:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="#0f172a"/>"##,
        na_y - 22.0,
        na_x - 5.0,
        na_y - 10.0,
        na_x + 5.0,
        na_y - 10.0
    );
    let _ = writeln!(
        svg,
        r##"<text x="{na_x:.1}" y="{:.1}" text-anchor="middle" fill="#0f172a" font-family="sans-serif" font-size="11" font-weight="bold">N</text>"##,
        na_y - 26.0
    );

    // Height choropleth legend in footer
    let legend = [
        ("#cbd5e1", "<12m"),
        ("#60a5fa", "12-30m"),
        ("#1d4ed8", "30-60m"),
        ("#1e3a8a", "60m+"),
    ];
    let mut lx = map_left;
    for (color, lbl) in legend {
        let _ = writeln!(
            svg,
            r##"<rect x="{lx:.0}" y="495" width="12" height="10" fill="{color}" stroke="#0f172a" stroke-width="0.5"/>"##
        );
        let _ = writeln!(
            svg,
            r##"<text x="{:.0}" y="504" fill="#334155" font-family="sans-serif" font-size="10">{lbl}</text>"##,
            lx + 16.0
        );
        lx += 66.0;
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-family="sans-serif" font-size="10">PLATEAU / CityGML 建築物フットプリントビュー</text>"##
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
