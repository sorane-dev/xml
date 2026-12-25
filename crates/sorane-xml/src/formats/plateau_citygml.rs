// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT PLATEAU / CityGML 2.0 & 3.0 3D city model XML documents
//! (including i-UR `uro:` / `urf:` Application Domain Extensions).

use std::{collections::BTreeMap, fmt::Write as _};

use roxmltree::Node;

use crate::{
    error::GovXmlError,
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, XmlParseOptions, escape_xml, looks_like_xml,
        sniff_head, truncate_chars,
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
                let year = direct_child_text(obj, "yearOfConstruction")
                    .or_else(|| first_descendant_text(obj, "yearOfConstruction"))
                    .unwrap_or_else(|| "-".into());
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
        "BuildingPart" => "建築物部分",
        "Road" => "道路",
        "TrafficArea" => "交通領域",
        "AuxiliaryTrafficArea" => "補助交通領域",
        "Bridge" => "橋梁",
        "Tunnel" => "トンネル",
        "LandUse" => "土地利用",
        "ReliefFeature" => "地形",
        "WaterBody" => "水域",
        "Vegetation" | "SolitaryVegetationObject" | "PlantCover" => "植生",
        "CityFurniture" => "都市設備",
        "GenericCityObject" => "汎用都市オブジェクト",
        "FloodingRisk" | "RiverFloodingRisk" => "浸水想定区域",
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

    let badge = format!("CityGML {version} / {total_objects}件");
    let _ = writeln!(
        svg,
        r##"<rect x="576" y="10" width="204" height="24" rx="12" fill="#1e40af"/>"##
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

    // North arrow & optional metric scale bar for projected CRS
    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    if projected {
        super::geo_svg::draw_metric_scale_bar(
            &mut svg,
            map_left + 14.0,
            map_top + map_h - 18.0,
            scale,
            1.0,
        );
    }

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
            r##"<text x="{:.0}" y="504" fill="#334155" font-size="10">{lbl}</text>"##,
            lx + 16.0
        );
        lx += 66.0;
    }

    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">PLATEAU / CityGML 建築物フットプリントビュー</text>"##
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
// Typed PLATEAU / CityGML Building IR + Isometric Pseudo-3D SVG
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

/// Structured flood/disaster risk record extracted from PLATEAU `uro:` attributes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlateauFloodRisk {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth_m: Option<f64>,
}

/// Typed representation of a CityGML / PLATEAU `bldg:Building` feature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlateauBuilding {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storeys_above_ground: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storeys_below_ground: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_height_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year_of_construction: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roof_edge_area_m2: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flood_risks: Vec<PlateauFloodRisk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub footprint: Vec<(f64, f64)>,
}

/// Typed representation of a non-`Building` CityGML / PLATEAU city object
/// (`Road`, `LandUse`, `WaterBody`, `Bridge`, `BuildingPart`, `SolitaryVegetationObject`,
/// `PlantCover`, `TrafficArea`, `AuxiliaryTrafficArea`, `FloodingRisk`, `RiverFloodingRisk`, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlateauCityFeature {
    pub id: String,
    /// CityGML element local name (e.g. `"Road"`, `"LandUse"`, `"SolitaryVegetationObject"`, `"RiverFloodingRisk"`).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_height_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub footprint: Vec<(f64, f64)>,
}

/// Structured city model summary produced by [`parse_plateau_citygml`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlateauCityModel {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srs_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iur_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<((f64, f64), (f64, f64))>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_corner_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_corner_raw: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lod_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub object_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buildings: Vec<PlateauBuilding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<PlateauCityFeature>,
}

/// Parse a PLATEAU / CityGML 2.0 or 3.0 XML document into a typed [`PlateauCityModel`].
pub fn parse_plateau_citygml(data: &[u8]) -> Result<PlateauCityModel, GovXmlError> {
    parse_plateau_citygml_with_options(data, XmlParseOptions::default())
}

/// Parse a PLATEAU / CityGML 2.0 or 3.0 XML document into a typed [`PlateauCityModel`] using
/// explicit [`XmlParseOptions`] (e.g. expanded `max_bytes` / `max_nodes` for large city tiles).
pub fn parse_plateau_citygml_with_options(
    data: &[u8],
    options: XmlParseOptions,
) -> Result<PlateauCityModel, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(data, options)?;
    let parsed = prepared.parse_with_options(data, options)?;
    let root = parsed.root();

    let version = detect_citygml_version(root).to_owned();
    let iur_modules = detect_iur_modules(root);
    let model_name = direct_child_text(root, "name")
        .or_else(|| direct_child_text(root, "description"))
        .map(|s| truncate_chars(&s, 120));
    let (srs_name, envelope_raw, env_dim) = extract_envelope_info(root);

    let mut object_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut lod_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut buildings = Vec::new();
    let mut features = Vec::new();

    for member in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "cityObjectMember")
    {
        for obj in member.children().filter(Node::is_element) {
            let local = obj.tag_name().name();
            *object_counts.entry(local.to_owned()).or_insert(0) += 1;
            if local == "Building" {
                let id = gml_id(obj).unwrap_or("-").to_owned();
                let name = direct_child_text(obj, "name");
                let usage_code = direct_child_text(obj, "usage");
                let usage_label = usage_code.as_deref().map(decode_usage_code);
                let storeys_above_ground = direct_child_text(obj, "storeysAboveGround")
                    .and_then(|s| s.parse::<u32>().ok());
                let storeys_below_ground = direct_child_text(obj, "storeysBelowGround")
                    .and_then(|s| s.parse::<u32>().ok());
                let measured_height_m = direct_child_text(obj, "measuredHeight")
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v >= 0.0);
                let year_of_construction = direct_child_text(obj, "yearOfConstruction")
                    .or_else(|| first_descendant_text(obj, "yearOfConstruction"))
                    .and_then(|s| s.parse::<u32>().ok());
                let structure_type = first_descendant_text(obj, "buildingStructureType");
                let roof_edge_area_m2 = first_descendant_text(obj, "buildingRoofEdgeArea")
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v >= 0.0);
                let address = extract_building_address(obj);
                let lods = detect_building_lods(obj);
                for lod in &lods {
                    *lod_counts.entry(lod.clone()).or_insert(0) += 1;
                }
                let flood_risks = extract_structured_flood_risks(obj);
                let footprint = extract_building_footprint(obj, env_dim).unwrap_or_default();

                buildings.push(PlateauBuilding {
                    id,
                    name,
                    usage_code,
                    usage_label,
                    storeys_above_ground,
                    storeys_below_ground,
                    measured_height_m,
                    year_of_construction,
                    structure_type,
                    roof_edge_area_m2,
                    address,
                    lods,
                    flood_risks,
                    footprint,
                });

                // Also extract nested BuildingPart elements inside consistsOfBuildingPart.
                for part in obj
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "BuildingPart")
                {
                    *object_counts.entry("BuildingPart".to_owned()).or_insert(0) += 1;
                    features.push(extract_city_feature(part, "BuildingPart", env_dim));
                }
            } else {
                let feat = extract_city_feature(obj, local, env_dim);
                for lod in &feat.lods {
                    *lod_counts.entry(lod.clone()).or_insert(0) += 1;
                }
                features.push(feat);
            }
        }
    }

    let (lower_corner_raw, upper_corner_raw) = match &envelope_raw {
        Some((lc, uc)) => (Some(lc.clone()), Some(uc.clone())),
        None => (None, None),
    };

    let envelope = envelope_raw.and_then(|(lc, uc)| {
        let mut l = lc
            .split_whitespace()
            .filter_map(|t| t.parse::<f64>().ok())
            .filter(|v| v.is_finite());
        let mut u = uc
            .split_whitespace()
            .filter_map(|t| t.parse::<f64>().ok())
            .filter(|v| v.is_finite());
        Some(((l.next()?, l.next()?), (u.next()?, u.next()?)))
    });

    Ok(PlateauCityModel {
        version,
        model_name,
        srs_name,
        iur_modules,
        envelope,
        lower_corner_raw,
        upper_corner_raw,
        lod_counts,
        object_counts,
        buildings,
        features,
    })
}

fn extract_city_feature(
    obj: Node<'_, '_>,
    kind: &str,
    env_dim: Option<usize>,
) -> PlateauCityFeature {
    let id = gml_id(obj).unwrap_or("-").to_owned();
    let name = direct_child_text(obj, "name");
    let class_code = direct_child_text(obj, "class");
    let function_code = direct_child_text(obj, "function");
    let usage_code = direct_child_text(obj, "usage");
    let measured_height_m = direct_child_text(obj, "measuredHeight")
        .or_else(|| direct_child_text(obj, "height"))
        .or_else(|| direct_child_text(obj, "averageHeight"))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let lods = detect_building_lods(obj);
    let footprint = if kind == "BuildingPart" {
        extract_building_footprint(obj, env_dim)
            .or_else(|| extract_first_pos_list(obj, env_dim))
            .unwrap_or_default()
    } else {
        extract_first_pos_list(obj, env_dim).unwrap_or_default()
    };

    PlateauCityFeature {
        id,
        kind: kind.to_owned(),
        name,
        class_code,
        function_code,
        usage_code,
        measured_height_m,
        lods,
        footprint,
    }
}

fn extract_building_address(building: Node<'_, '_>) -> Option<String> {
    let mut parts = Vec::new();
    for key in [
        "prefecture",
        "city",
        "AdministrativeAreaName",
        "LocalityName",
        "ThoroughfareName",
        "AddressLine",
    ] {
        if let Some(val) = first_descendant_text(building, key)
            && !parts.contains(&val)
        {
            parts.push(val);
        }
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn detect_building_lods(building: Node<'_, '_>) -> Vec<String> {
    let mut has = [false; 4];
    for desc in building.descendants().filter(Node::is_element) {
        let n = desc.tag_name().name();
        if n.starts_with("lod0") {
            has[0] = true;
        } else if n.starts_with("lod1") {
            has[1] = true;
        } else if n.starts_with("lod2") {
            has[2] = true;
        } else if n.starts_with("lod3") {
            has[3] = true;
        }
    }
    let mut out = Vec::new();
    for (idx, present) in has.into_iter().enumerate() {
        if present {
            out.push(format!("LOD{idx}"));
        }
    }
    out
}

fn extract_structured_flood_risks(building: Node<'_, '_>) -> Vec<PlateauFloodRisk> {
    let mut out = Vec::new();
    for desc in building.descendants().filter(Node::is_element) {
        let name = desc.tag_name().name();
        let kind = match name {
            "BuildingRiverFloodingRiskAttribute" => "river_flood",
            "BuildingTsunamiRiskAttribute" => "tsunami",
            "BuildingHighTideRiskAttribute" => "high_tide",
            "BuildingInlandFloodingRiskAttribute" => "inland_flood",
            "buildingDisasterRiskAttribute"
                if !desc.children().any(|c| {
                    c.is_element()
                        && matches!(
                            c.tag_name().name(),
                            "BuildingRiverFloodingRiskAttribute"
                                | "BuildingTsunamiRiskAttribute"
                                | "BuildingHighTideRiskAttribute"
                                | "BuildingInlandFloodingRiskAttribute"
                        )
                }) =>
            {
                "disaster_risk"
            }
            _ => continue,
        };
        let description = first_descendant_text(desc, "description");
        let rank = first_descendant_text(desc, "rank");
        let depth_m = first_descendant_text(desc, "depth")
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);
        if description.is_some() || rank.is_some() || depth_m.is_some() {
            out.push(PlateauFloodRisk {
                kind: kind.to_owned(),
                description,
                rank,
                depth_m,
            });
        }
    }
    out
}

/// Render an isometric pseudo-3D SVG view of extruded buildings in a [`PlateauCityModel`].
pub fn render_isometric_svg(model: &PlateauCityModel) -> Option<String> {
    let drawable: Vec<&PlateauBuilding> = model
        .buildings
        .iter()
        .filter(|b| b.footprint.len() >= 3)
        .take(MAX_SVG_POLYGONS)
        .collect();
    if drawable.is_empty() {
        return None;
    }

    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for b in &drawable {
        for &(lat, lon) in &b.footprint {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
    }
    let srs = model.srs_name.as_deref().unwrap_or("");
    let projected = super::geo_svg::is_projected_crs(srs, min_lat, max_lat, min_lon, max_lon);
    let ref_lat = (min_lat + max_lat) * 0.5;
    let ref_lon = (min_lon + max_lon) * 0.5;
    let (m_per_lat, m_per_lon) = if projected {
        (1.0, 1.0)
    } else {
        (111_320.0, 111_320.0 * ref_lat.to_radians().cos().max(0.1))
    };

    // Convert footprint (lat, lon) -> local meters (x=East, y=North) and isometric coords.
    const ISO_X: f64 = 0.866_025_4; // cos(30 deg)
    const ISO_Y: f64 = 0.5; // sin(30 deg)
    let iso_pt = |x: f64, y: f64, z: f64| -> (f64, f64) { ((x - y) * ISO_X, -(x + y) * ISO_Y - z) };

    struct LocalBldg<'a> {
        b: &'a PlateauBuilding,
        pts: Vec<(f64, f64)>,
        height_m: f64,
        depth_key: f64,
        has_flood: bool,
    }

    let mut locals: Vec<LocalBldg<'_>> = Vec::with_capacity(drawable.len());
    let mut min_ix = f64::INFINITY;
    let mut max_ix = f64::NEG_INFINITY;
    let mut min_iy = f64::INFINITY;
    let mut max_iy = f64::NEG_INFINITY;

    for b in drawable {
        let pts: Vec<(f64, f64)> = b
            .footprint
            .iter()
            .map(|&(lat, lon)| ((lon - ref_lon) * m_per_lon, (lat - ref_lat) * m_per_lat))
            .collect();
        let height_m = b
            .measured_height_m
            .or_else(|| b.storeys_above_ground.map(|s| s as f64 * 3.5))
            .unwrap_or(6.0)
            .clamp(0.0, 300.0);
        let cx = pts.iter().map(|p| p.0).sum::<f64>() / pts.len() as f64;
        let cy = pts.iter().map(|p| p.1).sum::<f64>() / pts.len() as f64;
        for &(x, y) in &pts {
            let (bx, by) = iso_pt(x, y, 0.0);
            let (tx, ty) = iso_pt(x, y, height_m);
            min_ix = min_ix.min(bx).min(tx);
            max_ix = max_ix.max(bx).max(tx);
            min_iy = min_iy.min(by).min(ty);
            max_iy = max_iy.max(by).max(ty);
        }
        locals.push(LocalBldg {
            b,
            pts,
            height_m,
            depth_key: cx + cy,
            has_flood: b
                .flood_risks
                .iter()
                .any(|r| r.depth_m.is_some_and(|d| d > 0.0)),
        });
    }

    // Painter's order: far (high x+y) to near (low x+y).
    locals.sort_by(|a, b| {
        b.depth_key
            .partial_cmp(&a.depth_key)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let width = 800.0_f64;
    let height = 520.0_f64;
    let map_left = 24.0_f64;
    let map_top = 58.0_f64;
    let map_w = 752.0_f64;
    let map_h = 426.0_f64;
    let span_x = (max_ix - min_ix).max(1.0);
    let span_y = (max_iy - min_iy).max(1.0);
    let pad = 28.0_f64;
    let scale = ((map_w - 2.0 * pad) / span_x).min((map_h - 2.0 * pad) / span_y);
    let off_x = map_left + (map_w - span_x * scale) * 0.5;
    let off_y = map_top + (map_h - span_y * scale) * 0.5;

    let to_svg = |x: f64, y: f64, z: f64| -> (f64, f64) {
        let (ix, iy) = iso_pt(x, y, z);
        (off_x + (ix - min_ix) * scale, off_y + (iy - min_iy) * scale)
    };

    let title = model
        .model_name
        .as_deref()
        .unwrap_or("PLATEAU 3D アイソメトリック都市モデル");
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
        escape_xml(&truncate_chars(title, 40))
    );
    let badge = format!("Isometric 3D / {}棟", locals.len());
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
        r##"<rect x="{map_left:.0}" y="{map_top:.0}" width="{map_w:.0}" height="{map_h:.0}" rx="4" fill="#eef2f6" stroke="#cbd5e1" stroke-width="1"/>"##
    );

    for lb in &locals {
        let roof_fill = if lb.has_flood {
            "#f59e0b"
        } else {
            height_fill_color(lb.b.measured_height_m.or(Some(lb.height_m)))
        };
        let wall_fill_a = if lb.has_flood { "#b45309" } else { "#475569" };
        let wall_fill_b = if lb.has_flood { "#92400e" } else { "#64748b" };

        // Base footprint
        let base_pts: String = lb
            .pts
            .iter()
            .map(|&(x, y)| {
                let (sx, sy) = to_svg(x, y, 0.0);
                format!("{sx:.1},{sy:.1}")
            })
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            svg,
            r##"<polygon points="{base_pts}" fill="#cbd5e1" fill-opacity="0.45" stroke="#94a3b8" stroke-width="0.6"/>"##
        );

        // Extruded vertical walls
        for i in 0..lb.pts.len() {
            let (x1, y1) = lb.pts[i];
            let (x2, y2) = lb.pts[(i + 1) % lb.pts.len()];
            let (bx1, by1) = to_svg(x1, y1, 0.0);
            let (bx2, by2) = to_svg(x2, y2, 0.0);
            let (tx2, ty2) = to_svg(x2, y2, lb.height_m);
            let (tx1, ty1) = to_svg(x1, y1, lb.height_m);
            let shade = if (x2 - x1) >= (y2 - y1) {
                wall_fill_a
            } else {
                wall_fill_b
            };
            let _ = writeln!(
                svg,
                r##"<polygon points="{bx1:.1},{by1:.1} {bx2:.1},{by2:.1} {tx2:.1},{ty2:.1} {tx1:.1},{ty1:.1}" fill="{shade}" fill-opacity="0.88" stroke="#1e293b" stroke-width="0.5"/>"##
            );
        }

        // Roof polygon
        let roof_pts: String = lb
            .pts
            .iter()
            .map(|&(x, y)| {
                let (sx, sy) = to_svg(x, y, lb.height_m);
                format!("{sx:.1},{sy:.1}")
            })
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            svg,
            r##"<polygon points="{roof_pts}" fill="{roof_fill}" stroke="#0f172a" stroke-width="0.8"/>"##
        );
    }

    super::geo_svg::draw_north_arrow(&mut svg, map_left + map_w - 30.0, map_top + 46.0);
    let _ = writeln!(
        svg,
        r##"<text x="{map_left:.0}" y="504" fill="#334155" font-size="10">黄/橙=浸水想定あり · 青濃淡=建物高さ</text>"##
    );
    let _ = writeln!(
        svg,
        r##"<text x="776" y="504" text-anchor="end" fill="#64748b" font-size="10">PLATEAU / CityGML 擬似3Dビュー</text>"##
    );
    svg.push_str("</svg>\n");
    Some(svg)
}
