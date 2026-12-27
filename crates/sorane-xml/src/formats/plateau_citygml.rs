// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reader for MLIT PLATEAU / CityGML 2.0 & 3.0 3D city model XML documents
//! (including i-UR `uro:` / `urf:` Application Domain Extensions, standard &
//! bundled `gml:Dictionary` codelists, LOD2/LOD3 3D surfaces, and O(1)-DOM
//! streaming inspection for large municipal tiles).

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
};

use roxmltree::Node;
use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    formats::plateau_export::{Plateau3dOptions, render_isometric_svg_with_options},
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, ParsedXml, PreparedXml, XmlParseOptions, decode_xml_bytes, escape_xml,
        looks_like_xml, sniff_head, truncate_chars,
    },
};

const MAX_SVG_POLYGONS: usize = 600;
const MAX_VERTICES_PER_POLY: usize = 512;
const MAX_BUILDING_ROWS: usize = 100;
const MAX_SURFACES_PER_BUILDING: usize = 128;
const MAX_STREAMING_BUILDINGS: usize = 2_000;
const MAX_STREAMING_FEATURES: usize = 2_000;
/// Upper bound (128 MiB) accepted by the O(1)-DOM streaming PLATEAU parser.
pub const MAX_STREAMING_PLATEAU_BYTES: usize = 128 * 1024 * 1024;
const MAX_MEMBER_XML_BYTES: usize = 8 * 1024 * 1024;
const MAX_MEMBER_XML_NODES: u32 = 131_072;

// ---------------------------------------------------------------------------
// Codelists (Built-in PLATEAU standard tables + dynamic gml:Dictionary loader)
// ---------------------------------------------------------------------------

/// Optional lookup map of PLATEAU `gml:Dictionary` codelists (`dictionary_name -> code -> label`),
/// typically populated from `codelists/*.xml` inside a PLATEAU distribution ZIP archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlateauCodelists {
    dictionaries: BTreeMap<String, BTreeMap<String, String>>,
}

impl PlateauCodelists {
    /// Create an empty codelist collection (built-in standard tables remain active).
    pub fn new() -> Self {
        Self::default()
    }

    /// Return true if no dynamic codelist entries have been loaded.
    pub fn is_empty(&self) -> bool {
        self.dictionaries.is_empty()
    }

    /// Number of loaded dictionaries.
    pub fn len(&self) -> usize {
        self.dictionaries.len()
    }

    /// Parse a single PLATEAU `codelists/*.xml` (`gml:Dictionary`) and merge its entries.
    pub fn load_gml_dictionary(
        &mut self,
        path_hint: &str,
        bytes: &[u8],
    ) -> Result<usize, GovXmlError> {
        let prepared = PreparedXml::from_bytes(bytes)?;
        let parsed = prepared.parse(bytes)?;
        let root = parsed.root();
        if root.tag_name().name() != "Dictionary" {
            return Ok(0);
        }
        let stem = path_hint
            .rsplit('/')
            .next()
            .unwrap_or(path_hint)
            .strip_suffix(".xml")
            .unwrap_or(path_hint)
            .trim()
            .to_owned();
        let dict_name = direct_child_text(root, "name").unwrap_or_else(|| stem.clone());

        let mut map = BTreeMap::new();
        for def in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Definition")
        {
            if let (Some(code), Some(desc)) = (
                direct_child_text(def, "name"),
                direct_child_text(def, "description"),
            ) {
                map.insert(code, desc);
            }
        }
        let count = map.len();
        if count > 0 {
            if !dict_name.is_empty() {
                self.dictionaries
                    .entry(dict_name)
                    .or_default()
                    .extend(map.clone());
            }
            if !stem.is_empty() {
                self.dictionaries.entry(stem).or_default().extend(map);
            }
        }
        Ok(count)
    }

    /// Resolve a code using an explicit `codeSpace` attribute (e.g. `../../codelists/Building_usage.xml`)
    /// or a fallback dictionary name, returning the human-readable description if found.
    pub fn resolve(
        &self,
        code_space: Option<&str>,
        fallback_dict: &str,
        code: &str,
    ) -> Option<&str> {
        let code = code.trim();
        if code.is_empty() {
            return None;
        }
        if let Some(cs) = code_space {
            let key = cs
                .rsplit('/')
                .next()
                .unwrap_or(cs)
                .strip_suffix(".xml")
                .unwrap_or(cs);
            if let Some(val) = self.dictionaries.get(key).and_then(|d| d.get(code)) {
                return Some(val.as_str());
            }
        }
        self.dictionaries
            .get(fallback_dict)
            .and_then(|d| d.get(code))
            .map(String::as_str)
    }
}

/// Return true if raw bytes look like a PLATEAU `gml:Dictionary` codelist XML.
pub fn is_plateau_codelist_xml(bytes: &[u8]) -> bool {
    if !looks_like_xml(bytes) {
        return false;
    }
    let head = sniff_head(bytes, 1024);
    (head.contains("<gml:Dictionary") || head.contains("<Dictionary"))
        && head.contains("opengis.net/gml")
}

// ---------------------------------------------------------------------------
// Public detection & inspection entry points
// ---------------------------------------------------------------------------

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

/// Inspect a standalone PLATEAU / CityGML document (automatically using O(1)-DOM
/// streaming when the input exceeds default DOM limits).
pub fn inspect(data: &[u8]) -> Result<GovDocument, GovXmlError> {
    inspect_with_codelists(data, None)
}

/// Inspect a PLATEAU / CityGML document with optional bundled [`PlateauCodelists`],
/// falling back to streaming inspection for large municipal tiles (>16 MiB or >65k nodes).
pub fn inspect_with_codelists(
    data: &[u8],
    codelists: Option<&PlateauCodelists>,
) -> Result<GovDocument, GovXmlError> {
    if data.len() > crate::xml_util::DEFAULT_MAX_XML_BYTES {
        return inspect_streaming(data, codelists);
    }
    match PreparedXml::from_bytes(data).and_then(|p| {
        let parsed = p.parse(data)?;
        inspect_parsed_with_codelists(&parsed, codelists)
    }) {
        Ok(doc) => Ok(doc),
        Err(GovXmlError::SizeLimit(_)) => inspect_streaming(data, codelists),
        Err(err) => Err(err),
    }
}

/// Inspect a large PLATEAU / CityGML document via the O(1)-DOM streaming parser.
pub fn inspect_streaming(
    data: &[u8],
    codelists: Option<&PlateauCodelists>,
) -> Result<GovDocument, GovXmlError> {
    let mut model = parse_plateau_citygml_streaming_with_codelists(data, codelists)?;
    model
        .diagnostics
        .push("大規模 PLATEAU CityGML のためストリーミング解析で処理しました。".into());
    Ok(gov_document_from_model(
        &model,
        None,
        Vec::new(),
        Vec::new(),
    ))
}

/// Inspect a pre-parsed PLATEAU / CityGML document.
pub(crate) fn inspect_parsed(parsed: &ParsedXml<'_>) -> Result<GovDocument, GovXmlError> {
    inspect_parsed_with_codelists(parsed, None)
}

pub(crate) fn inspect_parsed_with_codelists(
    parsed: &ParsedXml<'_>,
    codelists: Option<&PlateauCodelists>,
) -> Result<GovDocument, GovXmlError> {
    let root = parsed.root();
    let root_ns = root.tag_name().namespace();
    let model = extract_model_from_root(root, codelists);

    let mut fields = Vec::new();
    collect_summary_fields(root, "", &mut fields);

    let mut doc = gov_document_from_model(&model, root_ns, fields, parsed.signatures());
    doc.root_element = root.tag_name().name().into();
    doc.stylesheet_href = parsed.stylesheet_href.map(str::to_owned);
    Ok(doc)
}

fn gov_document_from_model(
    model: &PlateauCityModel,
    root_ns: Option<&str>,
    fields: Vec<FieldEntry>,
    signatures: Vec<crate::ir::SignatureSummary>,
) -> GovDocument {
    let mut heights: Vec<f64> = Vec::new();
    let mut base_zs: Vec<f64> = Vec::new();
    let mut building_rows: Vec<Vec<String>> = Vec::new();
    let mut footprints: Vec<Footprint> = Vec::new();

    for b in &model.buildings {
        if let Some(h) = b.measured_height_m {
            heights.push(h);
        }
        if let Some(z) = b.base_elevation_m {
            base_zs.push(z);
        }

        if building_rows.len() < MAX_BUILDING_ROWS {
            let name_and_usage = match (&b.name, &b.usage_label, &b.usage_code) {
                (Some(n), Some(u), _) => format!("{n} / {u}"),
                (Some(n), None, Some(u)) => format!("{n} / {u}"),
                (Some(n), None, None) => n.clone(),
                (None, Some(u), _) => u.clone(),
                (None, None, Some(u)) => u.clone(),
                (None, None, None) => "-".into(),
            };
            let height_str = b
                .measured_height_m
                .map(|h| format!("{h:.1}"))
                .unwrap_or_else(|| "-".into());
            let storeys_str = b
                .storeys_above_ground
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into());
            let year_str = b
                .year_of_construction
                .map(|y| y.to_string())
                .unwrap_or_else(|| "-".into());

            let mut details = Vec::new();
            if let Some(area) = b.roof_edge_area_m2 {
                details.push(format!("面積 {area:.1}㎡"));
            }
            if let Some(ref st) = b.structure_type {
                details.push(format!("構造 {st}"));
            }
            if let Some(ref fp) = b.fireproof_structure_type {
                details.push(format!("耐火 {fp}"));
            }
            if let Some(z) = b.base_elevation_m {
                details.push(format!("地盤 {z:.1}m"));
            }
            for r in &b.flood_risks {
                let mut rp = Vec::new();
                if let Some(ref d) = r.description {
                    rp.push(d.clone());
                }
                if let Some(ref rk) = r.rank {
                    rp.push(rk.clone());
                }
                if let Some(depth) = r.depth_m
                    && depth > 0.0
                {
                    rp.push(format!("浸水深 {depth}m"));
                }
                if !rp.is_empty() {
                    details.push(rp.join(" / "));
                }
            }
            if let Some(ref ls) = b.landslide_risk
                && !details.iter().any(|d| d.contains(ls))
            {
                details.push(ls.clone());
            }
            let risk_and_detail = if details.is_empty() {
                "-".into()
            } else {
                details.join(" / ")
            };

            building_rows.push(vec![
                b.id.clone(),
                truncate_chars(&name_and_usage, 64),
                height_str,
                storeys_str,
                year_str,
                truncate_chars(&risk_and_detail, 96),
            ]);
        }

        if footprints.len() < MAX_SVG_POLYGONS && b.footprint.len() >= 3 {
            footprints.push(Footprint {
                is_building: true,
                tag: "Building".into(),
                height_m: b.measured_height_m,
                coords: b.footprint.clone(),
                interiors: b.footprint_interiors.clone(),
            });
        }
    }

    for f in &model.features {
        if footprints.len() < MAX_SVG_POLYGONS
            && matches!(f.kind.as_str(), "Road" | "LandUse" | "WaterBody" | "Bridge")
            && f.footprint.len() >= 3
        {
            footprints.push(Footprint {
                is_building: false,
                tag: f.kind.clone(),
                height_m: None,
                coords: f.footprint.clone(),
                interiors: Vec::new(),
            });
        }
    }

    let total_objects = model
        .total_objects
        .max(model.object_counts.values().sum::<usize>());

    let mut metadata = vec![KeyValue {
        label: "CityGML バージョン".into(),
        value: model.version.clone(),
    }];
    if !model.iur_modules.is_empty() {
        metadata.push(KeyValue {
            label: "PLATEAU i-UR 拡張".into(),
            value: model.iur_modules.join(", "),
        });
    }
    if let Some(ref name) = model.model_name {
        metadata.push(KeyValue {
            label: "モデル名".into(),
            value: name.clone(),
        });
    }
    if let Some(ref srs) = model.srs_name {
        let formatted = match srs_hint(srs) {
            Some(hint) => format!("{srs} ({hint})"),
            None => srs.clone(),
        };
        metadata.push(KeyValue {
            label: "空間参照系 (SRS)".into(),
            value: formatted,
        });
    }
    if let (Some(lc), Some(uc)) = (&model.lower_corner_raw, &model.upper_corner_raw) {
        metadata.push(KeyValue {
            label: "範囲 (Envelope)".into(),
            value: format!("{lc} 〜 {uc}"),
        });
    }
    metadata.push(KeyValue {
        label: "都市オブジェクト総数".into(),
        value: format!("{total_objects} 件"),
    });
    if !model.lod_counts.is_empty() {
        let lod_summary = model
            .lod_counts
            .iter()
            .map(|(k, v)| format!("{k}: {v}件"))
            .collect::<Vec<_>>()
            .join(" / ");
        metadata.push(KeyValue {
            label: "LOD 構成".into(),
            value: lod_summary,
        });
    }
    if !heights.is_empty() {
        let min_h = heights.iter().copied().fold(f64::INFINITY, f64::min);
        let max_h = heights.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg_h = heights.iter().sum::<f64>() / heights.len() as f64;
        metadata.push(KeyValue {
            label: "計測高さ統計".into(),
            value: format!("{min_h:.1} 〜 {max_h:.1} m (平均 {avg_h:.1} m)"),
        });
    }
    if !base_zs.is_empty() {
        let min_z = base_zs.iter().copied().fold(f64::INFINITY, f64::min);
        let max_z = base_zs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        metadata.push(KeyValue {
            label: "地盤標高範囲 (Z)".into(),
            value: format!("{min_z:.1} 〜 {max_z:.1} m"),
        });
    }

    let title = if let Some(ref name) = model.model_name {
        format!("{name}（PLATEAU CityGML {}）", model.version)
    } else {
        format!("PLATEAU / CityGML {} 3D都市モデル", model.version)
    };

    let mut sections = Vec::new();
    if !model.object_counts.is_empty() {
        let rows = model
            .object_counts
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

    let mut diagnostics = model.diagnostics.clone();
    let total_bldgs = *model
        .object_counts
        .get("Building")
        .unwrap_or(&model.buildings.len());
    if total_bldgs > MAX_BUILDING_ROWS {
        diagnostics.push(format!(
            "建築物一覧は全 {total_bldgs} 棟のうち先頭 {MAX_BUILDING_ROWS} 棟を表示しています。"
        ));
    }
    if total_bldgs > MAX_SVG_POLYGONS {
        diagnostics.push(format!(
            "SVG プレビューは全 {total_bldgs} 棟のうち先頭 {MAX_SVG_POLYGONS} 棟を描画しています。"
        ));
    }

    let preview_svg = if !footprints.is_empty() {
        Some(render_plateau_svg(
            &title,
            &model.version,
            model.srs_name.as_deref().unwrap_or(""),
            total_objects,
            &footprints,
        ))
    } else {
        None
    };

    GovDocument {
        kind: DocKind::PlateauCityGml,
        format_id: Some("plateau-citygml".into()),
        title,
        root_element: "CityModel".into(),
        namespace: root_ns.map(str::to_owned),
        stylesheet_href: None,
        metadata,
        sections,
        fields,
        signatures,
        package_entries: Vec::new(),
        preview_svg,
        diagnostics,
    }
}

// ---------------------------------------------------------------------------
// Internal SVG footprint rendering
// ---------------------------------------------------------------------------

struct Footprint {
    is_building: bool,
    tag: String,
    height_m: Option<f64>,
    coords: Vec<(f64, f64)>,
    interiors: Vec<Vec<(f64, f64)>>,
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

    for fp in footprints.iter().filter(|f| f.is_building) {
        let fill = height_fill_color(fp.height_m);
        if fp.interiors.is_empty() {
            let pts = format_svg_points(&fp.coords, to_svg);
            let _ = writeln!(
                svg,
                r##"<polygon points="{pts}" fill="{fill}" stroke="#0f172a" stroke-width="0.9" fill-opacity="0.88"/>"##
            );
        } else {
            let mut d = format_svg_path_ring(&fp.coords, to_svg);
            for hole in &fp.interiors {
                if hole.len() >= 3 {
                    d.push(' ');
                    d.push_str(&format_svg_path_ring(hole, to_svg));
                }
            }
            let _ = writeln!(
                svg,
                r##"<path d="{d}" fill="{fill}" fill-rule="evenodd" stroke="#0f172a" stroke-width="0.9" fill-opacity="0.88"/>"##
            );
        }
    }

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

fn format_svg_path_ring(coords: &[(f64, f64)], to_svg: impl Fn(f64, f64) -> (f64, f64)) -> String {
    let mut out = String::new();
    for (i, &(lat, lon)) in coords.iter().enumerate() {
        let (px, py) = to_svg(lat, lon);
        if i == 0 {
            let _ = write!(out, "M{px:.1},{py:.1}");
        } else {
            let _ = write!(out, " L{px:.1},{py:.1}");
        }
    }
    out.push('Z');
    out
}

// ---------------------------------------------------------------------------
// Typed PLATEAU / CityGML Building IR
// ---------------------------------------------------------------------------

/// 3D polygon surface extracted from CityGML LOD2/LOD3 `boundedBy` or solid geometry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlateauSurface3D {
    /// Semantic role: `"roof"`, `"wall"`, `"ground"`, `"closure"`, `"window"`, `"door"`, or `"solid"`.
    pub role: String,
    /// Exterior ring as `(lat_or_y, lon_or_x, elevation_m)`.
    pub exterior: Vec<(f64, f64, f64)>,
    /// Optional interior hole rings as `(lat_or_y, lon_or_x, elevation_m)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interiors: Vec<Vec<(f64, f64, f64)>>,
}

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
    pub base_elevation_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roof_elevation_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year_of_construction: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fireproof_structure_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roof_edge_area_m2: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lod_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landslide_risk: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flood_risks: Vec<PlateauFloodRisk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub footprint: Vec<(f64, f64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub footprint_interiors: Vec<Vec<(f64, f64)>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surfaces_3d: Vec<PlateauSurface3D>,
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

/// Structured city model summary produced by [`parse_plateau_citygml`] or
/// [`parse_plateau_citygml_streaming`].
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
    #[serde(default)]
    pub total_objects: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buildings: Vec<PlateauBuilding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<PlateauCityFeature>,
}

/// Parse a PLATEAU / CityGML 2.0 or 3.0 XML document into a typed [`PlateauCityModel`],
/// automatically falling back to streaming for large municipal tiles (>16 MiB or >65k nodes).
pub fn parse_plateau_citygml(data: &[u8]) -> Result<PlateauCityModel, GovXmlError> {
    if data.len() > crate::xml_util::DEFAULT_MAX_XML_BYTES {
        return parse_plateau_citygml_streaming(data);
    }
    match parse_plateau_citygml_with_options(data, XmlParseOptions::default()) {
        Ok(model) => Ok(model),
        Err(GovXmlError::SizeLimit(_)) => parse_plateau_citygml_streaming(data),
        Err(err) => Err(err),
    }
}

/// Parse a PLATEAU / CityGML 2.0 or 3.0 XML document into a typed [`PlateauCityModel`] using
/// explicit [`XmlParseOptions`] (respecting strict byte/node limits).
pub fn parse_plateau_citygml_with_options(
    data: &[u8],
    options: XmlParseOptions,
) -> Result<PlateauCityModel, GovXmlError> {
    parse_plateau_citygml_with_options_and_codelists(data, options, None)
}

/// Parse a PLATEAU / CityGML document with explicit [`XmlParseOptions`] and optional [`PlateauCodelists`].
pub fn parse_plateau_citygml_with_options_and_codelists(
    data: &[u8],
    options: XmlParseOptions,
    codelists: Option<&PlateauCodelists>,
) -> Result<PlateauCityModel, GovXmlError> {
    let prepared = PreparedXml::from_bytes_with_options(data, options)?;
    let parsed = prepared.parse_with_options(data, options)?;
    Ok(extract_model_from_root(parsed.root(), codelists))
}

/// Parse a PLATEAU / CityGML document in O(1)-DOM streaming mode (one `cityObjectMember` at a time),
/// supporting real municipal tiles up to [`MAX_STREAMING_PLATEAU_BYTES`] (128 MiB) without hitting
/// whole-document DOM node limits.
pub fn parse_plateau_citygml_streaming(data: &[u8]) -> Result<PlateauCityModel, GovXmlError> {
    parse_plateau_citygml_streaming_with_codelists(data, None)
}

/// Streaming variant of [`parse_plateau_citygml_streaming`] with optional bundled [`PlateauCodelists`].
pub fn parse_plateau_citygml_streaming_with_codelists(
    data: &[u8],
    codelists: Option<&PlateauCodelists>,
) -> Result<PlateauCityModel, GovXmlError> {
    if data.is_empty() {
        return Err(GovXmlError::XmlParse("empty input".into()));
    }
    if data.len() > MAX_STREAMING_PLATEAU_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "PLATEAU CityGML exceeds streaming limit ({MAX_STREAMING_PLATEAU_BYTES} bytes)"
        )));
    }
    // Enforce XXE / DOCTYPE rejection on header before streaming.
    let head_check = sniff_head(data, 65_536);
    if head_check.contains("<!DOCTYPE") || head_check.contains("<!ENTITY") {
        return Err(GovXmlError::XmlParse(
            "DOCTYPE / ENTITY declarations are rejected in PLATEAU CityGML".into(),
        ));
    }

    let xml_str = decode_xml_bytes(data);
    let root_open = find_city_model_open_tag(&xml_str).ok_or_else(|| {
        GovXmlError::XmlParse("missing <CityModel> root element in PLATEAU CityGML".into())
    })?;
    let root_tag_str = &xml_str[root_open.0..root_open.1];

    // Parse header (everything before the first cityObjectMember) for version, i-UR, name, Envelope.
    let first_member = find_next_member_open(&xml_str, root_open.1);
    let header_end = first_member.map(|(s, _)| s).unwrap_or(xml_str.len());
    let header_body = &xml_str[root_open.1..header_end.min(root_open.1 + 131_072)];
    let close_tag = format!("</{}>", extract_tag_qname(root_tag_str));
    let header_doc_str = format!("{root_tag_str}{header_body}{close_tag}");

    let (version, iur_modules, model_name, srs_name, envelope_raw, env_dim) =
        if let Ok(doc) = roxmltree::Document::parse(&header_doc_str) {
            let root = doc.root_element();
            let v = detect_citygml_version(root).to_owned();
            let iur = detect_iur_modules(root);
            let name = direct_child_text(root, "name")
                .or_else(|| direct_child_text(root, "description"))
                .map(|s| truncate_chars(&s, 120));
            let (srs, env, dim) = extract_envelope_info(root);
            (v, iur, name, srs, env, dim)
        } else {
            let stub_str = format!("{root_tag_str}{close_tag}");
            let doc = roxmltree::Document::parse(&stub_str)
                .map_err(|e| GovXmlError::XmlParse(format!("invalid CityModel root: {e}")))?;
            let root = doc.root_element();
            (
                detect_citygml_version(root).to_owned(),
                detect_iur_modules(root),
                None,
                None,
                None,
                Some(3),
            )
        };

    let mut object_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut lod_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut buildings: Vec<PlateauBuilding> = Vec::new();
    let mut features: Vec<PlateauCityFeature> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let mut truncated = false;

    let mut cursor = first_member.map(|(s, _)| s).unwrap_or(xml_str.len());
    let member_opts = XmlParseOptions::new(MAX_MEMBER_XML_BYTES, MAX_MEMBER_XML_NODES);
    let mut skipped_oversize_members = 0usize;

    while let Some((open_start, qname)) = find_next_member_open(&xml_str, cursor) {
        let Some(end_pos) = find_matching_close_tag(&xml_str, open_start, qname) else {
            break;
        };
        cursor = end_pos;
        let member_slice = &xml_str[open_start..end_pos];
        if member_slice.len() > MAX_MEMBER_XML_BYTES {
            skipped_oversize_members += 1;
            continue;
        }
        let wrapped = format!("{root_tag_str}{member_slice}{close_tag}");
        let Ok(doc) = crate::xml_util::parse_xml_with_options(&wrapped, member_opts) else {
            continue;
        };
        let root = doc.root_element();
        for member in root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "cityObjectMember")
        {
            for obj in member.children().filter(Node::is_element) {
                ingest_city_object(
                    obj,
                    env_dim,
                    codelists,
                    &mut object_counts,
                    &mut lod_counts,
                    &mut buildings,
                    &mut features,
                    MAX_STREAMING_BUILDINGS,
                    MAX_STREAMING_FEATURES,
                    &mut truncated,
                );
            }
        }
    }

    if skipped_oversize_members > 0 {
        diagnostics.push(format!(
            "単一オブジェクトの上限を超過した {skipped_oversize_members} 件の cityObjectMember をスキップしました。"
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "オブジェクト数が多いため詳細保持を最大 {MAX_STREAMING_BUILDINGS} 棟までに制限しました（総数カウントは全件集計済み）。"
        ));
    }

    let total_objects: usize = object_counts.values().sum();
    let (lower_corner_raw, upper_corner_raw) = match &envelope_raw {
        Some((lc, uc)) => (Some(lc.clone()), Some(uc.clone())),
        None => (None, None),
    };
    let envelope = parse_envelope_2d(envelope_raw.as_ref());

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
        total_objects,
        truncated,
        diagnostics,
        buildings,
        features,
    })
}

/// Render an isometric pseudo-3D SVG view of extruded buildings in a [`PlateauCityModel`]
/// using default camera angles, true terrain Z elevations, and LOD2 surfaces when present.
pub fn render_isometric_svg(model: &PlateauCityModel) -> Option<String> {
    render_isometric_svg_with_options(model, &Plateau3dOptions::default())
}

// ---------------------------------------------------------------------------
// Core DOM extraction
// ---------------------------------------------------------------------------

fn extract_model_from_root(
    root: Node<'_, '_>,
    codelists: Option<&PlateauCodelists>,
) -> PlateauCityModel {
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
    let mut truncated = false;

    for member in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "cityObjectMember")
    {
        for obj in member.children().filter(Node::is_element) {
            ingest_city_object(
                obj,
                env_dim,
                codelists,
                &mut object_counts,
                &mut lod_counts,
                &mut buildings,
                &mut features,
                usize::MAX,
                usize::MAX,
                &mut truncated,
            );
        }
    }

    let total_objects: usize = object_counts.values().sum();
    let (lower_corner_raw, upper_corner_raw) = match &envelope_raw {
        Some((lc, uc)) => (Some(lc.clone()), Some(uc.clone())),
        None => (None, None),
    };
    let envelope = parse_envelope_2d(envelope_raw.as_ref());

    PlateauCityModel {
        version,
        model_name,
        srs_name,
        iur_modules,
        envelope,
        lower_corner_raw,
        upper_corner_raw,
        lod_counts,
        object_counts,
        total_objects,
        truncated,
        diagnostics: Vec::new(),
        buildings,
        features,
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_city_object(
    obj: Node<'_, '_>,
    env_dim: Option<usize>,
    codelists: Option<&PlateauCodelists>,
    object_counts: &mut BTreeMap<String, usize>,
    lod_counts: &mut BTreeMap<String, usize>,
    buildings: &mut Vec<PlateauBuilding>,
    features: &mut Vec<PlateauCityFeature>,
    max_buildings: usize,
    max_features: usize,
    truncated: &mut bool,
) {
    let local = obj.tag_name().name();
    *object_counts.entry(local.to_owned()).or_insert(0) += 1;

    if local == "Building" {
        let lods = detect_building_lods(obj);
        for lod in &lods {
            *lod_counts.entry(lod.clone()).or_insert(0) += 1;
        }
        if buildings.len() < max_buildings {
            buildings.push(extract_building(obj, env_dim, codelists, lods));
        } else {
            *truncated = true;
        }

        // Also extract nested BuildingPart elements inside consistsOfBuildingPart.
        for part in obj
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "BuildingPart")
        {
            *object_counts.entry("BuildingPart".to_owned()).or_insert(0) += 1;
            if features.len() < max_features {
                features.push(extract_city_feature(part, "BuildingPart", env_dim));
            } else {
                *truncated = true;
            }
        }
    } else {
        let feat = extract_city_feature(obj, local, env_dim);
        for lod in &feat.lods {
            *lod_counts.entry(lod.clone()).or_insert(0) += 1;
        }
        if features.len() < max_features {
            features.push(feat);
        } else {
            *truncated = true;
        }
    }
}

fn extract_building(
    obj: Node<'_, '_>,
    env_dim: Option<usize>,
    codelists: Option<&PlateauCodelists>,
    lods: Vec<String>,
) -> PlateauBuilding {
    let id = gml_id(obj).unwrap_or("-").to_owned();
    let name = direct_child_text(obj, "name");

    let (usage_code, usage_cs) = direct_child_text_and_codespace(obj, "usage");
    let usage_label = usage_code
        .as_deref()
        .map(|code| decode_usage_code_with(code, usage_cs.as_deref(), codelists));

    let storeys_above_ground = direct_child_text(obj, "storeysAboveGround")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v < 9999)
        .or_else(|| count_citygml3_storeys(obj));
    let storeys_below_ground = direct_child_text(obj, "storeysBelowGround")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v < 9999);

    let raw_measured_height = direct_child_text(obj, "measuredHeight")
        .or_else(|| extract_citygml3_height(obj))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0 && v < 9000.0);

    let year_of_construction = direct_child_text(obj, "yearOfConstruction")
        .or_else(|| first_descendant_text(obj, "yearOfConstruction"))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&y| (1600..=2200).contains(&y));

    let structure_type = first_descendant_text_and_codespace(obj, "buildingStructureType")
        .map(|(code, cs)| decode_structure_type(&code, cs.as_deref(), codelists));
    let fireproof_structure_type =
        first_descendant_text_and_codespace(obj, "fireproofStructureType")
            .map(|(code, cs)| decode_fireproof_type(&code, cs.as_deref(), codelists));
    let lod_type = first_descendant_text_and_codespace(obj, "lodType")
        .map(|(code, cs)| decode_lod_type(&code, cs.as_deref(), codelists));

    let roof_edge_area_m2 = first_descendant_text(obj, "buildingRoofEdgeArea")
        .or_else(|| first_descendant_text(obj, "totalFloorArea"))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&v| v.is_finite() && v > 0.0);

    let address = extract_building_address(obj);
    let (flood_risks, landslide_risk) = extract_structured_disaster_risks(obj, codelists);

    let (footprint, footprint_interiors) =
        extract_building_footprint_with_holes(obj, env_dim).unwrap_or_default();

    let surfaces_3d = extract_building_surfaces_3d(obj, env_dim);
    let (base_elevation_m, roof_elevation_m) = extract_building_z_range(obj, env_dim, &surfaces_3d);

    let measured_height_m =
        raw_measured_height.or_else(|| match (base_elevation_m, roof_elevation_m) {
            (Some(bz), Some(rz)) if rz > bz + 0.5 => Some(((rz - bz) * 10.0).round() / 10.0),
            _ => None,
        });

    PlateauBuilding {
        id,
        name,
        usage_code,
        usage_label,
        storeys_above_ground,
        storeys_below_ground,
        measured_height_m,
        base_elevation_m,
        roof_elevation_m,
        year_of_construction,
        structure_type,
        fireproof_structure_type,
        roof_edge_area_m2,
        address,
        lod_type,
        landslide_risk,
        lods,
        flood_risks,
        footprint,
        footprint_interiors,
        surfaces_3d,
    }
}

fn extract_citygml3_height(building: Node<'_, '_>) -> Option<String> {
    for h in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Height")
    {
        if let Some(val) = direct_child_text(h, "value") {
            return Some(val);
        }
    }
    None
}

fn count_citygml3_storeys(building: Node<'_, '_>) -> Option<u32> {
    let count = building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Storey")
        .count();
    (count > 0).then_some(count as u32)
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
        .filter(|&v| v.is_finite() && v > 0.0 && v < 9000.0);
    let lods = detect_building_lods(obj);
    let footprint = if kind == "BuildingPart" {
        extract_building_footprint_with_holes(obj, env_dim)
            .map(|(ext, _)| ext)
            .or_else(|| extract_first_pos_list_2d(obj, env_dim))
            .unwrap_or_default()
    } else {
        extract_first_pos_list_2d(obj, env_dim).unwrap_or_default()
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

// ---------------------------------------------------------------------------
// 3D Geometry, Z-Elevation, LOD2/LOD3 Surfaces & Interior Holes
// ---------------------------------------------------------------------------

type Ring2d = Vec<(f64, f64)>;
type Polygon2dWithHoles = (Ring2d, Vec<Ring2d>);

fn extract_building_footprint_with_holes(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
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
            && let Some(poly) = extract_first_polygon_2d_with_holes(container, env_dim)
        {
            return Some(poly);
        }
    }
    // Fallback for lod1Solid / lod2Solid: pick the horizontal polygon with the largest 2D projected area.
    let mut best: Option<(f64, Polygon2dWithHoles)> = None;
    for poly_node in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Polygon")
        .take(64)
    {
        if let Some(poly) = parse_polygon_node_2d_with_holes(poly_node, env_dim) {
            let area = super::geo_svg::shoelace_area_2d(&poly.0);
            if area > 0.0 && best.as_ref().is_none_or(|(b, _)| area > *b) {
                best = Some((area, poly));
            }
        }
    }
    if let Some((_, poly)) = best {
        return Some(poly);
    }
    // Last-resort posList scan when Polygon wrapper is absent.
    let mut best_pl: Option<(f64, Ring2d)> = None;
    for pl in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "posList")
        .take(64)
    {
        if let Some(coords) = parse_pos_list_node_2d(pl, env_dim) {
            let area = super::geo_svg::shoelace_area_2d(&coords);
            if area > 0.0 && best_pl.as_ref().is_none_or(|(b, _)| area > *b) {
                best_pl = Some((area, coords));
            }
        }
    }
    best_pl.map(|(_, ext)| (ext, Vec::new()))
}

fn extract_first_polygon_2d_with_holes(
    scope: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
    if let Some(poly_node) = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Polygon")
        && let Some(res) = parse_polygon_node_2d_with_holes(poly_node, env_dim)
    {
        return Some(res);
    }
    extract_first_pos_list_2d(scope, env_dim).map(|ext| (ext, Vec::new()))
}

fn parse_polygon_node_2d_with_holes(
    poly: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Polygon2dWithHoles> {
    let ext_node = poly
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "exterior")?;
    let exterior = extract_first_pos_list_2d(ext_node, env_dim)?;
    let mut interiors = Vec::new();
    for int_node in poly
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "interior")
    {
        if let Some(hole) = extract_first_pos_list_2d(int_node, env_dim) {
            interiors.push(hole);
        }
    }
    Some((exterior, interiors))
}

fn extract_building_surfaces_3d(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Vec<PlateauSurface3D> {
    // Index local Polygon nodes by gml:id for xlink:href="#..." resolution within the building.
    let mut poly_by_id: HashMap<&str, Node<'_, '_>> = HashMap::new();
    for node in building
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Polygon")
    {
        if let Some(id) = gml_id(node) {
            poly_by_id.insert(id, node);
        }
    }

    let mut out = Vec::new();
    for bnd in building
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "boundedBy")
    {
        for surf in bnd.children().filter(Node::is_element) {
            let role = match surf.tag_name().name() {
                "RoofSurface" => "roof",
                "WallSurface" => "wall",
                "GroundSurface" => "ground",
                "ClosureSurface" | "OuterCeilingSurface" | "OuterFloorSurface" => "closure",
                _ => continue,
            };
            collect_surfaces_from_semantic_node(surf, role, env_dim, &poly_by_id, &mut out);
            // Also extract LOD3 openings (Window / Door) nested inside WallSurface/RoofSurface
            for opening in surf
                .descendants()
                .filter(|n| n.is_element() && matches!(n.tag_name().name(), "Window" | "Door"))
            {
                let open_role = if opening.tag_name().name() == "Window" {
                    "window"
                } else {
                    "door"
                };
                collect_surfaces_from_semantic_node(
                    opening,
                    open_role,
                    env_dim,
                    &poly_by_id,
                    &mut out,
                );
            }
            if out.len() >= MAX_SURFACES_PER_BUILDING {
                return out;
            }
        }
    }
    out
}

fn collect_surfaces_from_semantic_node(
    scope: Node<'_, '_>,
    role: &str,
    env_dim: Option<usize>,
    poly_by_id: &HashMap<&str, Node<'_, '_>>,
    out: &mut Vec<PlateauSurface3D>,
) {
    for node in scope.descendants().filter(Node::is_element) {
        if out.len() >= MAX_SURFACES_PER_BUILDING {
            break;
        }
        let name = node.tag_name().name();
        if name == "Polygon" {
            if let Some(surface) = parse_polygon_node_3d(node, role, env_dim) {
                out.push(surface);
            }
        } else if name == "surfaceMember"
            && !node.children().any(|n| n.is_element())
            && let Some(href) = node
                .attributes()
                .find(|a| a.name() == "href")
                .map(|a| a.value().trim())
            && let Some(target_id) = href.strip_prefix('#')
            && let Some(&target_poly) = poly_by_id.get(target_id)
            && let Some(surface) = parse_polygon_node_3d(target_poly, role, env_dim)
        {
            out.push(surface);
        }
    }
}

fn parse_polygon_node_3d(
    poly: Node<'_, '_>,
    role: &str,
    env_dim: Option<usize>,
) -> Option<PlateauSurface3D> {
    let ext_node = poly
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "exterior")?;
    let pl = ext_node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")?;
    let exterior = parse_pos_list_node_3d(pl, env_dim)?;
    let mut interiors = Vec::new();
    for int_node in poly
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "interior")
    {
        if let Some(ipl) = int_node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "posList")
            && let Some(hole) = parse_pos_list_node_3d(ipl, env_dim)
        {
            interiors.push(hole);
        }
    }
    Some(PlateauSurface3D {
        role: role.to_owned(),
        exterior,
        interiors,
    })
}

/// Extract actual ground (`min_z`) and roof (`max_z`) elevations in meters from 3D solid
/// or boundary surfaces (preferring LOD2/LOD1 solids over LOD0 footprint which often stores z=0).
fn extract_building_z_range(
    building: Node<'_, '_>,
    env_dim: Option<usize>,
    surfaces_3d: &[PlateauSurface3D],
) -> (Option<f64>, Option<f64>) {
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;

    let update = |min_z: &mut f64, max_z: &mut f64, z: f64| {
        if z.is_finite() && z > -500.0 && z < 10_000.0 {
            *min_z = min_z.min(z);
            *max_z = max_z.max(z);
        }
    };

    for s in surfaces_3d {
        for &(_, _, z) in &s.exterior {
            update(&mut min_z, &mut max_z, z);
        }
    }

    if !min_z.is_finite() {
        // Inspect lod2Solid / lod1Solid / lod3Solid posLists for actual ground & roof Z
        for container_name in ["lod2Solid", "lod1Solid", "lod3Solid", "lod2MultiSurface"] {
            if let Some(container) = building
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == container_name)
            {
                for pl in container
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "posList")
                    .take(128)
                {
                    if let Some(pts) = parse_pos_list_node_3d(pl, env_dim) {
                        for (_, _, z) in pts {
                            update(&mut min_z, &mut max_z, z);
                        }
                    }
                }
                if min_z.is_finite() {
                    break;
                }
            }
        }
    }

    if min_z.is_finite() && max_z.is_finite() && (max_z > 0.0 || min_z != 0.0) {
        (
            Some((min_z * 100.0).round() / 100.0),
            Some((max_z * 100.0).round() / 100.0),
        )
    } else {
        (None, None)
    }
}

fn extract_first_pos_list_2d(
    scope: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64)>> {
    let pl = scope
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "posList")?;
    parse_pos_list_node_2d(pl, env_dim)
}

fn parse_pos_list_node_2d(pl: Node<'_, '_>, env_dim: Option<usize>) -> Option<Vec<(f64, f64)>> {
    let (nums, stride) = parse_pos_list_raw(pl, env_dim)?;
    let mut coords = Vec::with_capacity(nums.len() / stride);
    let mut i = 0;
    while i + 1 < nums.len() && coords.len() < MAX_VERTICES_PER_POLY {
        coords.push((nums[i], nums[i + 1]));
        i += stride;
    }
    (coords.len() >= 3).then_some(coords)
}

fn parse_pos_list_node_3d(
    pl: Node<'_, '_>,
    env_dim: Option<usize>,
) -> Option<Vec<(f64, f64, f64)>> {
    let (nums, stride) = parse_pos_list_raw(pl, env_dim)?;
    if stride < 3 {
        return None;
    }
    let mut coords = Vec::with_capacity(nums.len() / 3);
    let mut i = 0;
    while i + 2 < nums.len() && coords.len() < MAX_VERTICES_PER_POLY {
        coords.push((nums[i], nums[i + 1], nums[i + 2]));
        i += 3;
    }
    (coords.len() >= 3).then_some(coords)
}

fn parse_pos_list_raw(pl: Node<'_, '_>, env_dim: Option<usize>) -> Option<(Vec<f64>, usize)> {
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
        .or_else(|| {
            pl.ancestors()
                .find_map(|a| a.attribute("srsDimension"))
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&d| d == 2 || d == 3)
        })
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
    Some((nums, stride))
}

fn looks_like_triplets(nums: &[f64]) -> bool {
    let (a, b) = (nums[0], nums[1]);
    let (a2, b2) = (nums[3], nums[4]);
    (20.0..=46.5).contains(&a)
        && (122.0..=154.5).contains(&b)
        && (20.0..=46.5).contains(&a2)
        && (122.0..=154.5).contains(&b2)
}

// ---------------------------------------------------------------------------
// Disaster risks, metadata, SRS hints, and codelist decoders
// ---------------------------------------------------------------------------

fn extract_structured_disaster_risks(
    building: Node<'_, '_>,
    codelists: Option<&PlateauCodelists>,
) -> (Vec<PlateauFloodRisk>, Option<String>) {
    let mut out = Vec::new();
    let mut landslide_risk: Option<String> = None;

    for desc in building.descendants().filter(Node::is_element) {
        let name = desc.tag_name().name();
        let kind = match name {
            "BuildingRiverFloodingRiskAttribute" | "RiverFloodingRiskAttribute" => "river_flood",
            "BuildingTsunamiRiskAttribute" | "TsunamiRiskAttribute" => "tsunami",
            "BuildingHighTideRiskAttribute" | "HighTideRiskAttribute" => "high_tide",
            "BuildingInlandFloodingRiskAttribute" | "InlandFloodingRiskAttribute" => "inland_flood",
            "BuildingLandSlideRiskAttribute" | "LandSlideRiskAttribute" => {
                let area = first_descendant_text_and_codespace(desc, "areaType")
                    .map(|(c, cs)| decode_landslide_area_type(&c, cs.as_deref(), codelists));
                let ldesc =
                    first_descendant_text_and_codespace(desc, "description").map(|(c, cs)| {
                        codelists
                            .and_then(|cl| {
                                cl.resolve(cs.as_deref(), "LandSlideRiskAttribute_description", &c)
                            })
                            .map(str::to_owned)
                            .unwrap_or(c)
                    });
                let label = match (area, ldesc) {
                    (Some(a), Some(d)) => format!("{a} ({d})"),
                    (Some(a), None) => a,
                    (None, Some(d)) => format!("土砂災害 ({d})"),
                    (None, None) => "土砂災害警戒区域".into(),
                };
                if landslide_risk.is_none() {
                    landslide_risk = Some(label.clone());
                }
                out.push(PlateauFloodRisk {
                    kind: "landslide".into(),
                    description: Some(label),
                    rank: None,
                    depth_m: None,
                });
                continue;
            }
            "buildingDisasterRiskAttribute" | "bldgDisasterRiskAttribute"
                if !desc.children().any(|c| {
                    c.is_element()
                        && matches!(
                            c.tag_name().name(),
                            "BuildingRiverFloodingRiskAttribute"
                                | "RiverFloodingRiskAttribute"
                                | "BuildingTsunamiRiskAttribute"
                                | "TsunamiRiskAttribute"
                                | "BuildingHighTideRiskAttribute"
                                | "HighTideRiskAttribute"
                                | "BuildingInlandFloodingRiskAttribute"
                                | "InlandFloodingRiskAttribute"
                                | "BuildingLandSlideRiskAttribute"
                                | "LandSlideRiskAttribute"
                        )
                }) =>
            {
                "disaster_risk"
            }
            _ => continue,
        };

        let description =
            first_descendant_text_and_codespace(desc, "description").map(|(c, cs)| {
                codelists
                    .and_then(|cl| {
                        cl.resolve(cs.as_deref(), "RiverFloodingRiskAttribute_description", &c)
                    })
                    .map(str::to_owned)
                    .unwrap_or(c)
            });
        let rank = first_descendant_text_and_codespace(desc, "rank")
            .map(|(c, cs)| decode_flood_rank(&c, cs.as_deref(), codelists));
        let depth_m = first_descendant_text(desc, "depth")
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|&v| v.is_finite() && (0.0..1000.0).contains(&v));

        if description.is_some() || rank.is_some() || depth_m.is_some() {
            out.push(PlateauFloodRisk {
                kind: kind.to_owned(),
                description,
                rank,
                depth_m,
            });
        }
    }
    (out, landslide_risk)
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

fn parse_envelope_2d(raw: Option<&(String, String)>) -> Option<((f64, f64), (f64, f64))> {
    let (lc, uc) = raw?;
    let mut l = lc
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let mut u = uc
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    Some(((l.next()?, l.next()?), (u.next()?, u.next()?)))
}

fn srs_hint(srs: &str) -> Option<String> {
    let lower = srs.to_ascii_lowercase();
    if lower.contains("6697") {
        return Some("JGD2011 経緯度+標高".into());
    }
    if lower.contains("6668") {
        return Some("JGD2011 経緯度".into());
    }
    if lower.contains("4326") {
        return Some("WGS84".into());
    }
    if lower.contains("jgd2024") {
        return Some("JGD2024".into());
    }
    // Detect Japanese Plane Rectangular Coordinate Systems:
    // JGD2011 CS I..XIX = EPSG:6669..6687; JGD2000 CS I..XIX = EPSG:2443..2461
    if let Some(epsg) = extract_epsg_code(&lower) {
        if (6669..=6687).contains(&epsg) {
            let zone = epsg - 6668;
            return Some(format!("JGD2011 平面直角座標系 第{zone}系"));
        }
        if (2443..=2461).contains(&epsg) {
            let zone = epsg - 2442;
            return Some(format!("JGD2000 平面直角座標系 第{zone}系"));
        }
    }
    None
}

fn extract_epsg_code(lower_srs: &str) -> Option<u32> {
    let tail = lower_srs.rsplit(['/', ':']).next()?;
    tail.parse::<u32>().ok()
}

fn decode_usage_code_with(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| cl.resolve(code_space, "Building_usage", trimmed)) {
        return format!("{desc} ({trimmed})");
    }
    decode_usage_code(trimmed)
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
        "453" => "防衛施設 (453)".into(),
        "454" => "その他 (454)".into(),
        "461" => "不明 (461)".into(),
        other => other.to_owned(),
    }
}

fn decode_structure_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| {
        cl.resolve(
            code_space,
            "BuildingDetailAttribute_buildingStructureType",
            trimmed,
        )
    }) {
        return desc.to_owned();
    }
    match trimmed {
        "601" => "木造・土蔵造".into(),
        "602" => "鉄骨鉄筋コンクリート造".into(),
        "603" => "鉄筋コンクリート造".into(),
        "604" => "鉄骨造".into(),
        "605" => "軽量鉄骨造".into(),
        "606" => "レンガ造・コンクリートブロック造・石造".into(),
        "610" => "非木造".into(),
        "611" => "不明".into(),
        other => other.to_owned(),
    }
}

fn decode_fireproof_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| {
        cl.resolve(
            code_space,
            "BuildingDetailAttribute_fireproofStructureType",
            trimmed,
        )
    }) {
        return desc.to_owned();
    }
    match trimmed {
        "1001" => "耐火".into(),
        "1002" => "準耐火造".into(),
        "1003" => "その他".into(),
        "1011" => "不明".into(),
        other => other.to_owned(),
    }
}

fn decode_flood_rank(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) =
        codelists.and_then(|cl| cl.resolve(code_space, "RiverFloodingRiskAttribute_rank", trimmed))
    {
        return desc.to_owned();
    }
    match trimmed {
        "1" => "0.5m未満".into(),
        "2" => "0.5m以上3m未満".into(),
        "3" => "3m以上5m未満".into(),
        "4" => "5m以上10m未満".into(),
        "5" => "10m以上20m未満".into(),
        "6" => "20m以上".into(),
        other => other.to_owned(),
    }
}

fn decode_landslide_area_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) =
        codelists.and_then(|cl| cl.resolve(code_space, "LandSlideRiskAttribute_areaType", trimmed))
    {
        return desc.to_owned();
    }
    match trimmed {
        "1" => "土砂災害警戒区域（指定済）".into(),
        "2" => "土砂災害特別警戒区域（指定済）".into(),
        "3" => "土砂災害警戒区域（指定前）".into(),
        "4" => "土砂災害特別警戒区域（指定前）".into(),
        other => format!("土砂災害 ({other})"),
    }
}

fn decode_lod_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| cl.resolve(code_space, "Building_lodType", trimmed))
    {
        return desc.to_owned();
    }
    if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("LOD{trimmed}")
    } else {
        trimmed.to_owned()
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

fn direct_child_text_and_codespace(
    node: Node<'_, '_>,
    name: &str,
) -> (Option<String>, Option<String>) {
    let Some(el) = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
    else {
        return (None, None);
    };
    let text = el
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let cs = el
        .attribute("codeSpace")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (text, cs)
}

fn first_descendant_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn first_descendant_text_and_codespace(
    node: Node<'_, '_>,
    name: &str,
) -> Option<(String, Option<String>)> {
    let el = node
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name)?;
    let text = el
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let cs = el
        .attribute("codeSpace")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some((text, cs))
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

// ---------------------------------------------------------------------------
// Zero-dependency XML chunk scanner for O(1)-DOM streaming
// ---------------------------------------------------------------------------

fn find_city_model_open_tag(xml: &str) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                i = xml[i + 4..].find("-->").map(|o| i + 4 + o + 3)?;
                continue;
            }
            if bytes[i..].starts_with(b"<?") {
                i = xml[i + 2..].find("?>").map(|o| i + 2 + o + 2)?;
                continue;
            }
            if bytes.get(i + 1).is_some_and(|&b| b == b'/' || b == b'!') {
                i += 1;
                continue;
            }
            let end = find_tag_end(xml, i)?;
            let qname = extract_tag_qname(&xml[i..end]);
            let local = qname.rsplit(':').next().unwrap_or(qname);
            if local == "CityModel" {
                return Some((i, end));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut i = start + 1;
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn extract_tag_qname(open_tag: &str) -> &str {
    let s = open_tag.strip_prefix('<').unwrap_or(open_tag);
    let end = s
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(s.len());
    &s[..end]
}

fn find_next_member_open(xml: &str, from: usize) -> Option<(usize, &str)> {
    let needle = "cityObjectMember";
    let mut pos = from;
    while let Some(rel) = xml[pos..].find(needle) {
        let hit = pos + rel;
        // Walk backwards to '<' (allowing optional prefix like "core:")
        let mut lt = hit;
        while lt > from {
            let b = xml.as_bytes()[lt - 1];
            if b == b'<' {
                lt -= 1;
                break;
            }
            if !(b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.')) {
                break;
            }
            lt -= 1;
        }
        let after_idx = hit + needle.len();
        let after_ok = xml
            .as_bytes()
            .get(after_idx)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/');
        if xml.as_bytes().get(lt) == Some(&b'<')
            && xml.as_bytes().get(lt + 1) != Some(&b'/')
            && after_ok
        {
            let qname = &xml[lt + 1..after_idx];
            return Some((lt, qname));
        }
        pos = after_idx;
    }
    None
}

fn find_matching_close_tag(xml: &str, open_start: usize, qname: &str) -> Option<usize> {
    let first_end = find_tag_end(xml, open_start)?;
    if xml.as_bytes().get(first_end.saturating_sub(2)) == Some(&b'/') {
        return Some(first_end);
    }
    let open_pat = format!("<{qname}");
    let close_pat = format!("</{qname}");
    let mut depth = 1usize;
    let mut pos = first_end;
    while pos < xml.len() {
        let next_lt = xml[pos..].find('<')? + pos;
        if xml[next_lt..].starts_with("<!--") {
            pos = xml[next_lt + 4..]
                .find("-->")
                .map(|o| next_lt + 4 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with("<![CDATA[") {
            pos = xml[next_lt + 9..]
                .find("]]>")
                .map(|o| next_lt + 9 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with(&close_pat) {
            let after = next_lt + close_pat.len();
            if xml
                .as_bytes()
                .get(after)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>')
            {
                let end = find_tag_end(xml, next_lt)?;
                depth -= 1;
                if depth == 0 {
                    return Some(end);
                }
                pos = end;
                continue;
            }
        } else if xml[next_lt..].starts_with(&open_pat) {
            let after = next_lt + open_pat.len();
            if xml
                .as_bytes()
                .get(after)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
            {
                let end = find_tag_end(xml, next_lt)?;
                if xml.as_bytes().get(end.saturating_sub(2)) != Some(&b'/') {
                    depth += 1;
                }
                pos = end;
                continue;
            }
        }
        pos = next_lt + 1;
    }
    None
}
