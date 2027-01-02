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
    ir::{DocKind, FieldEntry, GovDocument, KeyValue, TableSection},
    xml_util::{
        DEFAULT_MAX_FIELDS, DoctypePolicy, ParsedXml, PreparedXml, XmlParseOptions,
        decode_xml_bytes, escape_xml, looks_like_xml, parse_xml_with_options, sniff_head,
        truncate_chars,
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

pub mod codelists;
pub mod export;
mod extract;
mod streaming;
mod svg;

use extract::*;
use svg::*;

pub use codelists::{PlateauCodelists, is_plateau_codelist_xml};
use codelists::{
    city_object_label, decode_fireproof_type, decode_flood_rank, decode_landslide_area_type,
    decode_lod_type, decode_structure_type, decode_usage_code_with, srs_hint,
};
pub use export::{
    Plateau3dOptions, Plateau3dScene, Plateau3dSceneBuilding, Plateau3dSceneFace, PlateauColorMode,
    build_plateau_3d_scene, export_plateau_geojson, export_plateau_glb, export_plateau_obj,
    render_isometric_svg_with_options,
};
use streaming::{
    extract_tag_qname, find_city_model_open_tag, find_matching_close_tag, find_next_member_open,
};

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
#[non_exhaustive]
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
#[non_exhaustive]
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
    // Reject UTF-7 / UTF-32 encodings and enforce XXE / DOCTYPE rejection before streaming.
    if crate::xml_util::has_utf7_prefix(data)
        || data.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
        || data.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(GovXmlError::XmlParse(
            "unsupported or unsafe encoding (UTF-7/UTF-32) rejected in PLATEAU CityGML".into(),
        ));
    }
    let head_check = sniff_head(data, 65_536);
    if head_check.contains("<!DOCTYPE") || head_check.contains("<!ENTITY") {
        return Err(GovXmlError::XmlParse(
            "DOCTYPE / ENTITY declarations are rejected in PLATEAU CityGML".into(),
        ));
    }

    const MAX_ROOT_OPEN_TAG_BYTES: usize = 64 * 1024;
    const MAX_STREAMING_MEMBERS: usize = 100_000;
    const MAX_CUMULATIVE_MEMBER_BYTES: usize = 256 * 1024 * 1024;

    let xml_str = decode_xml_bytes(data);
    let root_open = find_city_model_open_tag(&xml_str).ok_or_else(|| {
        GovXmlError::XmlParse("missing <CityModel> root element in PLATEAU CityGML".into())
    })?;
    let root_tag_str = &xml_str[root_open.0..root_open.1];
    if root_tag_str.len() > MAX_ROOT_OPEN_TAG_BYTES {
        return Err(GovXmlError::SizeLimit(format!(
            "PLATEAU CityModel opening tag exceeds {MAX_ROOT_OPEN_TAG_BYTES} bytes"
        )));
    }

    // Parse header (everything before the first cityObjectMember) for version, i-UR, name, Envelope.
    let first_member = find_next_member_open(&xml_str, root_open.1);
    let header_end = first_member.map(|(s, _)| s).unwrap_or(xml_str.len());
    let mut header_slice_end = header_end.min(root_open.1.saturating_add(131_072));
    while header_slice_end > root_open.1 && !xml_str.is_char_boundary(header_slice_end) {
        header_slice_end -= 1;
    }
    let header_body = &xml_str[root_open.1..header_slice_end];
    let close_tag = format!("</{}>", extract_tag_qname(root_tag_str));
    let header_doc_str = format!("{root_tag_str}{header_body}{close_tag}");
    let header_opts = XmlParseOptions::default()
        .with_max_bytes(MAX_MEMBER_XML_BYTES)
        .with_doctype_policy(DoctypePolicy::RejectAll);

    let (version, iur_modules, model_name, srs_name, envelope_raw, env_dim) =
        if let Ok(doc) = parse_xml_with_options(&header_doc_str, header_opts) {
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
            let doc = parse_xml_with_options(&stub_str, header_opts)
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
    let member_opts = XmlParseOptions::new(MAX_MEMBER_XML_BYTES, MAX_MEMBER_XML_NODES)
        .with_doctype_policy(DoctypePolicy::RejectAll);
    let mut skipped_oversize_members = 0usize;
    let mut parsed_members = 0usize;
    let mut cumulative_parsed_bytes = 0usize;

    while let Some((open_start, qname)) = find_next_member_open(&xml_str, cursor) {
        let Some(end_pos) = find_matching_close_tag(&xml_str, open_start, qname) else {
            break;
        };
        cursor = end_pos;
        parsed_members += 1;
        if parsed_members > MAX_STREAMING_MEMBERS {
            truncated = true;
            break;
        }
        let member_slice = &xml_str[open_start..end_pos];
        let wrapped_len = root_tag_str
            .len()
            .saturating_add(member_slice.len())
            .saturating_add(close_tag.len());
        if wrapped_len > MAX_MEMBER_XML_BYTES {
            skipped_oversize_members += 1;
            continue;
        }
        cumulative_parsed_bytes = cumulative_parsed_bytes.saturating_add(wrapped_len);
        if cumulative_parsed_bytes > MAX_CUMULATIVE_MEMBER_BYTES {
            truncated = true;
            break;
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
