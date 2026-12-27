// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared local-metric 3D scene IR and zero-dependency Wavefront OBJ / Binary glTF 2.0 (GLB)
//! exporters spanning PLATEAU CityGML, LandXML / J-LandXML, and GSI Fundamental Geospatial Data DEM.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::{
    error::GovXmlError,
    formats::landxml::{LandXmlModel, is_landxml_xml, parse_landxml},
};

#[cfg(feature = "jp-gov")]
use crate::formats::{
    gsi_dem::{DemGrid, DemPointKind, parse_dem_tile},
    gsi_gml::is_gsi_gml_xml,
    plateau::{
        Plateau3dScene, PlateauColorMode, build_plateau_3d_scene, export_plateau_glb,
        export_plateau_obj, is_plateau_citygml_xml, parse_plateau_citygml_streaming,
    },
};

#[cfg(all(feature = "jp-gov", feature = "zip"))]
use crate::formats::gsi_dem::{DemMergeOptions, merge_dem_zip};

const MAX_INTERACTIVE_TERRAIN_TRIS: usize = 4_000;
#[cfg(feature = "jp-gov")]
const MAX_INTERACTIVE_DEM_DIM: usize = 44;
#[cfg(feature = "jp-gov")]
const MAX_EXPORT_DEM_DIM: usize = 96;
const MAX_EXPORT_TERRAIN_TRIS: usize = 20_000;

/// Single flat-shaded 3D triangle in glTF / OBJ Y-up local metric coordinates
/// (`X = East`, `Y = Elevation`, `Z = -North`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct MeshTriangle {
    pub p0: [f32; 3],
    pub p1: [f32; 3],
    pub p2: [f32; 3],
    pub normal: [f32; 3],
    pub color: [f32; 3],
}

/// Color encoding mode for 3D terrain and civil design exports (LandXML, GSI DEM).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerrainColorMode {
    /// Hypsometric elevation color ramp (low green/teal -> mid amber -> high rust/snow).
    #[default]
    Elevation,
    /// Local slope angle shading (gentle green -> moderate amber -> steep crimson).
    Slope,
    /// Distinct color per named surface (LandXML) or DEM point classification (land/water/bed).
    Surface,
}

impl TerrainColorMode {
    /// Parse a color mode from a string identifier (defaults to [`Self::Elevation`]).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "slope" | "grade" => Self::Slope,
            "surface" | "kind" | "classification" | "point_kind" => Self::Surface,
            _ => Self::Elevation,
        }
    }
}

/// Single triangulated 3D terrain or civil design surface in local metric coordinates
/// `(east_x_m, north_y_m, elevation_z_m)`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Terrain3dMesh {
    /// Stable identifier for interactive selection and OBJ object naming.
    pub id: String,
    /// Display name of the surface or DEM tile group.
    pub name: String,
    /// Surface category (`"tin"`, `"dem"`, etc.).
    pub kind: String,
    /// Local metric vertices `[east_x_m, north_y_m, elevation_z_m]`.
    pub vertices: Vec<[f64; 3]>,
    /// 0-based vertex index triples into `vertices`.
    pub triangles: Vec<[usize; 3]>,
    /// Optional per-triangle semantic classification (`"land"`, `"water"`, `"bed"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triangle_kinds: Vec<String>,
    /// Minimum elevation in meters within this mesh.
    pub min_z_m: f64,
    /// Maximum elevation in meters within this mesh.
    pub max_z_m: f64,
}

/// 3D polyline overlay in local metric coordinates (e.g. LandXML horizontal+vertical road centerline).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Terrain3dPolyline {
    /// Stable identifier.
    pub id: String,
    /// Display label (e.g. alignment name).
    pub name: String,
    /// Semantic role (`"alignment"`, `"profile"`, etc.).
    pub kind: String,
    /// Optional declared length in meters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length_m: Option<f64>,
    /// Local metric 3D coordinates `[east_x_m, north_y_m, elevation_z_m]`.
    pub points: Vec<[f64; 3]>,
}

/// Compact local-metric 3D scene payload for LandXML TIN/alignments and GSI DEM grids.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Terrain3dScene {
    /// Schema/format version (`"1"`).
    pub version: String,
    /// Source document format (`"landxml"` or `"gsi-dem"`).
    pub source_kind: String,
    /// Optional human-readable model title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional coordinate reference system / datum label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srs_name: Option<String>,
    /// Horizontal East-West bounding span in meters.
    pub span_x_m: f64,
    /// Horizontal North-South bounding span in meters.
    pub span_y_m: f64,
    /// Minimum elevation across the scene in meters.
    pub min_z_m: f64,
    /// Maximum elevation across the scene in meters.
    pub max_z_m: f64,
    /// Suggested initial vertical exaggeration multiplier for interactive viewing.
    pub suggested_z_scale: f64,
    /// Total vertices included across all meshes.
    pub total_vertices: usize,
    /// Total triangles included across all meshes.
    pub total_triangles: usize,
    /// `true` when source geometry was downsampled or truncated to stay interactive.
    pub truncated: bool,
    /// Triangulated 3D surfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meshes: Vec<Terrain3dMesh>,
    /// Optional 3D polylines (e.g. road centerlines draped onto vertical profiles).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub polylines: Vec<Terrain3dPolyline>,
}

/// Unified tagged 3D scene representation returned by [`build_3d_scene_from_bytes`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "scene_kind", rename_all = "snake_case")]
pub enum Scene3d {
    /// PLATEAU / CityGML 3D building scene.
    #[cfg(feature = "jp-gov")]
    Plateau(Plateau3dScene),
    /// Terrain or civil design 3D mesh scene (LandXML / J-LandXML or GSI DEM).
    Terrain(Terrain3dScene),
}

// ---------------------------------------------------------------------------
// Shared OBJ & Binary glTF 2.0 (GLB) serializers
// ---------------------------------------------------------------------------

pub(crate) fn encode_obj(
    header_lines: &[String],
    groups: &[(&str, &[MeshTriangle])],
) -> Option<String> {
    let mut obj = String::new();
    for line in header_lines {
        let clean = line.replace(['\r', '\n'], " ");
        let _ = writeln!(obj, "# {clean}");
    }

    let mut v_idx: usize = 1;
    let mut total_tris: usize = 0;

    for (group_name, tris) in groups {
        if tris.is_empty() {
            continue;
        }
        let safe_name = sanitize_obj_name(group_name);
        let _ = writeln!(obj, "o {safe_name}");
        for t in *tris {
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p0[0], t.p0[1], t.p0[2]);
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p1[0], t.p1[1], t.p1[2]);
            let _ = writeln!(obj, "v {:.3} {:.3} {:.3}", t.p2[0], t.p2[1], t.p2[2]);
            let _ = writeln!(obj, "f {} {} {}", v_idx, v_idx + 1, v_idx + 2);
            v_idx += 3;
            total_tris += 1;
        }
    }

    (total_tris > 0).then_some(obj)
}

pub(crate) fn encode_glb(
    scene_name: &str,
    node_name: &str,
    mesh_name: &str,
    material_name: &str,
    generator: &str,
    tris: &[MeshTriangle],
) -> Option<Vec<u8>> {
    if tris.is_empty() {
        return None;
    }

    let vert_count = tris.len() * 3;
    let mut pos_bytes = Vec::with_capacity(vert_count * 12);
    let mut norm_bytes = Vec::with_capacity(vert_count * 12);
    let mut col_bytes = Vec::with_capacity(vert_count * 12);

    let mut min_p = [f32::INFINITY; 3];
    let mut max_p = [f32::NEG_INFINITY; 3];

    for t in tris {
        for p in [t.p0, t.p1, t.p2] {
            for axis in 0..3 {
                min_p[axis] = min_p[axis].min(p[axis]);
                max_p[axis] = max_p[axis].max(p[axis]);
                pos_bytes.extend_from_slice(&p[axis].to_le_bytes());
            }
            for &n in &t.normal {
                norm_bytes.extend_from_slice(&n.to_le_bytes());
            }
            for &c in &t.color {
                col_bytes.extend_from_slice(&c.to_le_bytes());
            }
        }
    }

    let pos_len = pos_bytes.len();
    let norm_off = pos_len;
    let norm_len = norm_bytes.len();
    let col_off = norm_off + norm_len;
    let col_len = col_bytes.len();
    let mut bin = Vec::with_capacity(pos_len + norm_len + col_len + 4);
    bin.extend_from_slice(&pos_bytes);
    bin.extend_from_slice(&norm_bytes);
    bin.extend_from_slice(&col_bytes);
    while bin.len() % 4 != 0 {
        bin.push(0x00);
    }

    let gltf_json = serde_json::json!({
        "asset": {
            "version": "2.0",
            "generator": generator
        },
        "scene": 0,
        "scenes": [{ "name": scene_name, "nodes": [0] }],
        "nodes": [{ "name": node_name, "mesh": 0 }],
        "materials": [{
            "name": material_name,
            "pbrMetallicRoughness": {
                "baseColorFactor": [1.0, 1.0, 1.0, 1.0],
                "metallicFactor": 0.05,
                "roughnessFactor": 0.85
            },
            "doubleSided": true
        }],
        "meshes": [{
            "name": mesh_name,
            "primitives": [{
                "attributes": {
                    "POSITION": 0,
                    "NORMAL": 1,
                    "COLOR_0": 2
                },
                "material": 0,
                "mode": 4
            }]
        }],
        "buffers": [{ "byteLength": bin.len() }],
        "bufferViews": [
            { "buffer": 0, "byteOffset": 0, "byteLength": pos_len, "target": 34962 },
            { "buffer": 0, "byteOffset": norm_off, "byteLength": norm_len, "target": 34962 },
            { "buffer": 0, "byteOffset": col_off, "byteLength": col_len, "target": 34962 }
        ],
        "accessors": [
            {
                "bufferView": 0,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3",
                "min": min_p,
                "max": max_p
            },
            {
                "bufferView": 1,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3"
            },
            {
                "bufferView": 2,
                "componentType": 5126,
                "count": vert_count,
                "type": "VEC3"
            }
        ]
    });

    let mut json_bytes = serde_json::to_vec(&gltf_json).ok()?;
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(0x20); // JSON chunk padded with ASCII spaces per glTF 2.0 spec
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(&0x4654_6C67_u32.to_le_bytes()); // "glTF"
    glb.extend_from_slice(&2_u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F_534A_u32.to_le_bytes()); // "JSON"
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E_4942_u32.to_le_bytes()); // "BIN\0"
    glb.extend_from_slice(&bin);

    Some(glb)
}

fn sanitize_obj_name(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "surface".to_owned()
    } else {
        out
    }
}

fn tri_normal_yup(p0: [f32; 3], p1: [f32; 3], p2: [f32; 3]) -> [f32; 3] {
    let ux = p1[0] - p0[0];
    let uy = p1[1] - p0[1];
    let uz = p1[2] - p0[2];
    let vx = p2[0] - p0[0];
    let vy = p2[1] - p0[1];
    let vz = p2[2] - p0[2];
    let mut nx = uy * vz - uz * vy;
    let mut ny = uz * vx - ux * vz;
    let mut nz = ux * vy - uy * vx;
    // Prefer upward-facing normals for terrain meshes so lighting is consistent
    if ny < 0.0 {
        nx = -nx;
        ny = -ny;
        nz = -nz;
    }
    let len = (nx * nx + ny * ny + nz * nz).sqrt();
    if len > 1e-6 {
        [nx / len, ny / len, nz / len]
    } else {
        [0.0, 1.0, 0.0]
    }
}

fn elevation_color_f32(z: f64, min_z: f64, max_z: f64) -> [f32; 3] {
    let span = (max_z - min_z).max(1e-3);
    let t = ((z - min_z) / span).clamp(0.0, 1.0);
    // Hypsometric ramp: lowland green -> valley olive -> yellow-ochre -> highland rust -> peak snow
    let stops: [(f64, [f64; 3]); 5] = [
        (0.00, [0.16, 0.56, 0.36]),
        (0.28, [0.47, 0.75, 0.37]),
        (0.55, [0.87, 0.77, 0.42]),
        (0.82, [0.72, 0.42, 0.25]),
        (1.00, [0.92, 0.93, 0.96]),
    ];
    for w in stops.windows(2) {
        let (t0, c0) = w[0];
        let (t1, c1) = w[1];
        if t <= t1 {
            let f = if (t1 - t0).abs() > 1e-9 {
                (t - t0) / (t1 - t0)
            } else {
                0.0
            };
            return [
                (c0[0] + (c1[0] - c0[0]) * f) as f32,
                (c0[1] + (c1[1] - c0[1]) * f) as f32,
                (c0[2] + (c1[2] - c0[2]) * f) as f32,
            ];
        }
    }
    [0.92, 0.93, 0.96]
}

fn slope_color_f32(normal_y: f32) -> [f32; 3] {
    // normal_y = cos(slope_angle): 1.0 = flat, ~0.7 = 45 deg, 0.0 = vertical
    let slope_deg = normal_y.clamp(0.0, 1.0).acos().to_degrees();
    let t = (slope_deg / 45.0).clamp(0.0, 1.0);
    if t < 0.5 {
        let f = t * 2.0;
        [0.18 + f * 0.74, 0.68 + f * 0.14, 0.36 - f * 0.16]
    } else {
        let f = (t - 0.5) * 2.0;
        [0.92 - f * 0.10, 0.82 - f * 0.62, 0.20 - f * 0.05]
    }
}

fn surface_palette_f32(idx: usize) -> [f32; 3] {
    const PALETTE: [[f32; 3]; 6] = [
        [0.24, 0.55, 0.82],
        [0.22, 0.68, 0.45],
        [0.86, 0.56, 0.22],
        [0.64, 0.42, 0.78],
        [0.18, 0.66, 0.68],
        [0.82, 0.35, 0.38],
    ];
    PALETTE[idx % PALETTE.len()]
}

fn point_kind_color_f32(kind: &str) -> [f32; 3] {
    match kind {
        "water" => [0.20, 0.54, 0.84],
        "bed" => [0.15, 0.34, 0.62],
        _ => [0.32, 0.65, 0.40],
    }
}

fn suggest_z_scale(span_x: f64, span_y: f64, span_z: f64) -> f64 {
    let horiz = span_x.max(span_y).max(1.0);
    let ratio = span_z / horiz;
    if ratio < 0.02 {
        4.0
    } else if ratio < 0.06 {
        2.5
    } else if ratio < 0.12 {
        1.5
    } else {
        1.0
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

// ---------------------------------------------------------------------------
// LandXML / J-LandXML 3D Scene & Exporters
// ---------------------------------------------------------------------------

/// Build a compact local-metric [`Terrain3dScene`] from a parsed [`LandXmlModel`].
pub fn build_landxml_3d_scene(model: &LandXmlModel) -> Option<Terrain3dScene> {
    build_landxml_scene_with_budget(model, MAX_INTERACTIVE_TERRAIN_TRIS)
}

fn build_landxml_scene_with_budget(
    model: &LandXmlModel,
    max_triangles: usize,
) -> Option<Terrain3dScene> {
    let mut min_e = f64::INFINITY;
    let mut max_e = f64::NEG_INFINITY;
    let mut min_n = f64::INFINITY;
    let mut max_n = f64::NEG_INFINITY;
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;

    for surf in &model.surfaces {
        for v in &surf.vertices {
            if v.easting.is_finite() && v.northing.is_finite() && v.elevation.is_finite() {
                min_e = min_e.min(v.easting);
                max_e = max_e.max(v.easting);
                min_n = min_n.min(v.northing);
                max_n = max_n.max(v.northing);
                min_z = min_z.min(v.elevation);
                max_z = max_z.max(v.elevation);
            }
        }
    }
    for align in &model.alignments {
        for p in &align.centerline {
            if p.easting.is_finite() && p.northing.is_finite() {
                min_e = min_e.min(p.easting);
                max_e = max_e.max(p.easting);
                min_n = min_n.min(p.northing);
                max_n = max_n.max(p.northing);
            }
        }
        for prof in &align.profiles {
            for pt in &prof.sampled_points {
                if pt.elevation.is_finite() {
                    min_z = min_z.min(pt.elevation);
                    max_z = max_z.max(pt.elevation);
                }
            }
        }
    }

    if !min_e.is_finite() || !min_n.is_finite() {
        return None;
    }
    if !min_z.is_finite() || !max_z.is_finite() {
        min_z = 0.0;
        max_z = 0.0;
    }

    let center_e = 0.5 * (min_e + max_e);
    let center_n = 0.5 * (min_n + max_n);
    let span_x = (max_e - min_e).max(1.0);
    let span_y = (max_n - min_n).max(1.0);

    let mut meshes = Vec::new();
    let mut total_vertices = 0usize;
    let mut total_triangles = 0usize;
    let mut truncated = false;
    let mut remaining_tris = max_triangles;

    for (idx, surf) in model.surfaces.iter().enumerate() {
        if surf.vertices.is_empty() || surf.triangles.is_empty() || remaining_tris == 0 {
            if !surf.triangles.is_empty() && remaining_tris == 0 {
                truncated = true;
            }
            continue;
        }
        let step = if surf.triangles.len() > remaining_tris {
            truncated = true;
            surf.triangles.len().div_ceil(remaining_tris)
        } else {
            1
        };

        let mut old_to_new: Vec<Option<usize>> = vec![None; surf.vertices.len()];
        let mut vertices = Vec::new();
        let mut triangles = Vec::new();
        let mut s_min_z = f64::INFINITY;
        let mut s_max_z = f64::NEG_INFINITY;

        for tri in surf.triangles.iter().step_by(step).take(remaining_tris) {
            if tri.v1 >= surf.vertices.len()
                || tri.v2 >= surf.vertices.len()
                || tri.v3 >= surf.vertices.len()
            {
                continue;
            }
            let mut mapped = [0usize; 3];
            let raw_idx = [tri.v1, tri.v2, tri.v3];
            let mut ok = true;
            for (slot, &vi) in raw_idx.iter().enumerate() {
                if let Some(ni) = old_to_new[vi] {
                    mapped[slot] = ni;
                } else {
                    let pt = &surf.vertices[vi];
                    if !pt.easting.is_finite()
                        || !pt.northing.is_finite()
                        || !pt.elevation.is_finite()
                    {
                        ok = false;
                        break;
                    }
                    let ni = vertices.len();
                    old_to_new[vi] = Some(ni);
                    s_min_z = s_min_z.min(pt.elevation);
                    s_max_z = s_max_z.max(pt.elevation);
                    vertices.push([
                        round3(pt.easting - center_e),
                        round3(pt.northing - center_n),
                        round3(pt.elevation),
                    ]);
                    mapped[slot] = ni;
                }
            }
            if ok {
                triangles.push(mapped);
            }
        }

        if !triangles.is_empty() {
            remaining_tris = remaining_tris.saturating_sub(triangles.len());
            total_vertices += vertices.len();
            total_triangles += triangles.len();
            meshes.push(Terrain3dMesh {
                id: format!("surface-{}", idx + 1),
                name: surf.name.clone(),
                kind: surf
                    .surf_type
                    .as_deref()
                    .unwrap_or("TIN")
                    .to_ascii_lowercase(),
                vertices,
                triangles,
                triangle_kinds: Vec::new(),
                min_z_m: round3(s_min_z),
                max_z_m: round3(s_max_z),
            });
        }
    }

    // Build 3D alignment polylines draped onto their vertical Profile (or nearest TIN Z).
    let mut polylines = Vec::new();
    let fallback_z = 0.5 * (min_z + max_z);
    for (idx, align) in model.alignments.iter().enumerate() {
        if align.centerline.len() < 2 {
            continue;
        }
        let mut sta = align.sta_start;
        let mut pts = Vec::with_capacity(align.centerline.len());
        let mut prev: Option<(f64, f64)> = None;
        for p in &align.centerline {
            if !p.easting.is_finite() || !p.northing.is_finite() {
                continue;
            }
            if let Some((pe, pn)) = prev {
                sta += (p.easting - pe).hypot(p.northing - pn);
            }
            prev = Some((p.easting, p.northing));
            let z = align
                .profiles
                .iter()
                .find_map(|prof| prof.elevation_at(sta))
                .or_else(|| nearest_tin_z(model, p.easting, p.northing))
                .unwrap_or(fallback_z);
            pts.push([
                round3(p.easting - center_e),
                round3(p.northing - center_n),
                round3(z),
            ]);
        }
        if pts.len() >= 2 {
            polylines.push(Terrain3dPolyline {
                id: format!("alignment-{}", idx + 1),
                name: align.name.clone(),
                kind: "alignment".to_owned(),
                length_m: align.length,
                points: pts,
            });
        }
    }

    if meshes.is_empty() && polylines.is_empty() {
        return None;
    }

    let suggested_z_scale = suggest_z_scale(span_x, span_y, (max_z - min_z).max(0.0));
    Some(Terrain3dScene {
        version: "1".to_owned(),
        source_kind: "landxml".to_owned(),
        title: model.project_name.clone(),
        srs_name: model.coord_system.clone(),
        span_x_m: round3(span_x),
        span_y_m: round3(span_y),
        min_z_m: round3(min_z),
        max_z_m: round3(max_z),
        suggested_z_scale,
        total_vertices,
        total_triangles,
        truncated,
        meshes,
        polylines,
    })
}

fn nearest_tin_z(model: &LandXmlModel, easting: f64, northing: f64) -> Option<f64> {
    let mut best_d2 = f64::INFINITY;
    let mut best_z = None;
    for surf in &model.surfaces {
        for v in &surf.vertices {
            if !v.easting.is_finite() || !v.northing.is_finite() || !v.elevation.is_finite() {
                continue;
            }
            let d2 = (v.easting - easting).powi(2) + (v.northing - northing).powi(2);
            if d2 < best_d2 {
                best_d2 = d2;
                best_z = Some(v.elevation);
            }
        }
    }
    best_z
}

fn terrain_scene_to_mesh_groups(
    scene: &Terrain3dScene,
    color_mode: TerrainColorMode,
) -> Vec<(String, Vec<MeshTriangle>)> {
    let min_z = scene.min_z_m;
    let max_z = scene.max_z_m;
    let mut groups = Vec::with_capacity(scene.meshes.len());

    for (mesh_idx, mesh) in scene.meshes.iter().enumerate() {
        let mut tris = Vec::with_capacity(mesh.triangles.len());
        for (tri_idx, &[i0, i1, i2]) in mesh.triangles.iter().enumerate() {
            let (Some(&a), Some(&b), Some(&c)) = (
                mesh.vertices.get(i0),
                mesh.vertices.get(i1),
                mesh.vertices.get(i2),
            ) else {
                continue;
            };
            // Convert local (east_x, north_y, z) to glTF/OBJ Y-up (X=east, Y=z-min_z, Z=-north)
            let p0 = [a[0] as f32, (a[2] - min_z) as f32, -(a[1] as f32)];
            let p1 = [b[0] as f32, (b[2] - min_z) as f32, -(b[1] as f32)];
            let p2 = [c[0] as f32, (c[2] - min_z) as f32, -(c[1] as f32)];
            let normal = tri_normal_yup(p0, p1, p2);
            let avg_z = (a[2] + b[2] + c[2]) / 3.0;
            let tri_kind = mesh.triangle_kinds.get(tri_idx).map(String::as_str);
            let color = match color_mode {
                TerrainColorMode::Elevation => {
                    if tri_kind == Some("water") {
                        point_kind_color_f32("water")
                    } else {
                        elevation_color_f32(avg_z, min_z, max_z)
                    }
                }
                TerrainColorMode::Slope => slope_color_f32(normal[1]),
                TerrainColorMode::Surface => {
                    if let Some(kind) = tri_kind {
                        point_kind_color_f32(kind)
                    } else {
                        surface_palette_f32(mesh_idx)
                    }
                }
            };
            tris.push(MeshTriangle {
                p0,
                p1,
                p2,
                normal,
                color,
            });
        }
        if !tris.is_empty() {
            groups.push((mesh.name.clone(), tris));
        }
    }

    groups
}

/// Export a [`LandXmlModel`]'s 3D TIN surfaces as a Wavefront `.obj` mesh in local meters (Y-up).
pub fn export_landxml_obj(model: &LandXmlModel) -> Option<String> {
    let scene = build_landxml_scene_with_budget(model, MAX_EXPORT_TERRAIN_TRIS)?;
    let groups = terrain_scene_to_mesh_groups(&scene, TerrainColorMode::Elevation);
    let refs: Vec<(&str, &[MeshTriangle])> = groups
        .iter()
        .map(|(name, tris)| (name.as_str(), tris.as_slice()))
        .collect();
    let mut header = vec!["Generated by sorane-xml (LandXML 3D exporter)".to_owned()];
    if let Some(ref title) = scene.title {
        header.push(format!("Project: {title}"));
    }
    if let Some(ref srs) = scene.srs_name {
        header.push(format!("CoordinateSystem: {srs}"));
    }
    header.push(format!("Elevation base (Y=0): {:.3} m", scene.min_z_m));
    encode_obj(&header, &refs)
}

/// Export a [`LandXmlModel`]'s 3D TIN surfaces as a Binary glTF 2.0 (`.glb`) asset with vertex colors.
pub fn export_landxml_glb(model: &LandXmlModel, color_mode: TerrainColorMode) -> Option<Vec<u8>> {
    let scene = build_landxml_scene_with_budget(model, MAX_EXPORT_TERRAIN_TRIS)?;
    let groups = terrain_scene_to_mesh_groups(&scene, color_mode);
    let mut all_tris = Vec::new();
    for (_, tris) in groups {
        all_tris.extend(tris);
    }
    encode_glb(
        scene.title.as_deref().unwrap_or("LandXML"),
        "LandXML_Surfaces",
        "TerrainTIN",
        "TerrainVertexColor",
        "sorane-xml LandXML 3D Exporter",
        &all_tris,
    )
}

// ---------------------------------------------------------------------------
// GSI DEM (基盤地図情報 数値標高モデル) 3D Scene & Exporters
// ---------------------------------------------------------------------------

/// Build a compact local-metric [`Terrain3dScene`] from a parsed or merged [`DemGrid`].
#[cfg(feature = "jp-gov")]
pub fn build_dem_3d_scene(grid: &DemGrid) -> Option<Terrain3dScene> {
    build_dem_scene_with_dim(grid, MAX_INTERACTIVE_DEM_DIM)
}

#[cfg(feature = "jp-gov")]
fn build_dem_scene_with_dim(grid: &DemGrid, max_dim: usize) -> Option<Terrain3dScene> {
    if grid.cols < 2 || grid.rows < 2 {
        return None;
    }

    let step_col = grid.cols.div_ceil(max_dim).max(1);
    let step_row = grid.rows.div_ceil(max_dim).max(1);
    let truncated = step_col > 1 || step_row > 1;

    let mut sample_cols: Vec<usize> = (0..grid.cols).step_by(step_col).collect();
    if sample_cols.last().copied() != Some(grid.cols - 1) {
        sample_cols.push(grid.cols - 1);
    }
    let mut sample_rows: Vec<usize> = (0..grid.rows).step_by(step_row).collect();
    if sample_rows.last().copied() != Some(grid.rows - 1) {
        sample_rows.push(grid.rows - 1);
    }
    let sc = sample_cols.len();
    let sr = sample_rows.len();
    if sc < 2 || sr < 2 {
        return None;
    }

    let ref_lat = 0.5 * (grid.min_lat + grid.max_lat);
    let m_per_lat = 111_320.0_f64;
    let m_per_lon = 111_320.0_f64 * ref_lat.to_radians().cos().abs().max(0.1);
    let span_x = ((grid.max_lon - grid.min_lon) * m_per_lon).max(1.0);
    let span_y = ((grid.max_lat - grid.min_lat) * m_per_lat).max(1.0);

    let mut grid_vid: Vec<Option<usize>> = vec![None; sc * sr];
    let mut grid_kind: Vec<DemPointKind> = vec![DemPointKind::Missing; sc * sr];
    let mut vertices: Vec<[f64; 3]> = Vec::with_capacity(sc * sr);
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;

    let denom_c = (grid.cols - 1) as f64;
    let denom_r = (grid.rows - 1) as f64;

    for (ri, &row) in sample_rows.iter().enumerate() {
        let frac_r = row as f64 / denom_r; // 0 = north (max_lat), 1 = south (min_lat)
        let north_y = (0.5 - frac_r) * span_y;
        for (ci, &col) in sample_cols.iter().enumerate() {
            let frac_c = col as f64 / denom_c; // 0 = west (min_lon), 1 = east (max_lon)
            let east_x = (frac_c - 0.5) * span_x;
            let pk = grid
                .point_kind_at(row, col)
                .unwrap_or(DemPointKind::Missing);
            let elev = grid
                .elevation_at(row, col)
                .map(f64::from)
                .or_else(|| matches!(pk, DemPointKind::Water).then_some(0.0));
            let idx = ri * sc + ci;
            grid_kind[idx] = pk;
            if let Some(z) = elev
                && z.is_finite()
            {
                let vid = vertices.len();
                grid_vid[idx] = Some(vid);
                min_z = min_z.min(z);
                max_z = max_z.max(z);
                vertices.push([round3(east_x), round3(north_y), round3(z)]);
            }
        }
    }

    if vertices.len() < 3 || !min_z.is_finite() || !max_z.is_finite() {
        return None;
    }

    let mut triangles: Vec<[usize; 3]> = Vec::with_capacity((sc - 1) * (sr - 1) * 2);
    let mut triangle_kinds: Vec<String> = Vec::with_capacity((sc - 1) * (sr - 1) * 2);

    let classify_tri = |a: DemPointKind, b: DemPointKind, c: DemPointKind| -> &'static str {
        if matches!(a, DemPointKind::Water)
            && matches!(b, DemPointKind::Water)
            && matches!(c, DemPointKind::Water)
        {
            "water"
        } else if matches!(a, DemPointKind::Bed)
            || matches!(b, DemPointKind::Bed)
            || matches!(c, DemPointKind::Bed)
        {
            "bed"
        } else {
            "land"
        }
    };

    for ri in 0..(sr - 1) {
        for ci in 0..(sc - 1) {
            let i00 = ri * sc + ci;
            let i10 = ri * sc + (ci + 1);
            let i01 = (ri + 1) * sc + ci;
            let i11 = (ri + 1) * sc + (ci + 1);
            if let (Some(v00), Some(v10), Some(v01)) = (grid_vid[i00], grid_vid[i10], grid_vid[i01])
            {
                triangles.push([v00, v01, v10]);
                triangle_kinds
                    .push(classify_tri(grid_kind[i00], grid_kind[i01], grid_kind[i10]).to_owned());
            }
            if let (Some(v10), Some(v01), Some(v11)) = (grid_vid[i10], grid_vid[i01], grid_vid[i11])
            {
                triangles.push([v10, v01, v11]);
                triangle_kinds
                    .push(classify_tri(grid_kind[i10], grid_kind[i01], grid_kind[i11]).to_owned());
            }
        }
    }

    if triangles.is_empty() {
        return None;
    }

    let mesh_label = match (
        grid.dem_type.as_deref(),
        grid.tiles.first().and_then(|t| t.mesh_code.as_deref()),
    ) {
        (Some(t), Some(m)) if grid.tiles.len() == 1 => format!("{t} (メッシュ {m})"),
        (Some(t), _) => format!("{t} ({}タイル)", grid.tiles.len().max(1)),
        (None, Some(m)) if grid.tiles.len() == 1 => format!("DEM メッシュ {m}"),
        _ => format!("基盤地図情報 DEM ({}×{})", grid.cols, grid.rows),
    };

    let total_vertices = vertices.len();
    let total_triangles = triangles.len();
    let suggested_z_scale = suggest_z_scale(span_x, span_y, (max_z - min_z).max(0.0));

    let mesh = Terrain3dMesh {
        id: "gsi-dem-grid".to_owned(),
        name: mesh_label.clone(),
        kind: "dem".to_owned(),
        vertices,
        triangles,
        triangle_kinds,
        min_z_m: round3(min_z),
        max_z_m: round3(max_z),
    };

    Some(Terrain3dScene {
        version: "1".to_owned(),
        source_kind: "gsi-dem".to_owned(),
        title: Some(mesh_label),
        srs_name: grid.srs_name.clone(),
        span_x_m: round3(span_x),
        span_y_m: round3(span_y),
        min_z_m: round3(min_z),
        max_z_m: round3(max_z),
        suggested_z_scale,
        total_vertices,
        total_triangles,
        truncated,
        meshes: vec![mesh],
        polylines: Vec::new(),
    })
}

/// Export a [`DemGrid`] as a Wavefront `.obj` terrain mesh in local meters (Y-up).
#[cfg(feature = "jp-gov")]
pub fn export_dem_obj(grid: &DemGrid) -> Option<String> {
    let scene = build_dem_scene_with_dim(grid, MAX_EXPORT_DEM_DIM)?;
    let groups = terrain_scene_to_mesh_groups(&scene, TerrainColorMode::Elevation);
    let refs: Vec<(&str, &[MeshTriangle])> = groups
        .iter()
        .map(|(name, tris)| (name.as_str(), tris.as_slice()))
        .collect();
    let mut header = vec!["Generated by sorane-xml (GSI DEM 3D exporter)".to_owned()];
    if let Some(ref title) = scene.title {
        header.push(format!("DEM: {title}"));
    }
    if let Some(ref srs) = scene.srs_name {
        header.push(format!("Source SRS: {srs}"));
    }
    header.push(format!(
        "Bounds: lat=[{:.6}, {:.6}] lon=[{:.6}, {:.6}] base_z={:.2}m",
        grid.min_lat, grid.max_lat, grid.min_lon, grid.max_lon, scene.min_z_m
    ));
    encode_obj(&header, &refs)
}

/// Export a [`DemGrid`] as a Binary glTF 2.0 (`.glb`) terrain mesh with vertex colors.
#[cfg(feature = "jp-gov")]
pub fn export_dem_glb(grid: &DemGrid, color_mode: TerrainColorMode) -> Option<Vec<u8>> {
    let scene = build_dem_scene_with_dim(grid, MAX_EXPORT_DEM_DIM)?;
    let groups = terrain_scene_to_mesh_groups(&scene, color_mode);
    let mut all_tris = Vec::new();
    for (_, tris) in groups {
        all_tris.extend(tris);
    }
    encode_glb(
        scene.title.as_deref().unwrap_or("GSI_DEM"),
        "GSI_DEM_Terrain",
        "ElevationMesh",
        "DemVertexColor",
        "sorane-xml GSI DEM 3D Exporter",
        &all_tris,
    )
}

// ---------------------------------------------------------------------------
// Unified Auto-Detecting 3D Scene & Export Entry Points
// ---------------------------------------------------------------------------

#[cfg(feature = "jp-gov")]
fn is_gsi_dem_xml(bytes: &[u8]) -> bool {
    if !is_gsi_gml_xml(bytes) {
        return false;
    }
    let head = crate::xml_util::sniff_head(bytes, 4096);
    head.contains("<DEM") || head.contains(":DEM") || head.contains("GridCoverage")
}

/// Auto-detect PLATEAU CityGML, LandXML / J-LandXML, or GSI DEM (single XML or multi-tile ZIP)
/// and build a unified [`Scene3d`] payload for interactive rendering.
pub fn build_3d_scene_from_bytes(bytes: &[u8]) -> Result<Scene3d, GovXmlError> {
    #[cfg(feature = "jp-gov")]
    if is_plateau_citygml_xml(bytes) {
        let model = parse_plateau_citygml_streaming(bytes)?;
        let scene = build_plateau_3d_scene(&model).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D buildings in PLATEAU CityGML".into())
        })?;
        return Ok(Scene3d::Plateau(scene));
    }

    if is_landxml_xml(bytes) {
        let model = parse_landxml(bytes)?;
        let scene = build_landxml_3d_scene(&model).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D TIN surfaces or alignments in LandXML".into())
        })?;
        return Ok(Scene3d::Terrain(scene));
    }

    #[cfg(feature = "jp-gov")]
    if is_gsi_dem_xml(bytes) {
        let grid = parse_dem_tile("dem.xml", bytes)?;
        let scene = build_dem_3d_scene(&grid).ok_or_else(|| {
            GovXmlError::XmlParse("no valid elevation grid cells in GSI DEM XML".into())
        })?;
        return Ok(Scene3d::Terrain(scene));
    }

    #[cfg(all(feature = "jp-gov", feature = "zip"))]
    if bytes.starts_with(b"PK\x03\x04")
        && let Ok(grid) = merge_dem_zip(bytes, &DemMergeOptions::default())
        && let Some(scene) = build_dem_3d_scene(&grid)
    {
        return Ok(Scene3d::Terrain(scene));
    }

    Err(GovXmlError::XmlParse(
        "input is not a supported 3D XML format (PLATEAU CityGML, LandXML, or GSI DEM)".into(),
    ))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM bytes and export as Wavefront `.obj`.
pub fn export_3d_obj_from_bytes(bytes: &[u8]) -> Result<String, GovXmlError> {
    #[cfg(feature = "jp-gov")]
    if is_plateau_citygml_xml(bytes) {
        let model = parse_plateau_citygml_streaming(bytes)?;
        return export_plateau_obj(&model).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D buildings to export as OBJ".into())
        });
    }

    if is_landxml_xml(bytes) {
        let model = parse_landxml(bytes)?;
        return export_landxml_obj(&model).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D TIN surfaces to export as OBJ".into())
        });
    }

    #[cfg(feature = "jp-gov")]
    if is_gsi_dem_xml(bytes) {
        let grid = parse_dem_tile("dem.xml", bytes)?;
        return export_dem_obj(&grid).ok_or_else(|| {
            GovXmlError::XmlParse("no valid DEM elevation cells to export as OBJ".into())
        });
    }

    #[cfg(all(feature = "jp-gov", feature = "zip"))]
    if bytes.starts_with(b"PK\x03\x04")
        && let Ok(grid) = merge_dem_zip(bytes, &DemMergeOptions::default())
        && let Some(obj) = export_dem_obj(&grid)
    {
        return Ok(obj);
    }

    Err(GovXmlError::XmlParse(
        "input is not a supported 3D XML format for OBJ export".into(),
    ))
}

/// Auto-detect PLATEAU CityGML, LandXML, or GSI DEM bytes and export as Binary glTF 2.0 (`.glb`).
pub fn export_3d_glb_from_bytes(
    bytes: &[u8],
    color_mode: Option<&str>,
) -> Result<Vec<u8>, GovXmlError> {
    #[cfg(feature = "jp-gov")]
    if is_plateau_citygml_xml(bytes) {
        let model = parse_plateau_citygml_streaming(bytes)?;
        let mode = color_mode
            .map(PlateauColorMode::parse)
            .unwrap_or(PlateauColorMode::HeightAndRisk);
        return export_plateau_glb(&model, mode).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D buildings to export as GLB".into())
        });
    }

    if is_landxml_xml(bytes) {
        let model = parse_landxml(bytes)?;
        let mode = color_mode
            .map(TerrainColorMode::parse)
            .unwrap_or(TerrainColorMode::Elevation);
        return export_landxml_glb(&model, mode).ok_or_else(|| {
            GovXmlError::XmlParse("no drawable 3D TIN surfaces to export as GLB".into())
        });
    }

    #[cfg(feature = "jp-gov")]
    if is_gsi_dem_xml(bytes) {
        let grid = parse_dem_tile("dem.xml", bytes)?;
        let mode = color_mode
            .map(TerrainColorMode::parse)
            .unwrap_or(TerrainColorMode::Elevation);
        return export_dem_glb(&grid, mode).ok_or_else(|| {
            GovXmlError::XmlParse("no valid DEM elevation cells to export as GLB".into())
        });
    }

    #[cfg(all(feature = "jp-gov", feature = "zip"))]
    if bytes.starts_with(b"PK\x03\x04")
        && let Ok(grid) = merge_dem_zip(bytes, &DemMergeOptions::default())
    {
        let mode = color_mode
            .map(TerrainColorMode::parse)
            .unwrap_or(TerrainColorMode::Elevation);
        if let Some(glb) = export_dem_glb(&grid, mode) {
            return Ok(glb);
        }
    }

    Err(GovXmlError::XmlParse(
        "input is not a supported 3D XML format for GLB export".into(),
    ))
}
